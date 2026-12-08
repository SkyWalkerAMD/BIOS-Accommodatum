"""Cold-boot a supplied EFI application and send physical keyboard events over QMP."""

import json
from pathlib import Path
import queue
import re
import shutil
import subprocess
import threading
import time


def option_path(path):
    # QEMU's comma-separated key/value syntax quotes literal commas by doubling.
    return Path(path).resolve().as_posix().replace(",", ",,")


class VirtualConsole:
    def __init__(self, qemu, code, variables, app, directory):
        self.directory = Path(directory)
        self.debug = self.directory / "debug.log"
        self.serial = self.directory / "serial.log"
        self.app_copy = self.directory / "esp/EFI/BOOT/BOOTX64.EFI"
        self.app_copy.parent.mkdir(parents=True)
        shutil.copyfile(app, self.app_copy)
        esp = self.directory / "esp"
        self.command = [
            str(qemu), "-L", str(Path(qemu).parent / "share"),
            "-machine", "q35,accel=tcg", "-cpu", "max", "-m", "256",
            "-smp", "1", "-nic", "none", "-display", "none", "-no-reboot",
            "-monitor", "none", "-qmp", "stdio",
            "-serial", "file:" + self.serial.as_posix(),
            "-debugcon", "file:" + self.debug.as_posix(),
            "-global", "isa-debugcon.iobase=0x402",
            "-device", "virtio-rng-pci",
            "-fw_cfg", "name=opt/org.skywalkeramd/w890-sage-qa,string=ui-v1",
            "-drive", "if=pflash,unit=0,format=raw,readonly=on,file=" + option_path(code),
            "-drive", "if=pflash,unit=1,format=raw,file=" + option_path(variables),
            "-drive", "if=none,id=esp,format=raw,readonly=on,file=fat:" + option_path(esp),
            "-device", "qemu-xhci,id=xhci",
            "-device", "usb-storage,bus=xhci.0,drive=esp,bootindex=1",
        ]
        self.replies = queue.Queue()
        self.next_id = 1
        self.cursor = 0
        self.process = None
        self.err = None
        self.reader = None

    def _read_qmp(self):
        try:
            for line in self.process.stdout:
                self.replies.put(json.loads(line))
        finally:
            self.replies.put(None)

    def _reply(self):
        try:
            item = self.replies.get(timeout=15)
        except queue.Empty:
            raise RuntimeError("QEMU did not answer QMP in 15 seconds") from None
        if item is None:
            raise RuntimeError("QEMU closed the QMP connection")
        return item

    def qmp(self, command, arguments=None):
        identifier = self.next_id
        self.next_id += 1
        operation = {"execute": command, "id": identifier}
        if arguments is not None:
            operation["arguments"] = arguments
        self.process.stdin.write(json.dumps(operation).encode("ascii") + b"\n")
        self.process.stdin.flush()
        while True:
            reply = self._reply()
            if reply.get("id") == identifier:
                if "error" in reply:
                    raise RuntimeError(f"QMP {command} failed: {reply['error']['class']}")
                return reply["return"]

    def __enter__(self):
        self.err = (self.directory / "stderr.log").open("wb")
        try:
            self.process = subprocess.Popen(
                self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            self.reader = threading.Thread(target=self._read_qmp, daemon=True)
            self.reader.start()
            if "QMP" not in self._reply():
                raise RuntimeError("First QMP message did not contain a greeting")
            self.qmp("qmp_capabilities")
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        if self.process is not None:
            if self.process.poll() is None:
                try:
                    self.qmp("quit")
                except (OSError, RuntimeError):
                    self.process.terminate()
            try:
                self.process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
            self.process.stdin.close()
            if self.reader is not None:
                self.reader.join(timeout=5)
            self.process.stdout.close()
        if self.err is not None:
            self.err.close()

    def wait(self, marker, timeout=150):
        return self.wait_any(marker, timeout=timeout)

    def wait_any(self, *markers, timeout=150):
        # Only consume new output. A marker from a previous form or boot may
        # never satisfy the next expected transition. Do not print raw input.
        end = time.monotonic() + timeout
        alternatives = b"|".join(re.escape(item.encode()) for item in markers)
        pattern = re.compile(rb"(?m)^(" + alternatives + rb")\r?$")
        while time.monotonic() < end:
            log = self.debug.read_bytes() if self.debug.is_file() else b""
            match = pattern.search(log, self.cursor)
            if match:
                self.cursor = match.end()
                return match.group(1).decode("ascii")
            if self.process.poll() is not None:
                break
            time.sleep(0.08)
        seen = re.findall(rb"(?m)^(?:W890|QA)_[A-Z_0-9]+(?=\r?$)", log[self.cursor:])
        last = ", ".join(s.decode("ascii") for s in seen[-8:])
        raise AssertionError(f"Missing {' or '.join(markers)}; subsequent public markers [{last}]")

    def key(self, code):
        self.qmp("send-key", {"keys": [{"type": "qcode", "data": code}], "hold-time": 15})
        time.sleep(0.04)

    def password(self, value):
        # Test values use only lower-case ASCII hex, each key with its own up event.
        for char in value:
            self.key(char)
        self.key("ret")

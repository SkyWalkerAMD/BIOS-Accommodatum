"""Start the unchanged 0603 BIOS region as a read-only Q35 ROM and sample the boot CPU."""
import argparse
import hashlib
from importlib import import_module
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from uuid import UUID


HERE = Path(__file__).resolve().parent
BOARD = HERE.parent if (HERE.parent / "verify-stock.py").is_file() else HERE.parent / "0603-menu"
sys.path.insert(0, str(BOARD))
from build_support import PROJECT, environment

stock = import_module("verify-stock")
BIOS_SHA = "90e8d4720b4939205b3283ea6909f5594d7d689286994f644e34673ccb3e66e1"
SEC_GUID = UUID("5b94e419-c795-414d-a0d4-b80a877be5fe")


def bios_region(cap):
    header = struct.unpack_from("<I", cap, 16)[0]
    spi = cap[header:]
    if spi[0x10:0x14] != bytes.fromhex("5aa5f00f"):
        raise ValueError("Missing Intel flash descriptor")
    flash_map = struct.unpack_from("<I", spi, 0x14)[0]
    region_table = ((flash_map >> 16) & 0xff) << 4
    entry = struct.unpack_from("<I", spi, region_table + 4)[0]
    base = (entry & 0x7fff) << 12
    limit = (((entry >> 16) & 0x7fff) + 1) << 12
    data = spi[base:limit]
    if limit != len(spi) or stock.sha(data) != BIOS_SHA:
        raise ValueError("Unexpected W890E 0603 BIOS region")
    # The observed stop is inside the TE section of this SEC_CORE FFS.
    # Bind the ownership of the address separately from the instruction bytes.
    fv, file, te = 0x3e1c000 - base, 0x3e1c118 - base, 0x3e1c134 - base
    if (data[fv + 40:fv + 44] != b"_FVH" or data[file:file + 16] != SEC_GUID.bytes_le
            or data[file + 18] != 3 or data[te + 3] != 0x12 or data[te + 4:te + 6] != b"VZ"):
        raise ValueError("Unexpected stock SEC firmware file or TE section")
    end = te + stock.u24(data, te)
    if not file + 24 <= te < end <= file + stock.u24(data, file + 20):
        raise ValueError("Invalid stock SEC section extent")
    return data, (te + 4, end), base


def receive(proc):
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError("QEMU closed its QMP stream")
    return json.loads(line)


def command(proc, name, **arguments):
    proc.stdin.write(json.dumps({"execute": name, "arguments": arguments}) + "\n")
    proc.stdin.flush()
    while True:
        item = receive(proc)
        if "return" in item:
            return item["return"]
        if "error" in item:
            raise RuntimeError(f"QMP {name}: {item['error']}")


def sample(proc, rom, sec, label):
    registers = command(proc, "human-monitor-command", **{"command-line": "info registers"})
    pc = int(re.search(r"\b(?:EIP|RIP)=([a-f0-9]+)", registers, re.I)[1], 16)
    cs_base = int(re.search(r"\bCS\s*=[a-f0-9]+\s+([a-f0-9]+)", registers, re.I)[1], 16)
    cr0 = int(re.search(r"\bCR0=([a-f0-9]+)", registers, re.I)[1], 16)
    addr = cs_base + pc
    result = {"sample": label, "linear_pc": f"0x{addr:08x}", "stock_sec_te": False}
    offset = addr - ((1 << 32) - len(rom))
    if cr0 & (1 << 31) or not 0 <= offset <= len(rom) - 8:
        return result
    memory = command(proc, "human-monitor-command", **{"command-line": f"xp /8bx 0x{addr:x}"})
    data = bytes(int(v, 16) for v in re.findall(r"\b0x([0-9a-f]{2})\b", memory, re.I))
    if len(data) != 8 or data != rom[offset:offset + 8]:
        raise ValueError("The sampled guest instructions differ from the stock ROM")
    result.update(stock_bytes_match=True, stock_sec_te=sec[0] <= offset < sec[1],
                  branch_to_same_instruction=data.startswith(b"\xeb\xfe"))
    return result


def boot(qemu, work, env, rom, sec):
    image = work / "stock-bios-region.rom"
    image.write_bytes(rom)
    # -bios maps the complete descriptor-defined BIOS region read-only. This
    # boot has no OVMF, guest disk, network device, or external monitor socket.
    args = [qemu, "-L", qemu.parent / "share", "-machine", "q35,accel=tcg",
            "-cpu", "max,vendor=GenuineIntel", "-smp", "1", "-m", "512", "-bios", image,
            "-no-user-config", "-nic", "none", "-serial", "none", "-parallel", "none",
            "-display", "none", "-monitor", "none", "-qmp", "stdio", "-S", "-no-reboot", "-no-shutdown"]
    log = work / "qemu-stderr.txt"
    with log.open("wb") as stderr, subprocess.Popen(
            args, env=env, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
            text=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc:
        timeout = threading.Timer(30, proc.kill)
        timeout.start()
        try:
            version = receive(proc)["QMP"]["version"]["qemu"]
            command(proc, "qmp_capabilities")
            rows = [sample(proc, rom, sec, "reset")]
            if rows[0]["linear_pc"] != "0xfffffff0" or not rows[0].get("stock_bytes_match"):
                raise ValueError("Guest did not start at the stock reset vector")
            for index, seconds in enumerate((0.25, 0.75, 1.5), 1):
                command(proc, "cont")
                time.sleep(seconds)
                state = command(proc, "query-status")
                if state["running"]:
                    command(proc, "stop")
                row = sample(proc, rom, sec, f"after_resume_{index}")
                row["qemu_status_before_sampling"] = state["status"]
                rows.append(row)
                if not state["running"]:
                    break
            command(proc, "quit")
            if proc.wait(timeout=5) != 0:
                raise RuntimeError("QEMU failed to exit normally after sampling")
        except (OSError, RuntimeError, KeyError) as error:
            raise RuntimeError(f"{error}. {log.read_text(errors='replace')[:400]}") from error
        finally:
            timeout.cancel()
            if proc.poll() is None:
                proc.kill()
    return version, rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path, help="original W890E-SAGE SE 0603 CAP or ZIP")
    parser.add_argument("--qemu", type=Path, help="QEMU x86-64 executable")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    qemu = args.qemu or os.environ.get("W890E_QEMU") or shutil.which("qemu-system-x86_64")
    if not qemu:
        parser.error("Pass --qemu or set W890E_QEMU")
    qemu = Path(qemu).resolve(strict=True)
    rom, sec, start = bios_region(stock.read_cap(args.stock))
    scratch = PROJECT / ".tmp-codex/w890e-native0603"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="reset-") as tmp:
        version, rows = boot(qemu, Path(tmp), environment(Path(tmp)), rom, sec)
    samples = rows[1:]
    stopped = len(samples) == 3 and len({s["linear_pc"] for s in samples}) == 1 and all(
        s["stock_sec_te"] and s.get("branch_to_same_instruction") for s in samples)
    result = {
        "board": "ASUS Pro WS W890E-SAGE SE", "version": "0603", "cap_sha256": stock.CAP_SHA,
        "bios_region": {"spi_offset": start, "bytes": len(rom), "sha256": BIOS_SHA},
        "machine": "q35,accel=tcg", "cpu": "max,vendor=GenuineIntel", "vcpus": 1,
        "qemu": version, "qemu_sha256": hashlib.sha256(qemu.read_bytes()).hexdigest(),
        "samples": rows, "sec_file_guid": str(SEC_GUID),
        "outcome": "BLOCKED_IN_STOCK_SEC" if stopped else "DIFFERENT_EXECUTION_PATH",
        "efi_status": None, "ovmf_used": False, "setup_entry_observed": False,
        "browser_ui_observed": False, "physical_hardware": False,
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_bytes((json.dumps(result, indent=2) + "\n").encode())
    print(f"{result['outcome']} | {samples[-1]['linear_pc']} | {SEC_GUID}")


if __name__ == "__main__":
    main()

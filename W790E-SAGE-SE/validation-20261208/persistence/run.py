"""Run four separate QEMU processes against one disposable OVMF VARS copy."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import time
import uuid
import zipfile


HERE = Path(__file__).resolve().parent
FROZEN = {
    "cpu_entropy.c": "895434c647d615bfa79bb43125080ff9737307f27758b4f98261cb9208d4c90a",
    "efi.h": "90686241def9828e4bdff5c67f7904c52e86038a47dd865b54c8e8517ced9b25",
    "password_core.c": "4b138b8bd02b69ec58ab7c67a15dc0599c95ffbe73f2e4d1e9f535ad7e9828bd",
    "password_core.h": "40c7b0f56bf62266efcf203501bdd7657c6ea70693ddf3816d39279d86c092b6",
    "password_crypto.c": "7f09cfd7c5bd5b38865e1bd41e5e5abed50b808c3a1f9d282be4e9a2e8cc8533",
    "provider.h": "60bed4731703958cc6a28cbc7dc22960ca7dafb0c9af0c3b0a022c470c4c34f3",
    "ui.c": "5109ed21fb415ac05094549534e459fcbd095eae26e104fa3b703a2e06a35430",
}
ZIP_HASH = "79bd7108f527288c7033206c46755c25e76ae46ff85ea3042f16f757e5542857"
IMAGE_HASH = "b1223ca05cf9630382e5fc014457d3c6343aaf7d970b58e5769950200f65ac02"
PROVIDER_HASH = "d71f2891d25f52ddf19a7b8b86222b3d7df498ebdbc8c8c05fe7cafa0f49a305"
OVMF_CODE = "33090cc07675baa5190d9f1e84bf5176b33bcbfa9bacac522961150cdb6dbb2a"
OVMF_VARS = "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e"

# Public, single-purpose inputs for the emulated keyboard.
A, B, C = ("example1904" + suffix for suffix in "abc")
ENTER, ESC = "\r", "\x1b"


def entries(*values):
    return ENTER.join(values) + ENTER


STEPS = {
    1: [
        ("enroll_a", entries(A, A, "")),
        ("unlock_a", entries(A)),
        ("change_to_b", entries(A, B, B, "")),
    ],
    2: [
        ("retired_a", entries(A, "")),
        ("wrong_old_change", entries(A, C, C, "")),
        ("wrong_old_clear", entries(A) + "y" + ENTER),
        ("cancel_change", entries(B) + ESC),
        ("cancel_clear", entries(B) + "n"),
        ("failed_change", entries(B, C, C, "")),
        ("failed_clear", entries(B) + "y" + ENTER),
        ("unchanged_b_unlocks", entries(B)),
        ("authorized_clear", entries(B) + "y" + ENTER),
    ],
    3: [("enroll_c", entries(C, C, ""))],
    4: [("retired_a_again", entries(A, "")), ("retired_b_again", entries(B, "")), ("new_c_unlocks", entries(C))],
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def file_hash(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def provider_from(image_zip):
    require(file_hash(image_zip) == ZIP_HASH, "unexpected NATIVE12 review ZIP")
    member = "W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED-NOT-RELEASE-READY.review.bin"
    with zipfile.ZipFile(image_zip) as archive:
        require(archive.namelist().count(member) == 1, "missing or ambiguous review image")
        image = archive.read(member)
    require(digest(image) == IMAGE_HASH, "unexpected 1904 review image")
    marker = uuid.UUID("8b4e0d52-28b5-4d1f-b4bc-750e9d9d1904").bytes_le
    pos = image.index(marker)
    require(image.count(marker) == 1, "ambiguous provider FFS")
    size = int.from_bytes(image[pos + 20:pos + 23], "little")
    require(size == 39056 and pos + size <= len(image), "invalid provider file size")
    offset = pos + 24
    sections = []
    while offset < pos + size:
        length = int.from_bytes(image[offset:offset + 3], "little")
        require(length >= 4 and offset + length <= pos + size, "invalid provider section")
        if image[offset + 3] == 0x10:
            sections.append(image[offset + 4:offset + length])
        offset += (length + 3) & ~3
    require(len(sections) == 1 and digest(sections[0]) == PROVIDER_HASH, "provider read-back digest differs")
    return sections[0]


def build_app(zig, work, env):
    source = work / "source"
    source.mkdir()
    with zipfile.ZipFile(HERE / "native12-source.zip") as archive:
        require(sorted(archive.namelist()) == sorted(FROZEN), "unexpected frozen source set")
        for name, expected in FROZEN.items():
            blob = archive.read(name)
            require(digest(blob) == expected, "unexpected frozen source " + name)
            (source / name).write_bytes(blob)
    app_source = HERE / "lifecycle.c"
    objects = []
    for path in (app_source, *(source / n for n in ("password_core.c", "password_crypto.c", "cpu_entropy.c", "ui.c"))):
        obj = work / (path.stem + ".obj")
        subprocess.run([str(zig), "clang", "-target", "x86_64-unknown-windows-msvc", "-nostdinc",
                        "-isystem", str(zig.parent / "lib/include"), "-I", str(source), "-std=c11", "-O2",
                        "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                        "-mno-red-zone", "-mno-stack-arg-probe", "-fshort-wchar", "-c", str(path), "-o", str(obj)],
                       check=True, cwd=work, env=env)
        objects.append(str(obj))
    app = work / "BOOTX64.EFI"
    subprocess.run([str(zig), "lld-link", "/subsystem:efi_application", "/entry:efi_main", "/nodefaultlib",
                    "/machine:x64", "/dynamicbase", "/fixed:no", "/nxcompat", "/timestamp:0", "/out:" + str(app),
                    *objects], check=True, cwd=work, env=env)
    return app


def fat_image(app, provider):
    """Deterministic, 8 MiB FAT16 superfloppy with two directories and two files."""
    sector = 512
    sectors = 16384
    fat_sectors = 64
    root_entries = 64
    root_start = 1 + 2 * fat_sectors
    data_start = root_start + root_entries * 32 // sector
    blob = bytearray(sectors * sector)
    blob[:11] = b"\xeb\x3c\x90SAGEQA  "
    struct.pack_into("<HBHBHHBHHHII", blob, 11, sector,1,1,2,root_entries,sectors,0xf8,fat_sectors,32,64,0,0)
    blob[36:62] = struct.pack("<BBBI11s8s", 0x80,0,0x29,0x19040004,b"SAGEQA     ",b"FAT16   ")
    blob[510:512] = b"\x55\xaa"
    fat = bytearray(fat_sectors * sector)
    struct.pack_into("<HH", fat, 0, 0xfff8,0xffff)
    next_cluster = 2

    def allocate(payload):
        nonlocal next_cluster
        count = max(1,(len(payload) + sector - 1) // sector)
        start = next_cluster
        next_cluster += count
        require(next_cluster <= sectors - data_start + 2, "boot volume is full")
        for cluster in range(start, next_cluster):
            following = cluster + 1 if cluster + 1 < next_cluster else 0xffff
            struct.pack_into("<H", fat, cluster * 2, following)
        pos = (data_start + start - 2) * sector
        blob[pos:pos + len(payload)] = payload
        return start

    def entry(name, cluster, length=0, directory=False):
        require(len(name) == 11, "FAT short entry requires eleven bytes")
        data = bytearray(32)
        data[:11] = name
        data[11] = 0x10 if directory else 0x20
        struct.pack_into("<HI", data,26,cluster,length)
        return data

    def directory(cluster, parent, children):
        pos = (data_start + cluster - 2) * sector
        contents = entry(b".          ", cluster, directory=True) + entry(b"..         ", parent, directory=True) + children
        blob[pos:pos + len(contents)] = contents

    efi = allocate(b"")
    boot = allocate(b"")
    app_cluster = allocate(app)
    prov_cluster = allocate(provider)
    directory(efi,0,entry(b"BOOT       ",boot,directory=True))
    directory(boot,efi,entry(b"BOOTX64 EFI",app_cluster,len(app)))
    root = entry(b"EFI        ",efi,directory=True) + entry(b"NATIVE12EFI",prov_cluster,len(provider))
    pos = root_start * sector
    blob[pos:pos + len(root)] = root
    blob[sector:sector + len(fat)] = fat
    pos = (1 + fat_sectors) * sector
    blob[pos:pos + len(fat)] = fat
    return blob


class QMP:
    def __init__(self, process):
        self.process = process
        self.replies = queue.Queue()
        self.request = 0

        def read():
            for line in process.stdout:
                self.replies.put(line)
            self.replies.put(b"")

        threading.Thread(target=read, daemon=True).start()
        require("QMP" in json.loads(self.replies.get(timeout=20)), "missing QMP greeting")
        self.command("qmp_capabilities")

    def command(self, command, arguments=None):
        self.request += 1
        message = {"execute": command, "id": self.request}
        if arguments is not None:
            message["arguments"] = arguments
        self.process.stdin.write(json.dumps(message).encode("ascii") + b"\n")
        self.process.stdin.flush()
        while True:
            line = self.replies.get(timeout=10)
            if not line:
                raise EOFError("QEMU closed its monitor")
            reply = json.loads(line)
            if reply.get("id") == self.request:
                require("return" in reply, "QMP command failed: " + str(reply.get("error")))
                return

    def type_keys(self, keys):
        for char in keys:
            qcode = {ENTER: "ret", ESC: "esc"}.get(char, char)
            self.command("send-key", {"keys": [{"type": "qcode", "data": qcode}], "hold-time": 22})
            time.sleep(.11 if char == ENTER else .065)


def wait_marker(process, log, marker):
    started = time.monotonic()
    while True:
        lines = log.read_bytes().splitlines() if log.exists() else []
        if marker.encode("ascii") in lines:
            return
        failure = next((line for line in lines if line.startswith(b"FAIL ")), None)
        if failure or process.poll() is not None or time.monotonic() - started > 240:
            raise RuntimeError(f"waiting for {marker}: {failure or 'QEMU exited or timed out'}")
        time.sleep(.1)


def qemu_boot(phase, args, vars_file, disk, run, env, *, steps=None, expected_flags=None):
    if steps is None:
        steps = STEPS[phase]
    if expected_flags is None:
        expected_flags = 9 if phase == 3 else 1
    stderr = run / f"boot{phase}-stderr.txt"
    log = run / f"boot{phase}-raw.log"
    # QEMU key/value options escape literal commas as a double comma.
    drive_path = lambda path: str(path).replace(",", ",,")
    options = [str(args.qemu), "-L", str(args.qemu.parent / "share"), "-machine", "q35,accel=tcg",
               "-cpu", "max", "-m", "256", "-smp", "1", "-nic", "none", "-display", "none",
               "-monitor", "none", "-qmp", "stdio", "-serial", "none", "-debugcon", "file:" + str(log),
               "-global", "isa-debugcon.iobase=0x402", "-device", "isa-debug-exit,iobase=0xf4,iosize=4",
               "-drive", "if=pflash,format=raw,unit=0,readonly=on,file=" + drive_path(args.ovmf_code),
               "-drive", "if=pflash,format=raw,unit=1,file=" + drive_path(vars_file),
               "-drive", "if=none,id=boot,format=raw,readonly=on,file=" + drive_path(disk), "-device", "qemu-xhci,id=xhci",
               "-device", "usb-storage,bus=xhci.0,drive=boot,bootindex=1",
               "-object", "rng-builtin,id=testrng", "-device", "virtio-rng-pci,rng=testrng"]
    with stderr.open("wb") as err:
        with subprocess.Popen(options, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, cwd=run,
                              env=env, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as process:
            try:
                qmp = QMP(process)
                for name, keys in steps:
                    wait_marker(process, log, "STEP " + name)
                    print(f"boot {phase}  {name}", flush=True)
                    time.sleep(.5)
                    qmp.type_keys(keys)
                    wait_marker(process, log, "DONE " + name)
                require(process.wait(timeout=60) == 33, f"unexpected QEMU exit on boot {phase}")
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=15)
    lines = log.read_text(encoding="ascii", errors="replace").splitlines()
    selected = [line for line in lines if line.startswith(("PHASE ", "PASS ", "FAIL ", "FROZEN_PROVIDER_FLAGS ",
                                                            "STEP ", "DONE ", "CHECKS ", "SAGE_CYCLE_"))]
    count = sum(line.startswith("PASS ") for line in selected)
    require(selected.count(f"PHASE {phase}") == 1 and selected[-2:] == [f"CHECKS {count}", "SAGE_CYCLE_PASS"] and
            not any(line.startswith("FAIL ") for line in selected), "inconsistent guest result")
    for tag in ("STEP ", "DONE "):
        require([l[len(tag):] for l in selected if l.startswith(tag)] == [k for k, _ in steps],
                "unexpected console operations")
    require(selected.count(f"FROZEN_PROVIDER_FLAGS {expected_flags}") == 1, "unexpected frozen-provider flags")
    name = f"boot{phase}.log"
    (run / name).write_bytes(("\n".join(selected) + "\n").encode("ascii"))
    return {"boot": phase, "checks": count, "qemu_exit": 33, "cold_frozen_provider_flags": expected_flags,
            "keyboard_steps": [s for s, _ in steps], "guest_log": name, "guest_log_sha256": file_hash(run / name)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("zig", "qemu", "ovmf-code", "ovmf-vars", "review-zip", "scratch"):
        parser.add_argument("--" + name, type=lambda s: Path(s).resolve(), required=True)
    args = parser.parse_args()
    require(file_hash(args.ovmf_code) == OVMF_CODE and file_hash(args.ovmf_vars) == OVMF_VARS,
            "OVMF CODE/VARS do not match the reviewed templates")
    require(".tmp-codex" in args.scratch.parts, "choose a project-local .tmp-codex scratch directory")
    if os.name == "nt":
        require(args.scratch.drive.casefold() != "c:", "choose scratch on the project drive")
    args.scratch.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="run-",dir=args.scratch))
    print(f"run directory {run}", flush=True)
    (run / "tmp").mkdir()
    env = os.environ.copy()
    for variable, suffix in {
        "TMP":"tmp", "TEMP":"tmp", "TMPDIR":"tmp", "ZIG_GLOBAL_CACHE_DIR":"zig-global",
        "ZIG_LOCAL_CACHE_DIR":"zig-local", "CARGO_TARGET_DIR":"cargo-target", "CARGO_HOME":"cargo-home",
        "GOCACHE":"go-cache", "GOMODCACHE":"go-mod", "GARBLE_CACHE":"garble-cache", "PIP_CACHE_DIR":"pip-cache",
        "UV_CACHE_DIR":"uv-cache", "npm_config_cache":"npm-cache", "XDG_CACHE_HOME":"xdg-cache",
    }.items():
        env[variable] = str(run / suffix)
    frozen = provider_from(args.review_zip)
    app = build_app(args.zig, run, env)
    disk = run / "readonly-boot.img"
    disk.write_bytes(fat_image(app.read_bytes(), frozen))
    disk_hash = file_hash(disk)
    vars_file = run / "live-vars.fd"
    shutil.copyfile(args.ovmf_vars,vars_file)
    before = OVMF_VARS
    results = []
    for phase in range(1,5):
        require(file_hash(vars_file) == before, "the live VARS copy changed between virtual machines")
        report = qemu_boot(phase,args,vars_file,disk,run,env)
        snapshot = run / f"boot{phase}-after.fd"
        shutil.copyfile(vars_file,snapshot)
        after = file_hash(vars_file)
        require(after == file_hash(snapshot) and after != before, "VARS checkpoint missing or corrupt")
        report.update(vars_before_sha256=before,vars_after_sha256=after)
        results.append(report)
        before = after
        print(f"PASS boot {phase}: {report['checks']} checks", flush=True)
    require(file_hash(disk) == disk_hash and file_hash(args.ovmf_code) == OVMF_CODE and
            file_hash(args.ovmf_vars) == OVMF_VARS, "read-only test inputs changed")
    def version(tool, flag):
        return subprocess.check_output([str(tool), flag], text=True, env=env).splitlines()[0]
    summary = {
        "board":"ASUS Pro WS W790E-SAGE SE", "firmware":"1904 NATIVE12", "result":"PASS",
        "executed_qemu_processes":len(results), "total_checks":sum(r["checks"] for r in results),
        "tool_versions":{"zig":version(args.zig,"version"),"qemu":version(args.qemu,"--version")},
        "review_zip_sha256":ZIP_HASH, "review_image_sha256":IMAGE_HASH, "frozen_provider_sha256":PROVIDER_HASH,
        "ovmf_code_sha256":OVMF_CODE, "initial_vars_sha256":OVMF_VARS, "final_vars_sha256":before,
        "read_only_boot_media_sha256":disk_hash, "source_archive_sha256":file_hash(HERE / "native12-source.zip"),
        "frozen_source_members_sha256":FROZEN, "fixture_source_sha256":file_hash(HERE / "lifecycle.c"),
        "runner_sha256":file_hash(Path(__file__)), "fixture_efi_sha256":file_hash(app), "boots":results,
        "binary_provider_scope":"UEFI LoadImage and StartImage, protocol ABI, cold flags and rejection of unowned operations.",
        "lifecycle_scope":"Separate test application links the seven pinned NATIVE12 source members, drives its console UI through the standard emulated keyboard and writes the same credential variable through real OVMF Runtime Services.",
        "write_failure":"On an existing variable the test adapter requests an attribute change. OVMF returns EFI_INVALID_PARAMETER and the UI reports AP_STORAGE_FAILED; both change and clear preserve the previous credential.",
        "hardware_tested":False, "asus_native_browser_executed":False,
    }
    (run / "result.json").write_bytes((json.dumps(summary,indent=2) + "\n").encode("utf-8"))
    print(f"PASS {summary['total_checks']} checks in {len(results)} boots, result {run / 'result.json'}")


if __name__ == "__main__":
    main()

"""Run the CAP-extracted W790E 1904 Provider's credential core in three OVMF processes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import struct
import subprocess
import sys
import tempfile
from uuid import UUID
from zipfile import ZipFile

from capsule_check import EXTRACTOR_SHA256, digest, extract, require

HERE = Path(__file__).resolve().parent
FEATURE = HERE.parent
EFI_NAME = "AiTweakerNativeProvider1904.UNSIGNED.review.efi"
CORE = ("ap_init", "ap_session_begin", "ap_session_end", "ap_can_enter", "ap_unlock",
        "ap_set_password", "ap_clear_password", "ap_cancel")
OBJECTS = ("provider", "password_core", "password_crypto", "services", "owner", "entry", "ui", "cpu_entropy", "hii", "policy")
LINK = ["/nodefaultlib", "/machine:x64", "/dynamicbase", "/fixed:no", "/nxcompat", "/timestamp:0"]
CODE_HASH = "33090cc07675baa5190d9f1e84bf5176b33bcbfa9bacac522961150cdb6dbb2a"
VARS_HASH = "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e"
TEST_GUID = UUID("39b4be19-1c2c-47d7-88d2-aa7c3f234912").bytes_le
TEST_NAME = "W790EReadbackCoreTest\0".encode("utf-16le")


def extract_and_relink(args, work, env):
    sys.path.insert(0, str(args.pydeps))
    import pefile
    require(pefile.__version__ == "2024.8.26", "build's PE checksum library")
    manifest = json.loads(args.readback.read_bytes())
    cap_hash = digest(args.cap.read_bytes())
    require(cap_hash == manifest["sha256"] and args.cap.name == "PWW790SG.CAP", "candidate identity")
    with ZipFile(args.extractor_zip) as archive:
        tool = archive.read("UEFIExtract.exe")
    require(digest(tool) == EXTRACTOR_SHA256, "extractor digest")
    exe = work / "UEFIExtract.exe"
    exe.write_bytes(tool)
    pe = extract(exe, args.cap, work / "cap-extraction", ["Provider"])["Provider"]
    linked = args.build / "provider/build"
    source = args.build / "provider/source"
    record = json.loads((linked / "build.json").read_bytes())
    require(pe == (linked / EFI_NAME).read_bytes() and digest(pe) == record["efi_sha256"] and
            digest(pe) == manifest["components"]["Provider"]["sha256"], "CAP Provider differs from compiled EFI")
    for name in ("password_core.h", "efi.h"):
        require(digest((source / name).read_bytes()) == record["sources"][name], "credential/UEFI ABI " + name)
    objects = [linked / (name + ".obj") for name in OBJECTS]
    for obj in objects:
        require(digest(obj.read_bytes()) == record["objects"][obj.name], "build object " + obj.name)
    relinked = work / EFI_NAME
    new_map = work / "provider.map"
    subprocess.run([args.zig, "lld-link", "/subsystem:efi_boot_service_driver", "/entry:efi_main", *LINK,
                    "/map:" + str(new_map), "/out:" + str(relinked), *objects], cwd=work, env=env, check=True)
    mapped = (linked / "provider.map").read_bytes()
    with pefile.PE(data=relinked.read_bytes()) as rebuilt:
        rebuilt.OPTIONAL_HEADER.CheckSum = rebuilt.generate_checksum()
        require(rebuilt.write() == pe, "independent Provider PE relink and checksum")
    require(new_map.read_bytes() == mapped, "independent map relink")
    header = struct.unpack_from("<I", pe, 60)[0]
    machine, nsects = struct.unpack_from("<HH", pe, header + 4)
    optional = header + 24
    base = struct.unpack_from("<Q", pe, optional + 24)[0]
    size = struct.unpack_from("<I", pe, optional + 56)[0]
    first = optional + struct.unpack_from("<H", pe, header + 20)[0]
    require(pe[header:header+4] == b"PE\0\0" and machine == 0x8664 and
            struct.unpack_from("<H", pe, optional)[0] == 0x20b, "x64 PE32+")
    rvas = {}
    for name in CORE:
        matches = re.findall(r"^\s*([a-fA-F0-9]+):([a-fA-F0-9]+)\s+" + name +
                             r"\s+([a-fA-F0-9]{16})\s+password_core\.obj\s*$", mapped.decode(), re.M)
        require(len(matches) == 1, "unique symbol from password_core.obj: " + name)
        sec, offset, va = (int(value, 16) for value in matches[0])
        require(0 < sec <= nsects, "PE section number")
        section = first + (sec - 1) * 40
        extent, start, raw_size = struct.unpack_from("<III", pe, section + 8)
        flags = struct.unpack_from("<I", pe, section + 36)[0]
        rva = va - base
        require(pe[section:section+5] == b".text" and flags & 0x20000000 and
                rva == start + offset and 0 <= offset < min(extent, raw_size) and rva < size,
                "named core entry inside the original executable section: " + name)
        rvas[name] = rva
    return pe, cap_hash, digest(mapped), size, rvas


def guest(args, work, env, pe, size, rvas, passwords):
    def array(row):
        return "{" + ",".join(str(byte) for byte in row) + "}"
    header = [f"#define PROVIDER_BYTES {len(pe)}u", f"#define PROVIDER_IMAGE_SIZE {size}u"]
    header += [f"#define RVA_{name} {offset}u" for name, offset in rvas.items()]
    for alias, value in zip(("a", "b"), passwords):
        header.append(f"static const uint8_t test_{alias}[] = {array(value)};")
    header.append("static const uint8_t test_salts[][32] = {" +
                  ",".join(array(secrets.token_bytes(32)) for _ in range(3)) + "};")
    (work / "readback_inputs.h").write_text("\n".join(header) + "\n", encoding="ascii")
    (work / "readback-provider.bin").write_bytes(pe)
    (work / "provider_blob.S").write_text('.section .rdata,"dr"\n.p2align 4\n.globl readback_provider\n'
                                         'readback_provider: .incbin "readback-provider.bin"\n', encoding="ascii")
    common = [args.zig, "clang", "-target", "x86_64-unknown-windows-msvc", "-c"]
    def command(cmd):
        subprocess.run(cmd, cwd=work, env=env, check=True)
    command([*common, "-nostdinc", "-isystem", args.zig.parent / "lib/include", "-I", work,
             "-I", args.build / "provider/source", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
             "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe",
             "-fshort-wchar", HERE / "readback_core.c", "-o", "guest.obj"])
    command([*common, "provider_blob.S", "-o", "blob.obj"])
    media = work / "media"
    output = media / "EFI/BOOT/BOOTX64.EFI"
    output.parent.mkdir(parents=True)
    command([args.zig, "lld-link", "/subsystem:efi_application", "/entry:efi_main", *LINK,
             "/out:" + str(output), "guest.obj", "blob.obj"])
    return media


def active_record(data):
    locator = struct.Struct("<HBxI28xII16s")
    header = struct.unpack_from("<H", data, 48)[0]
    end = header + struct.unpack_from("<I", data, header + 16)[0]
    pos = (header + 31) & ~3
    require(pos < end <= len(data), "OVMF variable store bounds")
    records = []
    while data[pos:pos+2] != b"\xff\xff":
        require(pos + locator.size <= end, "OVMF variable header bounds")
        marker, state, attrs, namesize, size, guid = locator.unpack_from(data, pos)
        name = pos + locator.size
        value = name + namesize
        require(marker == 0x55aa and namesize >= 2 and value + size <= end, "OVMF variable extent")
        if guid == TEST_GUID and data[name:value] == TEST_NAME and state == 0x3f:
            require(attrs == 3 and size == 128, "private record attributes and size")
            records.append(data[value:value+size])
        pos = (value + size + 3) & ~3
    require(len(records) <= 1, "more than one active private record")
    return records[0] if records else None


def boot(args, work, env, media, private_vars, phase):
    log = work / f"guest-{phase}.log"
    def drive(path):
        return str(path).replace(",", ",,")
    fat = json.dumps({"driver": "vvfat", "dir": str(media), "read-only": True, "node-name": "testdisk", "fat-type": 16})
    cmd = [args.qemu, "-L", args.qemu.parent / "share", "-machine", "q35,accel=tcg", "-cpu", "max",
           "-smp", "1", "-m", "256", "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "none",
           "-debugcon", "file:" + str(log), "-global", "isa-debugcon.iobase=0x402", "-no-reboot",
           "-device", "isa-debug-exit,iobase=0xf4,iosize=4", "-drive",
           "if=pflash,format=raw,unit=0,readonly=on,file=" + drive(args.code), "-drive",
           "if=pflash,format=raw,unit=1,file=" + drive(private_vars), "-blockdev", fat, "-device", "qemu-xhci,id=xhci",
           "-device", "usb-storage,bus=xhci.0,drive=testdisk,bootindex=1"]
    print(f"Starting independent QEMU process {phase}", flush=True)
    result = subprocess.run(cmd, cwd=work, env=env, timeout=600,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    lines = [line for line in log.read_text(encoding="ascii", errors="replace").splitlines() if line.startswith("READBACK ")]
    require(result.returncode == 33 and lines.count(f"READBACK PHASE {phase}") == 1 and
            lines[-1:] == ["READBACK COMPLETE"] and not any(" FAIL " in line for line in lines),
            "unexpected guest exit or record transition: " + str(lines[-8:]))
    return [line.removeprefix("READBACK PASS ") for line in lines if line.startswith("READBACK PASS ")]


def run(args, work):
    temp = work / "tmp"
    temp.mkdir()
    env = dict(os.environ, TMP=str(temp), TEMP=str(temp), TMPDIR=str(temp), ZIG_GLOBAL_CACHE_DIR=str(work / "zig-global"),
               ZIG_LOCAL_CACHE_DIR=str(work / "zig-local"), PYTHONDONTWRITEBYTECODE="1", PIP_CACHE_DIR=str(work / "pip"),
               UV_CACHE_DIR=str(work / "uv"))
    pe, cap_hash, map_hash, size, rvas = extract_and_relink(args, work, env)
    guest_source_hash = digest((HERE / "readback_core.c").read_bytes())
    passwords = tuple(secrets.token_hex(8).encode("ascii") for _ in range(2))
    require(passwords[0] != passwords[1], "A and B must be different")
    media = guest(args, work, env, pe, size, rvas, passwords)
    private_vars = work / "private-vars.fd"
    template = args.vars.read_bytes()
    require(digest(template) == VARS_HASH and digest(args.code.read_bytes()) == CODE_HASH and
            active_record(template) is None, "known OVMF pair with absent private record")
    shutil.copyfile(args.vars, private_vars)
    steps = []
    previous = None
    for phase in (1, 2, 3):
        before = digest(private_vars.read_bytes())
        passed = boot(args, work, env, media, private_vars, phase)
        data = private_vars.read_bytes()
        rec = active_record(data)
        require(rec and rec[:12] == b"AITWKP01\x01\x00\x80\x00" and hashlib.sha256(rec[:96]).digest() == rec[96:],
                "independent credential header and checksum")
        mode, algorithm, rounds, generation = struct.unpack_from("<IIIQ", rec, 12)
        if phase == 1:
            require((mode, algorithm, rounds, generation) == (1, 1, 600000, 2), "changed record and generation")
            verified = [hashlib.pbkdf2_hmac("sha256", pw, rec[32:64], rounds) == rec[64:96] for pw in passwords]
            require(verified == [False, True], "host pflash verification must reject A and accept B")
        else:
            require((mode, algorithm, rounds, generation) == (0, 0, 0, 3) and rec[32:96] == bytes(64),
                    "cleared record and generation")
            if phase == 3:
                require(previous == rec, "clear record must survive cold start unchanged")
        previous = rec
        steps.append({"boot": phase, "qemu_exit": 33, "checks": passed, "private_vars_before_sha256": before,
                      "private_vars_after_sha256": digest(data), "record_generation": generation, "enabled": bool(mode)})
        print(f"Passed process {phase}, {len(passed)} checks", flush=True)
    require(digest(args.vars.read_bytes()) == VARS_HASH and digest(args.code.read_bytes()) == CODE_HASH and
            cap_hash == digest(args.cap.read_bytes()) and digest((HERE / "readback_core.c").read_bytes()) == guest_source_hash,
            "read-only source changed during test")
    return {"result": "PASS", "board": "ASUS Pro WS W790E-SAGE SE", "version": "1904", "cap_sha256": cap_hash,
            "provider_sha256": digest(pe), "relinked_map_sha256": map_hash, "provider_rvas": {k: hex(v) for k, v in rvas.items()},
            "guest_source_sha256": guest_source_hash, "runner_sha256": digest(Path(__file__).read_bytes()),
            "extractor_sha256": EXTRACTOR_SHA256,
            "ovmf_code_sha256": CODE_HASH, "initial_vars_sha256": VARS_HASH, "qemu_processes": len(steps), "boots": steps,
            "initiator": "Isolated QEMU guest application, programmatic calls on its own AP_CORE via the normal UEFI-loaded CAP Provider.",
            "provider_execution": "UEFI driver entry and the listed credential core functions, including the original credential KDF, session, authorization and commit decisions.",
            "fixture": "Private variable GUID and callbacks for OVMF write/readback, host-generated disposable A/B and salts, and simulated monotonic time. Host checked the active pflash record against A and B after the change.",
            "asus_native_browser": "Not exercised by this fixture. Password confirmation, physical key input, tab routing and OEM administrator context require separate evidence.",
            "hardware_tested": False}


def main():
    root = Path.cwd()
    cache = root / ".tmp-codex/W790E-SAGE-SE"
    tools = cache / "tools"
    qemu = tools / "qemu"
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--build", required=True, type=Path, help="completed build run containing provider/build and provider/source")
    ap.add_argument("--cap", type=Path, default=FEATURE / "candidate/PWW790SG.CAP")
    ap.add_argument("--readback", type=Path, default=FEATURE / "readback.json")
    ap.add_argument("--extractor-zip", type=Path, default=root / "local/BIOS-build-inputs/tools/UEFIExtract_NE_A75_win64.zip")
    ap.add_argument("--zig", type=Path, default=tools / "zig-x86_64-windows-0.14.1/zig.exe")
    ap.add_argument("--pydeps", type=Path, default=tools / "pefile-2024.8.26")
    ap.add_argument("--qemu", type=Path, default=qemu / "qemu-system-x86_64.exe")
    ap.add_argument("--code", type=Path, default=qemu / "share/edk2-x86_64-code.fd")
    ap.add_argument("--vars", type=Path, default=qemu / "share/edk2-i386-vars.fd")
    ap.add_argument("--scratch", type=Path, default=cache / "optional-readback-core")
    ap.add_argument("--report", type=Path, default=HERE / "readback-core-result.json")
    args = ap.parse_args()
    for key, path in vars(args).items():
        setattr(args, key, path.resolve())
    require(".tmp-codex" in args.scratch.parts and (os.name != "nt" or args.scratch.drive.upper() != "C:"),
            "project-local test scratch")
    args.scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="run-", dir=args.scratch) as work:
        result = run(args, Path(work))
    args.report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print("PASS", result["cap_sha256"], args.report)


if __name__ == "__main__":
    main()

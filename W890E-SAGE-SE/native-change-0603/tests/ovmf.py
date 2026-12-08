"""Verify the change action against OVMF's real HII and persistent variables."""
import hashlib
from pathlib import Path
import re
import shutil
import subprocess

from build_component import compile_flags
from build_support import BOARD
from fixture_record import seed


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def boot(qemu, code, variables, esp, work, env, phase):
    log = work / (phase + ".log")
    argv = [qemu, "-L", qemu.parent / "share", "-machine", "q35,accel=tcg", "-cpu", "max",
            "-m", "512", "-smp", "1", "-nic", "none", "-display", "none", "-monitor", "none",
            "-serial", "none", "-no-reboot", "-debugcon", f"file:{log}",
            "-global", "isa-debugcon.iobase=0x402", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x4",
            "-device", "virtio-rng-pci", "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,unit=1,file={variables}",
            "-drive", f"if=none,id=esp,format=raw,readonly=on,file=fat:{esp}",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=esp,removable=on,bootindex=1"]
    before = digest(variables)
    proc = subprocess.run(argv, cwd=work, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=180)
    lines = log.read_text("ascii", errors="replace").splitlines() if log.is_file() else []
    checks = [line[5:] for line in lines if line.startswith("PASS ")]
    if proc.returncode != 33 or f"END {phase}" not in lines or not checks or any(
            line.startswith("FAIL ") for line in lines):
        raise RuntimeError(f"Guest {phase} exit {proc.returncode}\n" + "\n".join(lines[-18:]) +
                           "\n" + proc.stderr.decode(errors="replace")[-400:])
    return {"phase": phase, "checks": checks, "VARS_before": before, "VARS_after": digest(variables)}


def enrollment_test_inputs():
    source = (BOARD / "tests/ovmf/carrier.c").read_text(encoding="utf-8")
    inputs = []
    for symbol in ("OLD_TEST", "NEW_TEST"):
        match = re.search(r'^#define ' + symbol + r' "([A-Za-z0-9_.-]{8,128})"\s*$', source, re.M)
        if not match:
            raise ValueError("Unexpected enrollment fixture declaration")
        inputs.append(match[1])
    return inputs


def build_guest(zig, work, env, lib, baseline, package, dest, from_enrollment=False):
    dest.mkdir(parents=True, exist_ok=True)
    (work / "single-action.hii").write_bytes(package)
    (work / "hii.S").write_text('.section .rdata,"dr"\n.p2align 3\n.globl test_package\n'
                                'test_package:\n.incbin "single-action.hii"\n', encoding="ascii")
    # These two values exist only for this disposable public fixture.
    a, b = enrollment_test_inputs()
    header = f'#define TEST_A "{a}"\n#define TEST_B "{b}"\n'
    if from_enrollment:
        header += "#define W890_EXISTING_ENROLLMENT 1\n"
    else:
        header += "static const uint8_t seed_a[] = {" + ",".join(map(str, seed(True, a))) + "};\n"
    (work / "guest-input.h").write_text(header, encoding="ascii")
    here = Path(__file__).resolve().parent
    app = dest / "BOOTX64.EFI"
    for argv in ([zig, "clang", *compile_flags(zig), "-I", here.parent, "-I", work, "-c",
                  here / "guest.c", "-o", "guest.obj"],
                 [zig, "clang", "-target", "x86_64-unknown-windows-msvc", "-c", "hii.S", "-o", "hii.obj"],
                 [zig, "lld-link", "/subsystem:efi_application", "/entry:efi_main", "/nodefaultlib",
                  "/machine:x64", "/dynamicbase", "/fixed:no", "/nxcompat", "/timestamp:0", "/opt:ref",
                  "/out:" + str(app), "guest.obj", "stock.obj", "hii.obj", lib, baseline]):
        subprocess.run(argv, cwd=work, env=env, check=True)
    return app


def run_pair(zig, qemu, share, work, env, lib, baseline, package):
    # Use the same board-pinned OVMF code/template as the inherited regressions.
    from run_ovmf import CODE_HASH, VARS_HASH, checked_file
    code, template = share / "edk2-x86_64-code.fd", share / "edk2-i386-vars.fd"
    checked_file(code, CODE_HASH)
    checked_file(template, VARS_HASH)
    variables = work / "VARS.fd"
    shutil.copyfile(template, variables)
    esp = work / "esp"
    build_guest(zig, work, env, lib, baseline, package, esp / "EFI/BOOT")
    results = [boot(qemu, code, variables, esp, work, env, phase) for phase in ("change", "cold")]
    checked_file(template, VARS_HASH)
    if not (results[0]["VARS_before"] == VARS_HASH and
            results[0]["VARS_after"] == results[1]["VARS_before"] != VARS_HASH):
        raise ValueError("OVMF private VARS chain mismatch")
    return {"qemu": subprocess.check_output([qemu, "--version"], env=env, text=True).splitlines()[0],
            "code_sha256": CODE_HASH, "template_sha256": VARS_HASH,
            "services": "OVMF HII Database/Strings, ConfigAccess discovery, pool, GOP, EFI Get/SetVariable",
            "inputs": "scripted page, platform login and keys, initial private A record",
            "checked_assertions": sum(len(boot["checks"]) for boot in results), "cold_boots": results}

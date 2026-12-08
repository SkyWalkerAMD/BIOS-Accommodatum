"""Build the QEMU-only x64 EFI carrier and cold-boot a single private VARS image."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import time


HERE = Path(__file__).resolve().parent
BOARD = HERE.parents[1]
sys.path.insert(0, str(BOARD))
from build_component import build_library, compile_flags
from build_support import PROJECT, SCRATCH, environment, find_zig

CAP_PACKAGE = "75a727401471a17eeec7d8f96547332faf38a58dfae30750a1f81117a230b4fa"
CODE_HASH = "33090cc07675baa5190d9f1e84bf5176b33bcbfa9bacac522961150cdb6dbb2a"
VARS_HASH = "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e"
PHASES = ("enroll", "old_after_interruption", "new_after_change", "committed_before_readback", "cleared")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def checked_file(path, digest):
    if sha(path) != digest:
        raise ValueError(f"Unexpected SHA-256 for {path.name}")


def resolve_tool(option, env_name, candidates):
    for item in [option, os.environ.get(env_name), *candidates]:
        if item:
            path = Path(item)
            if path.is_file():
                return path.resolve()
    raise SystemExit(f"Set {env_name} or pass its command-line option")


def inert_text(pe_path, dest, expected_sha, text_length):
    """Expose only PE headers and the original .text bytes as non-executed data."""
    checked_file(pe_path, expected_sha)
    pe = pe_path.read_bytes()
    nt = struct.unpack_from("<I", pe, 0x3c)[0]
    sections = struct.unpack_from("<H", pe, nt+6)[0]
    size_optional = struct.unpack_from("<H", pe, nt+20)[0]
    headers = struct.unpack_from("<I", pe, nt+24+60)[0]
    if not 0 < headers <= 4096:
        raise ValueError("Unexpected PE headers")
    table = nt+24+size_optional
    for n in range(sections):
        section = table+40*n
        if pe[section:section+8] == b".text\0\0\0":
            virtual, rva, raw_size, raw = struct.unpack_from("<IIII", pe, section+8)
            if (rva != 4096 or virtual != text_length or raw_size < virtual or raw+virtual > len(pe)):
                raise ValueError("Unexpected .text extent")
            dest.write_bytes(pe[:headers].ljust(4096, b"\0") + pe[raw:raw+virtual])
            return
    raise ValueError("Missing PE .text")


def build(zig, work, env):
    library = build_library(zig, work, env)
    version = subprocess.check_output([zig, "version"], text=True, env=env).strip()
    flags = compile_flags(zig)
    objects = []
    for source in [HERE / "hii_fixture.c", HERE / "publication.c", HERE / "carrier.c"]:
        obj = work / f"guest-{source.stem}.obj"
        subprocess.run([zig, "clang", *flags, "-c", source, "-o", obj], cwd=work, env=env, check=True)
        objects.append(obj)
    app = work / "W890MenuFlow.QEMU_ONLY.efi"
    subprocess.run([zig, "lld-link", "/subsystem:efi_application", "/entry:efi_main",
                    "/nodefaultlib", "/machine:x64", "/dynamicbase", "/fixed:no", "/nxcompat",
                    "/timestamp:0", "/opt:ref", f"/out:{app}", *objects, library], cwd=work, env=env, check=True)
    return app, library, version


def boot(qemu, code, variables, esp, work, env, phase, timeout, phases=PHASES):
    log = work / f"phase-{phase}.log"
    args = [qemu, "-L", qemu.parent / "share", "-machine", "q35,accel=tcg", "-cpu", "max",
            "-m", "512", "-smp", "1", "-nic", "none", "-display", "none", "-monitor", "none",
            "-serial", "none", "-no-reboot", "-debugcon", f"file:{log}",
            "-global", "isa-debugcon.iobase=0x402", "-device", "isa-debug-exit,iobase=0xf4,iosize=0x4",
            "-device", "virtio-rng-pci", "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={code}",
            "-drive", f"if=pflash,format=raw,unit=1,file={variables}",
            "-drive", f"if=none,id=esp,format=raw,readonly=on,file=fat:{esp}",
            "-device", "qemu-xhci", "-device", "usb-storage,drive=esp,removable=on,bootindex=1"]
    before = sha(variables)
    start = time.monotonic()
    print(f"Starting cold boot {phase + 1}/{len(phases)} ({phases[phase]})", flush=True)
    result = subprocess.run(args, cwd=work, stdin=subprocess.DEVNULL, capture_output=True, env=env,
                            timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    lines = log.read_text("ascii", errors="replace").splitlines()
    prefix = "W890 PASS "
    checks = [line[len(prefix):] for line in lines if line.startswith(prefix)]
    expected = f"W890 COLD_BOOT {phases[phase]}"
    if result.returncode != 33 or not checks or expected not in lines or any("W890 FAIL" in s for s in lines):
        tail = "\n".join(lines[-16:])
        raise RuntimeError(f"Cold boot {phase + 1} exited {result.returncode}:\n{tail}\n"
                           + result.stderr.decode("utf-8", errors="replace")[-400:])
    print(f"  guest checks passed: {len(checks)}", flush=True)
    return dict(phase=phases[phase], guest_exit=result.returncode, checks=checks,
                seconds=round(time.monotonic()-start, 2), vars_before_sha256=before,
                vars_after_sha256=sha(variables))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", type=Path, help="Zig 0.14.1 executable or W890E_ZIG")
    parser.add_argument("--qemu", type=Path, help="QEMU executable or W890E_QEMU")
    parser.add_argument("--ovmf-dir", type=Path, help="directory containing the pinned OVMF pflash pair")
    parser.add_argument("--stock", type=Path, help="original 0603 CAP or a ZIP containing it")
    parser.add_argument("--package", type=Path, help="optionally cross-check a previously extracted HII package")
    parser.add_argument("--out", type=Path, help="output directory for the carrier and guest results")
    parser.add_argument("--timeout", type=int, default=420, help="timeout in seconds per cold boot")
    args = parser.parse_args()
    SCRATCH.mkdir(parents=True, exist_ok=True)
    out = (args.out or SCRATCH / "ovmf-delivery").resolve()
    zig = args.zig.resolve(strict=True) if args.zig else find_zig()
    qemu = resolve_tool(args.qemu, "W890E_QEMU", [shutil.which("qemu-system-x86_64"),
        PROJECT / "local/BIOS-build-inputs/tools/qemu-11.1.0/qemu-system-x86_64.exe"])
    firmware = args.ovmf_dir or (qemu.parent / "share")
    code = (firmware / "edk2-x86_64-code.fd").resolve()
    template = (firmware / "edk2-i386-vars.fd").resolve()
    checked_file(code, CODE_HASH)
    checked_file(template, VARS_HASH)
    with tempfile.TemporaryDirectory(prefix="ovmf-", dir=SCRATCH) as temp:
        work = Path(temp)
        env = environment(work)
        esp = work / "esp"
        efi_boot = esp / "EFI/BOOT"
        efi_boot.mkdir(parents=True)
        package = esp / "W890LAB.PKG"
        stock = args.stock.resolve() if args.stock else PROJECT / "local/BIOS-firmware/W890E-SAGE-SE-latest-local-progress.zip"
        setup, tse = work / "stock-setup.bin", work / "stock-amitse.bin"
        subprocess.run([sys.executable, "-B", BOARD / "verify-stock.py", stock, "--package-out", package,
                        "--setup-out", setup, "--tse-out", tse], cwd=work, env=env, check=True, stdout=subprocess.DEVNULL)
        checked_file(package, CAP_PACKAGE)
        if args.package:
            checked_file(args.package, CAP_PACKAGE)
        inert_text(setup, esp / "SETUP.PRF", "c1cf9d755c2ea043d44f19fdf4009cf8b12b03f85e8939034de19ee18251b72e", 174073)
        inert_text(tse, esp / "AMITSE.PRF", "43f80bf738e0b1101431b7319a8a9c0060655e708f22f5b6379620aee862e6fe", 597466)
        app, library, zig_version = build(zig, work, env)
        shutil.copyfile(app, efi_boot / "BOOTX64.EFI")
        variables = work / "VARS.fd"
        shutil.copyfile(template, variables)
        qemu_version = subprocess.check_output([qemu, "--version"], env=env, text=True).splitlines()[0]
        phases = [boot(qemu, code, variables, esp, work, env, i, args.timeout) for i in range(len(PHASES))]
        chain = [VARS_HASH] + [item["vars_after_sha256"] for item in phases[:-1]]
        if chain != [item["vars_before_sha256"] for item in phases]:
            raise ValueError("Cold boot VARS chain broken")
        checked_file(template, VARS_HASH)
        checked_file(code, CODE_HASH)
        checked_file(efi_boot / "BOOTX64.EFI", sha(app))
        checked_file(package, CAP_PACKAGE)
        report = {"board": "ASUS Pro WS W890E-SAGE SE", "stock_version": "0603", "status": "PASS",
                  "scope": "Real OVMF HII Database/String/ConfigAccess discovery and variable services; Management04 publishes and rolls back with verified inert stock PE headers/text and simulated LoadedImage metadata/window. Source-level menu observations, ConfigAccess calls, keyboard and platform password callback are scripted.",
                  "native_0603_identity_bytes_checked": True, "management04_publish_and_rollback": True,
                  "native_asus_setup_executed": False, "physical_board_tested": False,
                  "zig": zig_version, "qemu": qemu_version, "qemu_sha256": sha(qemu),
                  "ovmf_code_sha256": CODE_HASH, "template_vars_sha256": VARS_HASH,
                  "stock_hii_package_sha256": CAP_PACKAGE, "efi_sha256": sha(app),
                  "component_sha256": sha(library),
                  "efi_file": app.name, "cold_boots": phases,
                  "checks": sum(len(item["checks"]) for item in phases)}
        out.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(app, out / app.name)
        (out / "ovmf-results.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"PASS | {len(phases)} cold boots | {report['checks']} guest checks | {out}", flush=True)


if __name__ == "__main__":
    main()

"""Build and test the change-only 0603 owner integration using local inputs."""
import argparse
from importlib import import_module
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
BASE = BOARD if (BOARD / "verify-stock.py").is_file() else BOARD / "0603-menu"
TEST = HERE / "tests"
sys.path[:0] = [str(BASE), str(BOARD / "inputs-0603"), str(TEST), str(BASE / "tests/ovmf")]
from build_component import compile_flags
from build_support import environment, find_zig
from form import build_package
from ovmf import run_pair
from stock_dispatch import build_stock_test

stock = import_module("verify-stock")
ROOT = next(p for p in (BOARD, *BOARD.parents) if (p / ".git").exists())
SCRATCH = ROOT / ".tmp-codex" / "w890e-password-change"
LIBRARY = "W890PasswordChange0603.lib"
HII_FILE = "W890SecurityChange0603.hii"
BASE_SHA = "0311af73f74d19a3e7ad1e69b981db8cd7127b7daf109ec3feb2a455ed67a21a"
CASES = ("missing", "disabled", "guards", "wrong", "mismatch", "cancel", "reject",
         "false-success", "unreadable", "change", "cold")


def run(argv, work, env):
    subprocess.run(argv, cwd=work, env=env, check=True)


def library(zig, work, env):
    obj = work / "change.obj"
    run([zig, "clang", *compile_flags(zig), "-c", HERE / "change.c", "-o", obj.name], work, env)
    data = bytearray(obj.read_bytes())
    stock.require(struct.unpack_from("<H", data)[0] == 0x8664, "Expected x64 change object")
    data[4:8] = bytes(4)
    obj.write_bytes(data)
    run([zig, "lib", "/machine:x64", "/WX", "/out:" + LIBRARY, obj.name], work, env)
    return work / LIBRARY


def test_image(zig, work, env, lib, baseline):
    common = [zig, "lld-link", "/dll", "/noentry", "/nodefaultlib", "/machine:x64", "/timestamp:0"]
    run([*common, "/opt:noref", "/out:owner-link-check.dll",
         "/wholearchive:" + str(lib), "/wholearchive:" + str(baseline)], work, env)
    profile = {"setup_sha": bytes.fromhex(stock.SETUP_SHA), "tse_sha": bytes.fromhex(stock.TSE_SHA),
               "formset": stock.FORMSET.bytes_le}
    (work / "profile.h").write_text("".join(
        f"static const uint8_t {name}[] = {{{','.join(map(str, data))}}};\n"
        for name, data in profile.items()), encoding="ascii")
    for source in [TEST / "fixture.c", BASE / "tests/host/console.c"]:
        run([zig, "clang", *compile_flags(zig), "-I", HERE, "-I", work, "-c", source,
             "-o", source.stem + ".obj"], work, env)
    run([zig, "clang", "-target", "x86_64-unknown-windows-msvc", "-c", "stock.S", "-o", "stock.obj"],
        work, env)
    dll = work / "dispatch-test.dll"
    run([*common, "/out:" + dll.name, "/export:w890_menu_open", "/export:w890_menu_check",
         "/export:w890_menu_invalidate", "fixture.obj", "console.obj", "stock.obj", lib, baseline],
        work, env)
    for image in [dll, work / "owner-link-check.dll"]:
        data = image.read_bytes()
        pe = struct.unpack_from("<I", data, 60)[0]
        stock.require(data[pe:pe+4] == b"PE\0\0" and stock.u16(data, pe+4) == 0x8664 and
                      struct.unpack_from("<II", data, pe+24+120) == (0, 0), "Unexpected PE/imports")
    return dll


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path,
                        default=ROOT / "local/BIOS-firmware/W890E-SAGE-SE-latest-local-progress.zip")
    parser.add_argument("--zig", type=Path)
    parser.add_argument("--qemu", type=Path, help="qemu-system-x86_64")
    parser.add_argument("--ovmf-dir", type=Path, help="directory containing the board-pinned OVMF files")
    parser.add_argument("--host-only", action="store_true", help="skip the two OVMF boots")
    parser.add_argument("--out", type=Path, default=SCRATCH / "results")
    args = parser.parse_args()
    if os.name != "nt" or struct.calcsize("P") != 8 or not __debug__:
        raise SystemExit("Run with x64 Windows Python and assertions enabled")
    cached = ROOT / ".tmp-codex/W790E-SAGE-SE/tools/zig-x86_64-windows-0.14.1/zig.exe"
    zig = args.zig or os.environ.get("W890E_ZIG") or (cached if cached.is_file() else find_zig())
    zig = Path(zig).resolve(strict=True)
    baseline = BASE / "artifacts/W890MenuFlow0603.lib"
    stock.require(stock.sha(baseline.read_bytes()) == BASE_SHA, "Baseline component SHA-256 mismatch")
    setup, tse = stock.stock_drivers(args.stock)
    original, identity = stock.package_profile(setup, tse)
    hii, forms = build_package(original)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="build-", dir=SCRATCH) as temp:
        work = Path(temp)
        env = environment(work)
        version = subprocess.check_output([zig, "version"], cwd=work, env=env, text=True).strip()
        stock.require(version == "0.14.1", "Reproduction requires Zig 0.14.1")
        abi = build_stock_test(setup, tse, work / "stock.S")
        lib = library(zig, work, env)
        dll = test_image(zig, work, env, lib, baseline)
        boots = []
        for case in CASES:
            record = work / (("changed" if case in ("change", "cold") else case) + ".record")
            result = subprocess.check_output([sys.executable, "-B", TEST / "boots.py", BASE,
                                              case, dll, record], cwd=work, env=env, text=True)
            boots.append(json.loads(result))
        guest = None
        if not args.host_only:
            default_qemu = ROOT / ".tmp-codex/W790E-SAGE-SE/tools/qemu/qemu-system-x86_64.exe"
            configured = args.qemu or os.environ.get("W890E_QEMU")
            executable = configured or (default_qemu if default_qemu.is_file() else shutil.which("qemu-system-x86_64"))
            if not executable:
                raise SystemExit("Pass --qemu with the local qemu-system-x86_64 executable")
            qemu = Path(executable).resolve(strict=True)
            guest = run_pair(zig, qemu, args.ovmf_dir or qemu.parent / "share", work, env, lib, baseline, hii)
        report = {"status": "PASS", "model": identity["model"], "version": identity["version"],
                  "baseline_commit": "8d59b1bce1630f7f40a68480061c84b5f5dfb053",
                  "stock_cap_sha256": identity["cap_sha256"], "zig": version,
                  "base_library_sha256": BASE_SHA, "owner_library": lib.name,
                  "owner_library_bytes": lib.stat().st_size, "owner_library_sha256": stock.sha(lib.read_bytes()),
                  "whole_archive_import_free_link": True, "owner_package": HII_FILE,
                  "hii": forms, "oem_dispatch_test": abi,
                  "input_origin": "host-scripted keys, browser page, platform login and UEFI services",
                  "fresh_host_processes": len(boots), "checks": sum(len(b["checks"]) for b in boots),
                  "boots": boots, "ovmf": guest, "native_setup_boot_or_hardware": "not run",
                  "modified_capsule": None}
        args.out.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(lib, args.out / lib.name)
        (args.out / HII_FILE).write_bytes(hii)
        (args.out / "validation.json").write_bytes((json.dumps(report, indent=2) + "\n").encode())
        print(f"PASS | {report['checks']} host checks in {len(boots)} processes | "
              f"{guest['checked_assertions'] if guest else 0} OVMF checks | {lib.name} {report['owner_library_sha256']}")


if __name__ == "__main__":
    main()

"""Build the W890E 0603 x64 menu and credential library for a firmware owner."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from build_support import SCRATCH, SOURCE, environment, find_zig


UNITS = (
    "password/core/password_core.c",
    "password/core/password_crypto.c",
    "password/provider/provider.c",
    "password/w890_management.c",
    "password/w890_policy.c",
    "password_runtime02/source/services.c",
    "password_runtime02/source/record_store.c",
    "password_runtime02/source/ui.c",
    "password_runtime02/source/cpu_entropy.c",
    "management_live04/dispatch.c",
    "management_live04/bridge.c",
    "management_live04/identity.c",
    "management_live04/package.c",
    "management_live04/publisher.c",
    "menu_flow/menu.c",
    "menu_flow/package.c",
)


def compile_flags(zig):
    return ["-target", "x86_64-unknown-windows-msvc", "-nostdinc",
            "-isystem", str(zig.parent / "lib/include"), "-I", str(SOURCE),
            "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-ffreestanding",
            "-fno-builtin", "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe",
            "-ffunction-sections", "-fdata-sections", "-fshort-wchar"]


def build_library(zig, work, env):
    flags = compile_flags(zig)
    objects = []
    for filename in UNITS:
        source = SOURCE / filename
        obj = filename.removesuffix(".c").replace("/", "_") + ".obj"
        subprocess.run([zig, "clang", *flags, "-c", source, "-o", obj],
                       cwd=work, env=env, check=True)
        raw = bytearray((work / obj).read_bytes())
        if len(raw) < 20 or struct.unpack_from("<H", raw)[0] != 0x8664:
            raise ValueError(f"Expected x64 COFF in {obj}")
        # COFF TimeDateStamp is build metadata. Archive members must also be
        # named relative to work so the release does not depend on its path.
        raw[4:8] = bytes(4)
        (work / obj).write_bytes(raw)
        objects.append(obj)
    lib = work / "W890MenuFlow0603.lib"
    subprocess.run([zig, "lib", "/machine:x64", "/WX", "/out:" + lib.name, *objects],
                   cwd=work, env=env, check=True)
    listing = subprocess.check_output([zig, "lib", "/list", lib.name],
                                      cwd=work, env=env, text=True).splitlines()
    if sorted(listing) != sorted(objects):
        raise ValueError("Unexpected x64 library member list")
    return lib


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=SCRATCH / "component",
                        help="output directory for the x64 library and its build report")
    args = parser.parse_args()
    zig = find_zig()
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH, prefix="build-") as scratch:
        work = Path(scratch)
        env = environment(work)
        archive = build_library(zig, work, env)
        # Link every member against the others without an EFI entrypoint or
        # test services. A missing symbol or CRT dependency must fail here.
        dll = work / "link-check.dll"
        subprocess.run([zig, "lld-link", "/dll", "/noentry", "/nodefaultlib", "/machine:x64",
                        "/opt:noref", "/timestamp:0", "/wholearchive:" + archive.name,
                        "/out:" + dll.name], cwd=work, env=env, check=True)
        data = dll.read_bytes()
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<II", data, pe + 24 + 120) != (0, 0):
            raise ValueError("Library link check expected an import-free PE32+")
        report = {
            "board": "ASUS Pro WS W890E-SAGE SE", "version": "0603",
            "artifact": archive.name, "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
            "size": archive.stat().st_size, "units": list(UNITS), "machine": "x86-64",
            "zig": subprocess.check_output([zig, "version"], cwd=work, env=env, text=True).strip(),
            "whole_archive_link_check": "PASS", "import_directory": [0, 0],
        }
        args.out.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(archive, args.out / archive.name)
        (args.out / "component.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"{archive.name}  {report['sha256']}")


if __name__ == "__main__":
    main()

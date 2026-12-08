"""Build the board-profiled x64 UEFI application with Zig 0.14.1 and Python 3.11+."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess

from board_profile import c_profile, profile_from_setup
from verify_baseline import METADATA, require, stock_cap, unpack_setup

HERE = Path(__file__).resolve().parent
EFI_NAME = "W890-SAGE-0603-AiTweaker-VM.efi"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compiler_environment(zig, work):
    work.mkdir(parents=True, exist_ok=True)
    temp = work / "tmp"
    temp.mkdir(exist_ok=True)
    env = os.environ.copy()
    env.update({key: str(temp) for key in ("TEMP", "TMP", "TMPDIR")})
    caches = {"ZIG_LOCAL_CACHE_DIR": "zig-local", "ZIG_GLOBAL_CACHE_DIR": "zig-global",
              "CARGO_HOME": "cargo-home", "CARGO_TARGET_DIR": "cargo-target",
              "GOCACHE": "go-build", "GOMODCACHE": "go-mod", "GARBLE_CACHE": "garble-cache",
              "UV_CACHE_DIR": "uv-cache", "PIP_CACHE_DIR": "pip-cache", "npm_config_cache": "npm-cache"}
    env.update({key: str(work / name) for key, name in caches.items()})
    version = subprocess.check_output([str(zig), "version"], env=env, text=True).strip()
    require(version == "0.14.1", "This build was qualified with Zig 0.14.1")
    return env


def link_app(zig, work, sources, name):
    env = compiler_environment(zig, work)
    flags = ["-target", "x86_64-unknown-windows-msvc", "-nostdinc",
             "-isystem", str(zig.parent / "lib/include"), "-I", str(HERE / "password"), "-I", str(work),
             "-I", str(HERE / "ui"),
             "-std=c11", "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
             "-mno-red-zone", "-mno-stack-arg-probe", "-fshort-wchar", "-Wall", "-Wextra", "-Werror"]
    objects = []
    for source in sources:
        obj = work / (source.stem + ".obj")
        subprocess.run([str(zig), "clang", *flags, "-c", str(source), "-o", str(obj)], env=env, check=True)
        objects.append(str(obj))
    efi = work / name
    subprocess.run([str(zig), "lld-link", "/subsystem:efi_application", "/entry:efi_main",
                    "/nodefaultlib", "/machine:x64", "/dynamicbase", "/fixed:no", "/nxcompat",
                    "/timestamp:0", "/out:" + str(efi), *objects], env=env, check=True)
    data = efi.read_bytes()
    pe = struct.unpack_from("<I", data, 0x3c)[0]
    optional = pe + 24
    require(data[pe:pe + 4] == b"PE\0\0" and struct.unpack_from("<H", data, pe + 4)[0] == 0x8664,
            "Expected an x64 PE")
    require(struct.unpack_from("<H", data, optional)[0] == 0x20b and
            struct.unpack_from("<H", data, optional + 68)[0] == 10, "Expected a PE32+ EFI application")
    require(struct.unpack_from("<I", data, pe + 8)[0] == 0, "Non-deterministic PE timestamp")
    for directory in (1, 4):
        require(struct.unpack_from("<II", data, optional + 112 + 8 * directory) == (0, 0),
                "Unexpected imports or image signatures")
    return efi


def build(zig, firmware, work):
    work.mkdir(parents=True, exist_ok=True)
    profile = profile_from_setup(unpack_setup(stock_cap(firmware)))
    (work / "sage_profile.h").write_bytes(c_profile(profile).encode("ascii"))
    (work / "board_profile.json").write_bytes((json.dumps(profile, indent=2) + "\n").encode())
    sources = [HERE / path for path in (
        "password/password_core.c", "password/password_crypto.c", "password/w890_store.c",
        "ui/gate.c", "ui/vm.c", "ui/main.c")]
    efi = link_app(zig, work, sources, EFI_NAME)
    report = {"model": profile["model"], "version": profile["version"],
              "stock_cap_sha256": profile["cap_sha256"], "compiler": "Zig 0.14.1",
              "artifact": efi.name, "artifact_type": "unsigned x64 EFI application, QEMU/OVMF test frontend",
              "bytes": efi.stat().st_size, "sha256": sha(efi), "board_profile_sha256": sha(work / "board_profile.json"),
              "protected_form_count": len(profile["protected_forms"])}
    (work / "build.json").write_bytes((json.dumps(report, indent=2) + "\n").encode())
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", type=Path, required=True, help="path to Zig 0.14.1 executable")
    parser.add_argument("--firmware", type=Path, default=HERE / "baseline" / METADATA["firmware"]["zip_name"])
    parser.add_argument("--work", type=Path, default=Path(".tmp-codex/W890-SAGE/build"))
    args = parser.parse_args()
    print(json.dumps(build(args.zig.resolve(), args.firmware.resolve(), args.work.resolve()), indent=2))

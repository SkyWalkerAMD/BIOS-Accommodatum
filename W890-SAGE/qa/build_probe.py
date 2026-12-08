"""Build the fault-injection EFI application from the same C store and VM services."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


HERE = Path(__file__).resolve().parent
TRACK = HERE.parent
OUTPUT = "W890-SAGE-0603-QA-WriteFailure.efi"
sys.path.insert(0, str(TRACK))
from board_profile import c_profile, profile_from_setup
from verify_baseline import METADATA, stock_cap, unpack_setup


def build_probe(zig, firmware, work):
    work.mkdir(parents=True, exist_ok=True)
    temp = work / "tmp"
    temp.mkdir(exist_ok=True)
    names = {
        "ZIG_LOCAL_CACHE_DIR": "zig-local", "ZIG_GLOBAL_CACHE_DIR": "zig-global",
        "CARGO_TARGET_DIR": "cargo-target", "CARGO_HOME": "cargo-home",
        "GOCACHE": "go-build", "GOMODCACHE": "go-mod", "GARBLE_CACHE": "garble-cache",
        "UV_CACHE_DIR": "uv-cache", "PIP_CACHE_DIR": "pip-cache", "npm_config_cache": "npm-cache",
    }
    env = os.environ.copy()
    env.update({k: str(temp) for k in ("TEMP", "TMP", "TMPDIR")})
    env.update({k: str(work / v) for k, v in names.items()})
    version = subprocess.check_output([str(zig), "version"], text=True, env=env).strip()
    if version != "0.14.1":
        raise ValueError("The verified probe compiler is Zig 0.14.1")
    profile = profile_from_setup(unpack_setup(stock_cap(firmware)))
    (work / "sage_profile.h").write_bytes(c_profile(profile).encode("ascii"))
    sources = [TRACK / "password" / f for f in ("password_core.c", "password_crypto.c", "w890_store.c")]
    sources.extend([TRACK / "ui" / f for f in ("gate.c", "vm.c", "main.c")])
    sources.append(HERE / "fault_probe.c")
    flags = [
        "-target", "x86_64-unknown-windows-msvc", "-nostdinc",
        "-isystem", str(zig.parent / "lib/include"), "-I", str(TRACK / "password"), "-I", str(work),
        "-std=c11", "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-mno-red-zone", "-mno-stack-arg-probe", "-fshort-wchar", "-ffunction-sections",
        "-Wall", "-Wextra", "-Werror",
    ]
    objects = []
    for source in sources:
        obj = work / (source.stem + ".obj")
        # The production entry point and UI dispatch are compiled unchanged.
        # The test builds redirect writes and add an F9 second-owner exercise.
        injection = (["-Dw890_store_init=qa_fault_store_init", "-Dvm_write_sample=qa_fault_write_sample",
                      "-Dvm_key=qa_observer_key"]
                     if source == TRACK / "ui/main.c" else [])
        subprocess.run([str(zig), "clang", *flags, *injection, "-c", str(source), "-o", str(obj)],
                       env=env, check=True)
        objects.append(str(obj))
    target = work / OUTPUT
    subprocess.run([
        str(zig), "lld-link", "/subsystem:efi_application", "/entry:efi_main",
        "/nodefaultlib", "/machine:x64", "/dynamicbase", "/fixed:no", "/nxcompat",
        "/opt:ref", "/timestamp:0", "/out:" + str(target), *objects,
    ], env=env, check=True)
    return target


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--firmware", type=Path, default=TRACK / "baseline" / METADATA["firmware"]["zip_name"])
    args = parser.parse_args()
    target = build_probe(args.zig.resolve(), args.firmware.resolve(), args.work.resolve())
    print(json.dumps({"file": target.name, "type": "QA fault-injection EFI application",
                      "bytes": target.stat().st_size, "sha256": hashlib.sha256(target.read_bytes()).hexdigest()}))

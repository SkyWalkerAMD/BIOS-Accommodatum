"""Replay the 0603 W890E menu checks with Windows x64 Python, Zig and QEMU."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from build_support import BOARD, SCRATCH, environment


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path, help="W890E-SAGE SE 0603 CAP or its ZIP")
    parser.add_argument("--zig", type=Path, help="Zig 0.14.1 (or set W890E_ZIG)")
    parser.add_argument("--qemu", type=Path, help="qemu-system-x86_64 (or set W890E_QEMU)")
    parser.add_argument("--ovmf-dir", type=Path, help="directory with the two tested edk2-*.fd files")
    parser.add_argument("--out", type=Path, default=SCRATCH / "replay")
    args = parser.parse_args()
    stock = args.stock.resolve(strict=True)
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH, prefix="replay-") as session:
        env = environment(Path(session))
        if args.zig:
            env["W890E_ZIG"] = str(args.zig.resolve(strict=True))
        if args.qemu:
            env["W890E_QEMU"] = str(args.qemu.resolve(strict=True))
        ovmf_args = ["--ovmf-dir", args.ovmf_dir.resolve(strict=True)] if args.ovmf_dir else []
        commands = [
            ["verify-stock.py", stock, "--report", out / "stock.json"],
            ["check-offline.py", "--report", out / "offline.json"],
            ["build_component.py", "--out", out],
            ["check_hii.py", stock, "--library", out / "W890MenuFlow0603.lib", "--report", out / "hii.json"],
            ["lock_w890_sage/management_live04/check_native.py", stock, "--library",
             out / "W890MenuFlow0603.lib", "--report", out / "native.json"],
            ["tests/host/run.py", "--report", out / "host.json"],
            ["tests/ovmf/run_ovmf.py", "--stock", stock, "--out", out, *ovmf_args],
        ]
        for script, *options in commands:
            subprocess.run([sys.executable, "-B", BOARD / script, *options], env=env, cwd=BOARD, check=True)
    component = json.loads((out / "component.json").read_bytes())
    hii = json.loads((out / "hii.json").read_bytes())
    guest = json.loads((out / "ovmf-results.json").read_bytes())
    lib_sha = digest(out / "W890MenuFlow0603.lib")
    if not (lib_sha == component["sha256"] == hii["component_sha256"] == guest["component_sha256"]):
        raise SystemExit("The static build, HII readback and OVMF did not use an identical library")
    if digest(out / guest["efi_file"]) != guest["efi_sha256"]:
        raise SystemExit("OVMF EFI image differs from its guest report")
    print(f"Verified component and QEMU-only EFI in {out}")


if __name__ == "__main__":
    main()

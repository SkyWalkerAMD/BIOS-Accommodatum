"""Resolve the offline W890 inputs and keep local extraction and tool caches on the project drive."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
sys.path.insert(0, str(BOARD))
from verify_baseline import METADATA


def first_file(*paths):
    return next((Path(p).resolve() for p in paths if p and Path(p).is_file()), None)


def seven_zip():
    import winreg
    choices = [os.environ.get("W890_7ZIP"), shutil.which("7z")]
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        try:
            with winreg.OpenKey(hive, r"SOFTWARE\7-Zip") as key:
                path = Path(winreg.QueryValueEx(key, "Path")[0])
                choices.extend([path / "7z.exe", Path(path.anchor) / "7-Zip/7z.exe"])
        except OSError:
            pass
    if os.environ.get("ProgramFiles"):
        choices.append(Path(os.environ["ProgramFiles"]) / "7-Zip/7z.exe")
    return first_file(*choices)


def resolve(args, parser):
    worktree = next((p for p in HERE.parents if (p / ".git").exists()), Path.cwd())
    root = next((p for p in (worktree, *HERE.parents, Path.cwd()) if (p / "local/BIOS-build-inputs").is_dir()),
                worktree)
    args.work = (args.work or root / ".tmp-codex/W890-SAGE-native02/run").resolve()
    args.work.mkdir(parents=True, exist_ok=True)
    tmp = args.work / "tmp"
    tmp.mkdir(exist_ok=True)
    for key in ("TEMP", "TMP", "TMPDIR"):
        os.environ[key] = str(tmp)
    for key, folder in (("UV_CACHE_DIR","uv-cache"), ("PIP_CACHE_DIR","pip-cache"),
                        ("npm_config_cache","npm-cache"), ("CARGO_HOME","cargo-home"),
                        ("CARGO_TARGET_DIR","cargo-target"), ("GOCACHE","go-build"),
                        ("GOMODCACHE","go-mod"), ("GARBLE_CACHE","garble-cache")):
        os.environ[key] = str(args.work / folder)
    args.firmware = args.firmware or first_file(BOARD / "baseline" / METADATA["firmware"]["zip_name"],
        root / "local/tracks/W890-SAGE/baseline" / METADATA["firmware"]["zip_name"])
    args.zig = args.zig or first_file(os.environ.get("W890_ZIG"), shutil.which("zig"))
    if not args.zig:
        args.zig = next((p for p in (root / "local/BIOS").glob("*/analysis/*/work/tools/zig-*-0.14.1/zig.exe")),
                        None)
    bindir = args.qemu_dir or os.environ.get("W890_QEMU_DIR")
    exe = "qemu-system-x86_64.exe" if os.name == "nt" else "qemu-system-x86_64"
    args.qemu = first_file(Path(bindir) / exe) if bindir else first_file(shutil.which(exe))
    if bindir and not args.qemu:
        parser.error("The selected QEMU directory does not contain " + exe)
    if not args.qemu and os.name == "nt":
        destination = args.work / "tools/qemu"
        args.qemu = first_file(destination / exe)
        if not args.qemu and args.firmware and args.zig:
            package = root / "local/BIOS-build-inputs/tools/uefi-vm-downloads/qemu-w64-setup-20260811.exe"
            seven = seven_zip()
            if seven and package.is_file():
                with package.open("rb") as src:
                    actual = hashlib.file_digest(src, "sha512").hexdigest()
                if actual != ("5bcf9eed634e8575a37b74f445af41a2fe4106da512d0c30c368301d4c105037"
                              "fdfab40a5287367a28a957624cddebbc8c07e16c88ab6634f554cdf3d16bf543"):
                    parser.error("Unexpected offline QEMU installer")
                subprocess.run([str(seven), "x", "-y", "-o" + str(destination), str(package),
                                exe, "*.dll", "share/*"], check=True, stdout=subprocess.DEVNULL)
                args.qemu = first_file(destination / exe)
    if not args.firmware or not args.zig or not args.qemu:
        parser.error("Supply the offline inputs with --firmware, --zig and --qemu-dir")
    args.zig, args.firmware = args.zig.resolve(), args.firmware.resolve()
    share = args.qemu.parent / "share"
    args.code = args.code or share / "edk2-x86_64-code.fd"
    args.code_ia32 = args.code_ia32 or share / "edk2-i386-code.fd"
    args.vars_template = args.vars_template or share / "edk2-i386-vars.fd"
    return args

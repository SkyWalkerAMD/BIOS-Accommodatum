"""Rebuild the A5710 0603 Security subpage review CAP and run the checks on its extracted files."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
PROJECT = BOARD.parents[2] if (BOARD.parent.name, BOARD.parents[1].name) == ("tracks", "local") else BOARD.parent
CACHE = PROJECT / ".tmp-codex"
BOARD_CACHE = CACHE / "W890-SAGE"
MENU = BOARD / "native-menu-0603"
CAP_NAME = "A5710-0603-SUBPAGE-OFFLINE-REVIEW.CAP"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build_from_stock(stock, zig, vfr, extractor_zip, work):
    work.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="run-", dir=work))
    print(f"A5710 reproduction directory: {run}", flush=True)
    temp = run / "tmp"
    temp.mkdir()
    env = os.environ.copy()
    env.update(dict.fromkeys(("TMP", "TEMP", "TMPDIR"), str(temp)))
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1",
               UV_CACHE_DIR=str(run / "uv-cache"), PIP_CACHE_DIR=str(run / "pip-cache"))
    # Private checkouts record the locations of their existing offline Python packages.
    paths_file = BOARD_CACHE / "tools/menu-python-paths.txt"
    if paths_file.is_file():
        paths = paths_file.read_text(encoding="utf-8").splitlines()
        env["PYTHONPATH"] = os.pathsep.join(filter(None, [*paths, env.get("PYTHONPATH")]))

    def execute(script, *options):
        subprocess.run([sys.executable, "-B", script, "--stock", stock, *options],
                       cwd=run, env=env, check=True)

    menu = run / "native-menu"
    components = run / "components"
    capsule = run / "capsule" / CAP_NAME
    extracted = run / "extracted"
    reports = run / "reports"
    reports.mkdir()
    execute(MENU / "build_menu.py", "--zig", zig, "--vfr", vfr,
            "--work", run / "build-native-menu", "--out", menu)
    execute(HERE / "build_subpage.py", "--zig", zig, "--vfr", vfr, "--menu-inputs", menu,
            "--work", run / "build-subpage", "--out", components)
    execute(HERE / "build_capsule.py", "--components", components, "--out", capsule.parent)
    execute(HERE / "read_capsule.py", "--cap", capsule, "--extractor-zip", extractor_zip,
            "--expected", components, "--work", run / "extractor", "--out", extracted,
            "--report", reports / "readback.json")
    execute(HERE / "verify_resources.py", "--out", extracted, "--report", reports / "resources.json")
    execute(HERE / "replay_subpage.py", "--out", extracted, "--probe-dir", components,
            "--report", reports / "navigation.json")
    execute(HERE / "check_tabs.py", "--review", capsule, "--legacy-zig", zig, "--work", run / "tabs",
            "--report", reports / "tabs.json")
    execute(HERE / "check_stock_controls.py", "--out", extracted,
            "--browser", extracted / "A5710-0603-AMITSE.pe", "--report", reports / "stock-controls.json")
    execute(HERE / "check_status.py", "--out", extracted, "--probe-dir", components,
            "--cap-report", reports / "readback.json", "--zig", zig, "--work", run / "status",
            "--report", reports / "status.json")

    calculated = sha256(capsule)
    readback = json.loads((reports / "readback.json").read_text(encoding="utf-8"))
    if readback["review_cap"]["sha256"] != calculated:
        raise ValueError("The CAP differs from the independently extracted image")
    published = HERE / CAP_NAME
    if published.is_file():
        if sha256(published) != calculated:
            raise ValueError("The rebuilt CAP differs from the published review CAP")
        print("Published CAP matches the independent rebuild.", flush=True)
    print(f"{calculated}  {capsule}", flush=True)
    print(f"Readback, menu and navigation reports: {reports}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, epilog=(
        "Windows x64 with Python 3.11+, pefile 2024.8.26, edk2-basetools 0.1.53, "
        "Unicorn 2.1.4, Capstone 5.0.7 and cryptography 50.0.2. "
        "The offline count-only probe is built separately from the policy driver in the CAP."))
    parser.add_argument("--stock", type=Path, default=BOARD / "baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP",
                        help="Original A5710 0603 ZIP or CAP")
    parser.add_argument("--zig", type=Path, default=CACHE / "W790E-SAGE-SE/tools/zig-x86_64-windows-0.14.1/zig.exe",
                        help="Zig 0.14.1 Windows x64 executable")
    parser.add_argument("--vfr", type=Path, default=BOARD_CACHE / "tools/VfrCompile.exe",
                        help="Board-qualified TianoCore VfrCompile.exe")
    parser.add_argument("--extractor-zip", type=Path,
                        default=PROJECT / "local/BIOS-build-inputs/tools/UEFIExtract_NE_A75_win64.zip",
                        help="UEFIExtract NE A75 Windows x64 ZIP")
    parser.add_argument("--work", type=Path, default=BOARD_CACHE / "reproduce",
                        help="Parent of a fresh build and readback directory per invocation")
    args = parser.parse_args()
    for name, value in (("--stock", args.stock), ("--zig", args.zig), ("--vfr", args.vfr),
                        ("--extractor-zip", args.extractor_zip)):
        if not value.is_file():
            parser.error(f"Supply {name} with a path to an existing file (checked {value})")
    build_from_stock(*(path.resolve() for path in (args.stock, args.zig, args.vfr, args.extractor_zip, args.work)))


if __name__ == "__main__":
    main()

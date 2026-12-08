"""Rebuild and independently verify the A5710 menu resources twice under the project cache."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
FILES = ("A5710-0603-Setup.hii", "A5710-0603-AMITSESetupData.spf", "A5710-0603-Setup-menu.pe",
         "readback.json", "selection.json")


def run():
    root = Path(subprocess.check_output(["git", "-C", str(HERE), "rev-parse", "--show-toplevel"],
                                        text=True).strip())
    cache = root / ".tmp-codex"
    tools = cache / "W890-SAGE/tools"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=BOARD / "baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP")
    parser.add_argument("--work", type=Path, default=cache / "W890-SAGE/reproduce-native-menu")
    parser.add_argument("--zig", type=Path, default=cache / "W790E-SAGE-SE/tools/zig-x86_64-windows-0.14.1/zig.exe")
    parser.add_argument("--vfr", type=Path, default=tools / "VfrCompile.exe")
    args = parser.parse_args()
    work = args.work.resolve()
    temp = work / "tmp"
    temp.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(dict.fromkeys(("TEMP", "TMP", "TMPDIR"), str(temp)))
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1", UV_CACHE_DIR=str(work/"uv-cache"),
               PIP_CACHE_DIR=str(work/"pip-cache"))
    # Local offline installations may specify one site-packages directory per line.
    # With the pinned dependencies installed in Python no path file is needed.
    paths_file = tools / "menu-python-paths.txt"
    paths = paths_file.read_text(encoding="utf-8").splitlines() if paths_file.is_file() else []
    env["PYTHONPATH"] = os.pathsep.join(filter(None, [*paths, env.get("PYTHONPATH")]))
    stock = args.stock.resolve()

    def execute(script, *arguments):
        subprocess.run([sys.executable, "-B", script, *arguments], check=True, env=env)

    for name in ("a", "b"):
        dest = work / name
        execute(HERE / "build_menu.py", "--stock", stock, "--work", dest/"build", "--out", dest,
                "--zig", args.zig.resolve(), "--vfr", args.vfr.resolve())
        pair = ("--stock", stock, "--hii", dest/FILES[0], "--spf", dest/FILES[1], "--image", dest/FILES[2])
        execute(HERE / "verify_menu.py", *pair, "--report", dest/FILES[3])
        execute(HERE / "check_selection.py", *pair, "--report", dest/FILES[4])
    for name in FILES:
        built = (work/"a"/name).read_bytes()
        if built != (work/"b"/name).read_bytes() or built != (HERE/name).read_bytes():
            raise ValueError("Independent rebuild or published file differs: " + name)
        print(f"{hashlib.sha256(built).hexdigest()}  {name}", flush=True)

    for script, reference, expected, extra in (
        (BOARD/"security-action/check_counter.py", BOARD/"security-action/counter.json",
         "48cbc40a4d8035ef298a974d5fa09ecf6e572059be0d8138434b6fc6c66b55a6", ()),
        (BOARD/"oem-integration/check_factory_session.py", BOARD/"oem-integration/results/factory-session.json",
         "e67b27069a0b66f1d4ace38599785d49e730dbd8ed34fd9431bfe094c40e8f6c",
         ("--review-package", BOARD/"oem-integration/W890-SAGE-0603-Security-review.hii")),
    ):
        report = work / reference.name
        execute(script, "--stock", stock, *extra, "--report", report)
        data = report.read_bytes()
        # Older JSON reports can be checked out with CRLF on Windows.
        if hashlib.sha256(data).hexdigest() != expected or data != reference.read_bytes().replace(b"\r\n", b"\n"):
            raise ValueError("Factory regression differs: " + reference.name)


if __name__ == "__main__":
    run()

"""Build the A5710 offline review capsule twice and verify it against the published readback."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
CAP_NAME = "A5710-0603-MENU-OFFLINE-REVIEW.CAP"


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def main():
    root = Path(subprocess.check_output(["git", "-C", str(HERE), "rev-parse", "--show-toplevel"],
                                        text=True).strip())
    cache = root / ".tmp-codex" / "W890-SAGE"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=HERE.parent / "baseline/Pro-WS-W890-SAGE-ASUS-0603.ZIP")
    parser.add_argument("--extractor-zip", type=Path,
                        default=root / "local/BIOS-build-inputs/tools/UEFIExtract_NE_A75_win64.zip")
    parser.add_argument("--work", type=Path, default=cache / "reproduce-capsule-menu")
    args = parser.parse_args()
    stock, extractor, work = (p.resolve() for p in (args.stock, args.extractor_zip, args.work))
    temp = work / "tmp"
    temp.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env.update(dict.fromkeys(("TEMP", "TMP", "TMPDIR"), str(temp)))
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTHONUTF8="1", UV_CACHE_DIR=str(work/"uv-cache"),
               PIP_CACHE_DIR=str(work/"pip-cache"))
    paths = cache / "tools/menu-python-paths.txt"
    if paths.is_file():
        local = paths.read_text(encoding="utf-8").splitlines()
        env["PYTHONPATH"] = os.pathsep.join(filter(None, [*local, env.get("PYTHONPATH")]))

    def run(script, *arguments):
        subprocess.run([sys.executable, "-B", HERE/script, *arguments], check=True, env=env)

    expected = sha256(HERE / CAP_NAME)
    readback = (HERE / "readback.json").read_bytes()
    for name in ("a", "b"):
        dest = work / name
        run("build_review.py", "--stock", stock, "--out", dest)
        if sha256(dest / CAP_NAME) != expected:
            raise ValueError("Rebuilt capsule differs from the published capsule")
        report = dest / "readback.json"
        run("verify_review.py", "--stock", stock, "--cap", dest/CAP_NAME, "--extractor-zip", extractor,
            "--work", temp, "--report", report)
        if report.read_bytes() != readback:
            raise ValueError("Rebuilt capsule readback differs from the published report")
    print(f"{expected}  {CAP_NAME}", flush=True)


if __name__ == "__main__":
    main()

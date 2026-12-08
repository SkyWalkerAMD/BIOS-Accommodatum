"""Replay browser-caller ordering against the published 0603-menu host DLL."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
BOARD = HERE.parents[1]
PROJECT = next((p for p in (BOARD, *BOARD.parents) if (p / ".git").exists()), BOARD)
COMMIT = "d1918d4b5340c6c2a92ad78ef45be4500ef7d583"
BASE_REPORT_SHA = "6986ba23cf7672857e8d639f8f5b7d86a36b3f1667b551549f749c19c357ab64"


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--zig", type=Path, help="Zig 0.14.1 executable")
    cli.add_argument("--baseline", type=Path, help="d1918d4 W890E-SAGE-SE/0603-menu")
    cli.add_argument("--report", type=Path, default=HERE / "visits.json")
    args = cli.parse_args()
    if os.name != "nt" or struct.calcsize("P") != 8 or not __debug__:
        raise SystemExit("Use 64-bit Windows Python with assertions enabled.")
    base = args.baseline or (BOARD / "0603-menu" if (BOARD / "0603-menu").is_dir() else BOARD)
    base = base.resolve()
    data = (base / "validation/host.json").read_bytes()
    if hashlib.sha256(data).hexdigest() != BASE_REPORT_SHA:
        raise ValueError("Unexpected baseline host report")
    published = json.loads(data)
    host = base / "tests/host"
    for name, digest in published["runner_sha256"].items():
        if hashlib.sha256((host / name).read_bytes()).hexdigest() != digest:
            raise ValueError("Unexpected baseline test source: " + name)
    sys.path.insert(0, str(host))
    import run as builder

    scratch = PROJECT / ".tmp-codex/w890e-native0603/trace"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as directory:
        work = Path(directory)
        env = builder.environment(work)
        dll, inputs = builder.build(builder.find_zig(args.zig), work, env)
        digest = builder.sha(dll)
        if inputs != published["compiled_source_sha256"] or digest != published["artifact"]["sha256"]:
            raise ValueError("The trace must execute the published host DLL byte for byte")
        rows = []
        for boot in ("unenrolled", "enabled", "cleared"):
            result = subprocess.check_output(
                [sys.executable, "-B", str(HERE / "visits.py"), boot, str(host), str(dll),
                 str(work / "variable.bin")], cwd=work, env=env, text=True, timeout=90)
            rows.extend(json.loads(result))
        report = {
            "scope": "compiled menu DLL and test browser caller",
            "baseline_commit": COMMIT, "dll_sha256": digest,
            "protected_question": "0x2c28", "fresh_processes": 3,
            "native_asus_render_observed": False, "native_asus_input_dispatch_observed": False,
            "visits": rows,
        }
        result = work / "report.json"
        result.write_bytes((json.dumps(report, indent=2) + "\n").encode())
        args.report.parent.mkdir(parents=True, exist_ok=True)
        result.replace(args.report)
        print(f"PASS | {len(rows)} caller traces | {digest}")


if __name__ == "__main__":
    main()

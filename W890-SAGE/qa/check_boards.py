"""Run the shipped baseline CLI on both original 0603 CAPs and the W890-SAGE ZIP."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


HERE = Path(__file__).resolve().parent
STOCK = "405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e"
FOREIGN = "c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1"
STOCK_ZIP = "4a09919476a7bc8502dc49602751814b986a53697a15a60dfd1581ead5c0c346"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock-zip", type=Path, required=True)
    parser.add_argument("--stock-cap", type=Path, required=True)
    parser.add_argument("--se-cap", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report = {"version": "0603", "model": "ASUS Pro WS W890-SAGE", "cases": []}
    for kind, path, expected, accepted in (
        ("stock_zip", args.stock_zip, STOCK_ZIP, True),
        ("stock_cap", args.stock_cap, STOCK, True),
        ("different_model_se_cap", args.se_cap, FOREIGN, False),
    ):
        with path.open("rb") as src:
            digest = hashlib.file_digest(src, "sha256").hexdigest()
        if digest != expected:
            raise RuntimeError(f"The {kind} fixture has an unexpected SHA-256")
        if kind.endswith("cap") and path.stat().st_size != 67112960:
            raise RuntimeError(f"Unexpected capsule size for {kind}")
        result = subprocess.run(
            [sys.executable, "-B", str(HERE.parent / "verify_baseline.py"), str(path)],
            text=True, capture_output=True, check=False,
        )
        data = json.loads(result.stdout if accepted else result.stderr)
        if data["accepted"] is not accepted or result.returncode != (0 if accepted else 1):
            raise RuntimeError(f"Unexpected validator result for {kind}")
        if accepted:
            if data["cap_sha256"] != STOCK or data["version"] != "0603":
                raise RuntimeError("Validator accepted the wrong image identity")
            refs = {(i["title"], i["form_id"], i["reference_question_id"]) for i in data["menus"]}
            if refs != {("Security", "0x271d", "0x12"), ("Ai Tweaker", "0x2713", "0x3")}:
                raise RuntimeError("Native menu identity differs from W890-SAGE 0603")
        elif "CAP SHA-256" not in data.get("error", ""):
            raise RuntimeError("The SE image must be rejected by board identity")
        report["cases"].append({
            "case": kind, "input": path.name, "bytes": path.stat().st_size,
            "sha256": digest, "expected_acceptance": accepted,
            "exit_code": result.returncode, "observed": data,
        })
    report["passed"] = True
    output = json.dumps(report, indent=2) + "\n"
    if args.report:
        args.report.write_text(output, encoding="utf-8")
    print(output, end="")


if __name__ == "__main__":
    main()

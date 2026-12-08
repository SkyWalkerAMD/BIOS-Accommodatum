"""Compile the relocated W890E 0603 UI sources and run the original host password-core suite."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from build_support import BOARD as TRACK, SCRATCH, SOURCE, environment, find_zig

UI_UNITS = (
    "ui_integration08/bridges08.c",
    "ui_integration08/navigation08.c",
    "ui_integration08/observer08.c",
)
OBSERVERS = (
    "observer_generation08/revision02/observer08r2.c",
    "observer_generation08/revision03/observer08r3.c",
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compile_units(zig, work, env):
    flags = ["-target", "x86_64-unknown-windows-msvc", "-nostdinc", "-isystem", str(zig.parent / "lib/include"),
             "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-fno-omit-frame-pointer",
             "-mno-red-zone", "-mno-stack-arg-probe", "-Wall", "-Wextra", "-Werror", "-std=c11"]
    rows = []
    for rel in (*UI_UNITS, *OBSERVERS):
        src = SOURCE / rel
        obj = work / (src.stem + ".obj")
        options = ["-include", str(SOURCE / "ui_integration08/gate_adapter.h")] if rel in UI_UNITS else []
        subprocess.run([str(zig), "clang", *flags, *options, "-c", str(src), "-o", str(obj)],
                       cwd=work, env=env, check=True)
        raw = obj.read_bytes()
        if len(raw) < 20 or struct.unpack_from("<HH", raw)[0] != 0x8664:
            raise ValueError("Expected an x64 COFF object for " + rel)
        rows.append({"source":rel,"source_sha256":sha(src),"coff_bytes":len(raw)})
    return rows


def run_core(work, env):
    copy = work / "core"
    copy.mkdir()
    for name in ("password_core.c", "password_crypto.c", "password_core.h", "build_core.py", "verify_core.py"):
        shutil.copyfile(SOURCE / "password/core" / name, copy / name)
    subprocess.run([sys.executable, "-B", str(copy / "verify_core.py")], cwd=copy, env=env, check=True,
                   stdout=subprocess.DEVNULL)
    result = json.loads((copy / "test_report.json").read_bytes())
    built = json.loads((copy / "build_report.json").read_bytes())
    if result["status"] != "PASS" or result["assertions"] <= 0 or built["import_directory"] != {"rva":0,"size":0}:
        raise ValueError("Invalid password-core test or import-directory report")
    return {"status":result["status"],"assertions":result["assertions"],"groups":result["groups"],
            "sources":built["sources"],"dll_import_count":0,"storage":"in-memory fixture"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--report", type=Path, default=TRACK / "last-check.json")
    out_path = parser.parse_args().report.resolve()
    if os.name != "nt" or struct.calcsize("P") != 8 or not __debug__:
        raise SystemExit("Use 64-bit Windows Python with assertions enabled.")
    zig = find_zig()
    scratch_parent = SCRATCH
    scratch_parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=scratch_parent, prefix="w890e-sage-se-offline-") as temp:
        work = Path(temp)
        env = environment(work)
        env["W890E_ZIG"] = str(zig)
        version = subprocess.check_output([str(zig), "version"], env=env, text=True).strip()
        absolute_pattern = re.compile(rb'(?m)^[ \t]*#[ \t]*include[ \t]+"(?:[A-Za-z]:[/\\]|[/\\])')
        for src in SOURCE.rglob("*"):
            if src.is_file() and src.suffix in {".c",".h",".inc"} and absolute_pattern.search(src.read_bytes()):
                raise ValueError("Absolute include in " + src.relative_to(SOURCE).as_posix())
        objects = compile_units(zig, work, env)
        core = run_core(work, env)
    report = {"board":"ASUS Pro WS W890E-SAGE SE", "baseline":"0603",
              "completed_utc":datetime.now(timezone.utc).isoformat(), "zig":version,
              "compiled_objects":objects, "password_core":core, "hardware_operations":0,
              "complete_firmware_built":False,"native_asus_setup_executed":False}
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=out_path.parent, prefix=".last-check-",
                                     suffix=".tmp", delete=False) as out:
        pending = Path(out.name)
        try:
            out.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        except BaseException:
            out.close()
            pending.unlink(missing_ok=True)
            raise
    try:
        os.replace(pending, out_path)
    finally:
        pending.unlink(missing_ok=True)
    print(f"PASS | {len(objects)} x64 COFF objects | {core['assertions']} existing password-core assertions")


if __name__ == "__main__":
    main()

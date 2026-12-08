"""Rebuild the W890E 0603 host fixture and run each simulated boot in a fresh process."""
import argparse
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


HERE = Path(__file__).resolve().parent
TRACK = HERE.parents[1]
ROOT = next((p for p in TRACK.parents if (p / ".git").exists()), TRACK)
SOURCE = TRACK / "lock_w890_sage"
BOARD_SOURCES = (
    "menu_flow/menu.c",
    "management_live04/dispatch.c",
    "password/core/password_core.c",
    "password/core/password_crypto.c",
    "password/provider/provider.c",
    "password/w890_management.c",
    "password/w890_policy.c",
    "password_runtime02/source/record_store.c",
    "password_runtime02/source/ui.c",
)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def input_hashes(sources):
    """Record project-owned source and header dependencies for this exact DLL."""
    files = {}
    pending = list(sources)
    while pending:
        path = pending.pop().resolve()
        name = path.relative_to(TRACK).as_posix()
        if name in files:
            continue
        data = path.read_bytes()
        files[name] = hashlib.sha256(data).hexdigest()
        for header in re.findall(rb'^\s*#\s*include\s+"([^"]+)"', data, re.MULTILINE):
            pending.append(path.parent / header.decode())
    return dict(sorted(files.items()))


def environment(work):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
    for name, subdir in {
        "TEMP": "tmp", "TMP": "tmp", "TMPDIR": "tmp", "ZIG_GLOBAL_CACHE_DIR": "zig-global",
        "ZIG_LOCAL_CACHE_DIR": "zig-local", "CARGO_HOME": "cargo-home", "CARGO_TARGET_DIR": "cargo-target",
        "GOCACHE": "go-build", "GOMODCACHE": "go-mod", "GARBLE_CACHE": "garble", "UV_CACHE_DIR": "uv",
        "PIP_CACHE_DIR": "pip", "npm_config_cache": "npm",
    }.items():
        env[name] = str(work / subdir)
    (work / "tmp").mkdir()
    return env


def find_zig(override):
    local = (ROOT / "local/BIOS/Z790-HERO/analysis/hero15_writer_validation_20261118/work/tools"
             / "zig-x86_64-windows-0.14.1/zig.exe")
    for candidate in (override, os.environ.get("W890E_ZIG"), local, shutil.which("zig")):
        if candidate and Path(candidate).is_file():
            return Path(candidate).resolve()
    raise SystemExit("Set W890E_ZIG or pass --zig with the path to Zig 0.14.1.")


def build(zig, work, env):
    flags = ["-target", "x86_64-unknown-windows-msvc", "-nostdinc",
             "-isystem", str(zig.parent / "lib/include"), "-std=c11", "-O2", "-ffreestanding",
             "-fno-builtin", "-fno-stack-protector", "-fno-omit-frame-pointer", "-mno-red-zone",
             "-mno-stack-arg-probe", "-Wall", "-Wextra", "-Werror"]
    inputs = [SOURCE / name for name in BOARD_SOURCES] + [HERE / "console.c", HERE / "fixture.c"]
    hashes = input_hashes(inputs)
    objects = []
    for index, src in enumerate(inputs):
        obj = work / f"{index}-{src.stem}.obj"
        subprocess.run([str(zig), "clang", *flags, "-c", str(src), "-o", str(obj)],
                       cwd=work, env=env, check=True)
        objects.append(str(obj))
    dll = work / "W890E-0603-menu-host-test.dll"
    exports = ["/export:w890_menu_open", "/export:w890_menu_check", "/export:w890_menu_invalidate"]
    subprocess.run([str(zig), "lld-link", "/dll", "/noentry", "/nodefaultlib", "/machine:x64",
                    "/timestamp:0", "/out:" + str(dll), *exports, *objects], cwd=work, env=env, check=True)
    data = dll.read_bytes()
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if (data[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<H", data, pe + 4)[0] != 0x8664 or
            struct.unpack_from("<II", data, pe + 24 + 120) != (0, 0)):
        raise ValueError("Expected import-free x64 test DLL")
    return dll, hashes


def run_boot(case, dll, record, env):
    proc = subprocess.run([sys.executable, "-B", str(HERE / "cases.py"), case, str(dll), str(record)],
                          cwd=dll.parent, env=env, stdout=subprocess.PIPE, text=True, check=True,
                          timeout=120)
    return json.loads(proc.stdout)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--zig", type=Path)
    cli.add_argument("--report", type=Path, default=HERE / "last-result.json")
    args = cli.parse_args()
    if os.name != "nt" or struct.calcsize("P") != 8 or not __debug__:
        raise SystemExit("Run with 64-bit Windows Python, assertions enabled.")
    scratch = ROOT / ".tmp-codex/w890e-0603"
    scratch.mkdir(parents=True, exist_ok=True)
    zig = find_zig(args.zig)
    with tempfile.TemporaryDirectory(dir=scratch, prefix="host-") as directory:
        work = Path(directory)
        env = environment(work)
        dll, sources = build(zig, work, env)
        flow = work / "flow.bin"
        boots = [run_boot("enroll-change", dll, flow, env)]
        changed_record = flow.read_bytes()
        boots.append(run_boot("cold-clear", dll, flow, env))
        boots.append(run_boot("cold-disabled", dll, flow, env))
        for case in ("reject", "session-events", "false-success", "false-success-gop-change",
                     "late-error", "late-error-refresh", "unreadable",
                     "warning", "torn", "external-change", "cold-attributes"):
            record = work / (case + ".bin")
            record.write_bytes(changed_record)
            boots.append(run_boot(case, dll, record, env))
            if case in ("false-success", "late-error", "unreadable", "warning", "torn", "external-change"):
                boots.append(run_boot("cold-" + case, dll, record, env))
        count = sum(len(boot["checks"]) for boot in boots)
        version = subprocess.check_output([str(zig), "version"], env=env, text=True).strip()
        if any(sha(TRACK / name) != digest for name, digest in sources.items()):
            raise RuntimeError("Board sources changed during the run. Rebuild the complete suite.")
        report = {
            "board": "ASUS Pro WS W890E-SAGE SE", "stock_version": "0603", "status": "PASS",
            "assertions": count, "fresh_host_processes": len(boots), "zig": version,
            "artifact": {"name": dll.name, "bytes": dll.stat().st_size, "sha256": sha(dll),
                         "import_directory": [0, 0]},
            "compiled_source_sha256": sources,
            "runner_sha256": {name: sha(HERE / name) for name in ("cases.py", "platform_fixture.py", "run.py")},
            "modelled": ["Windows browser owner and stock ConfigAccess callback",
                         "UEFI graphics, console devices, timers, entropy, GetVariable and SetVariable"],
            "native_asus_setup_executed": False, "hardware_operations": 0, "boots": boots,
        }
        result = work / "report.json"
        result.write_bytes((json.dumps(report, indent=2) + "\n").encode())
        args.report.parent.mkdir(parents=True, exist_ok=True)
        result.replace(args.report)
        print(f"PASS | {count} checks | {len(boots)} fresh processes | DLL {sha(dll)}")


if __name__ == "__main__":
    main()

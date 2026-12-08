"""Rebuild both delivery EFI files, compare their bytes, and replay the published tests offline."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from verify_baseline import METADATA, require, stock_cap

BOARD = Path(__file__).resolve().parent
UI = "W890-SAGE-0603-AiTweaker-VM.efi"
FAULT = "W890-SAGE-0603-QA-WriteFailure.efi"


def reproduce(args):
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    temp = work / "tmp"
    temp.mkdir(exist_ok=True)
    env = os.environ.copy()
    for key in ("TMP", "TEMP", "TMPDIR"):
        env[key] = str(temp)
    for key, directory in (("ZIG_LOCAL_CACHE_DIR", "zig-local"), ("ZIG_GLOBAL_CACHE_DIR", "zig-global"),
                           ("CARGO_TARGET_DIR", "cargo-target"), ("CARGO_HOME", "cargo-home"),
                           ("GOCACHE", "go-build"), ("GOMODCACHE", "go-mod"),
                           ("GARBLE_CACHE", "garble-cache"), ("UV_CACHE_DIR", "uv-cache"),
                           ("PIP_CACHE_DIR", "pip-cache"), ("npm_config_cache", "npm-cache")):
        env[key] = str(work / directory)

    def run(script, *options, json_report=None):
        command = [sys.executable, "-B", str(BOARD / script), *map(str, options)]
        if json_report:
            output = subprocess.check_output(command, cwd=work, env=env)
            value = json.loads(output)
            (work / json_report).write_bytes((json.dumps(value, indent=2) + "\n").encode())
            return value
        subprocess.run(command, cwd=work, env=env, check=True)

    digest = lambda path: hashlib.sha256(path.read_bytes()).hexdigest()
    dependencies = ["--deps", args.unicorn_dir.resolve()] if args.unicorn_dir else []
    vendor_zip = args.stock_zip.resolve()
    zig = args.zig.resolve()
    platform = ["--qemu", args.qemu.resolve(), "--code", args.code.resolve(),
                "--vars-template", args.vars_template.resolve()]
    artifacts = BOARD / "artifacts"
    with tempfile.TemporaryDirectory(dir=temp) as directory:
        cap = Path(directory) / METADATA["firmware"]["cap_name"]
        cap.write_bytes(stock_cap(vendor_zip))
        run("qa/check_boards.py", "--stock-zip", vendor_zip, "--stock-cap", cap,
            "--se-cap", args.se_cap.resolve(), json_report="boards.json")
        run("native/verify_native.py", cap, json_report="native.json")
        run("native/replay_native.py", cap, *dependencies, json_report="replay.json")
        run("password/test_core.py", "--stock", cap, "--zig", zig, "--scratch", work / "core",
            "--report", work / "core.json")
        run("password/test_stale_ui.py", "--stock", cap, "--zig", zig, "--scratch", work / "stale-ui",
            "--report", work / "stale-ui.json")
        for number in (1, 2):
            build = work / f"build-{number}"
            run("build.py", "--zig", zig, "--firmware", cap, "--work", build,
                json_report=f"build-{number}.json")
            run("qa/build_probe.py", "--zig", zig, "--firmware", cap, "--work", build / "fault",
                json_report=f"fault-build-{number}.json")
            for binary in (build / UI, build / "fault" / FAULT):
                require(binary.read_bytes() == (artifacts / binary.name).read_bytes(),
                        binary.name + " differs from the published binary")
        composite = run("native/compose_navigation.py", cap, "--zig", zig,
                        "--work", work / "composition", "--efi", artifacts / UI, *dependencies,
                        json_report="composition.json")
        require(composite["same_object_files_efi_sha256"] == digest(artifacts / UI),
                "Composition replay identified another EFI")
        for kind, script, extra in (
                ("platform", "check_dispatch.py", []),
                ("services", "check_stock_services.py", []),
                ("factory-browser", "check_stock_services.py", ["--include-browser"])):
            run("platform/" + script, "--zig", zig, "--firmware", cap, *platform, *extra,
                "--work", work / kind, json_report=kind + ".json")
    run("qa/run_vm.py", *platform, "--application", artifacts / UI, "--probe", artifacts / FAULT,
        "--work", work / "vm", "--report", work / "vm.json")
    vm = json.loads((work / "vm.json").read_bytes())
    require(vm["artifact"]["sha256"] == digest(artifacts / UI) and
            vm["write_failure_probe"]["sha256"] == digest(artifacts / FAULT),
            "VM reports differ from delivered images")
    return {"reproduced": {name: digest(artifacts / name) for name in (UI, FAULT)},
            "vm_cold_boots": vm["cold_boots"], "reports_directory": str(work)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("stock-zip", "se-cap", "zig", "qemu", "code", "vars-template", "work"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--unicorn-dir", type=Path, help="offline Python module directory for Unicorn 2.1.4")
    print(json.dumps(reproduce(parser.parse_args()), indent=2))

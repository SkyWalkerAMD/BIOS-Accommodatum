"""Test A-to-B storage outcomes with production code and in-process UEFI variable services."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
FEATURE = HERE.parent
BOARD = FEATURE.parent
VALIDATION = BOARD / "validation-20261208" if (BOARD / "validation-20261208").is_dir() else BOARD
sys.path.insert(0, str(VALIDATION / "native-menu"))
import firmware


CASES = (
    "success_confirmed_by_exact_readback",
    "EFI_WRITE_PROTECTED_old_bytes_confirmed",
    "success_reported_but_old_bytes_returned",
    "success_reported_but_readback_differs",
    "success_reported_but_readback_failed",
    "error_reported_after_new_bytes_written",
)
OBJECTS = ("provider.obj", "password_core.obj", "password_crypto.obj")
FIELDS = (
    "status", "mode", "provider_flags", "can_enter", "call_order", "kept_old_until_readback",
    "audited_after_readback", "fixture_valid", "backing_old", "backing_new", "core_old",
    "core_new", "a_status", "b_status",
)
DIGEST = lambda data: hashlib.sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def verify_provider(cap_path, receipt_path, runs):
    cap = cap_path.read_bytes()
    receipt = json.loads(receipt_path.read_bytes())
    cap_hash = DIGEST(cap)
    require(len(cap) == receipt["bytes"] and cap_hash == receipt["sha256"] and
            DIGEST(memoryview(cap)[4096:]) == receipt["body_sha256"], "CAP/readback receipt mismatch")
    payload, = [part for guid, part in firmware.ffs(cap, 0x3181000) if guid == firmware.GUIDS["Provider"]]
    provider, = [section[4:] for kind, section in firmware.sections(payload) if kind == 0x10]
    require(provider[:2] == b"MZ" and receipt["components"]["Provider"] ==
            {"bytes": len(provider), "sha256": DIGEST(provider)}, "invalid final Provider")
    for run in runs:
        build = run / "provider/build"
        image = build / "AiTweakerNativeProvider1904.UNSIGNED.review.efi"
        if not image.is_file() or image.read_bytes() != provider:
            continue
        source = run / "provider/source"
        info = json.loads((build / "build.json").read_bytes())
        require(info["efi_sha256"] == DIGEST(provider), "Provider build receipt mismatch")
        for folder, group in ((source, "sources"), (build, "objects")):
            for name, expected in info[group].items():
                require(DIGEST((folder / name).read_bytes()) == expected, f"build mismatch for {name}")
        return cap_hash, DIGEST(provider), build, source, info
    raise ValueError("rebuild this CAP with build.py; no matching original Provider objects found")


def extract_adapter(path):
    code = path.read_text(encoding="utf-8")
    def exactly_one(prefix):
        line, = [s for s in code.splitlines() if s.startswith(prefix)]
        return line
    declarations = [exactly_one(prefix) for prefix in
                    ("static GUID credential_guid=", "static C16 credential_name[", "static SETVAR persist_variable;")]
    for prefix in ("void *memcpy(", "void *memset(", "int memcmp("):
        declarations.append(exactly_one(prefix))
    start, end = "static AP_READ_RESULT read_record(", "static int entropy("
    require(code.count(start) == code.count(end) == code.count("static int persist_record(") == 1,
            "unexpected services adapter source")
    return "\n".join(declarations) + "\n" + code[code.index(start):code.index(end)]


def compile_fixture(zig, build, source, temp, env):
    (temp / "storage-adapter.inc").write_text(extract_adapter(source / "services.c"), newline="\n")
    obj, dll = temp / "storage_check.obj", temp / "storage_check.dll"
    subprocess.run([zig, "clang", "-target", "x86_64-unknown-windows-msvc", "-nostdinc", "-isystem",
                    zig.parent / "lib/include", "-I", source, "-I", temp, "-O2", "-Wall", "-Wextra", "-Werror",
                    "-std=c11", "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-red-zone",
                    "-mno-stack-arg-probe", "-fshort-wchar", "-c", HERE / "storage_check.c", "-o", obj],
                   env=env, cwd=temp, check=True)
    subprocess.run([zig, "lld-link", "/dll", "/noentry", "/nodefaultlib", "/machine:x64", "/timestamp:0",
                    "/out:" + str(dll), obj, *(build / name for name in OBJECTS)], env=env, cwd=temp, check=True)
    return dll


def child_case(dll_path, number):
    class Observations(ctypes.Structure):
        _fields_ = [(name, ctypes.c_uint) for name in FIELDS]
    dll = ctypes.CDLL(str(dll_path))
    run = dll.check_storage
    run.argtypes = [ctypes.c_uint, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p,
                    ctypes.c_size_t, ctypes.POINTER(Observations)]
    run.restype = ctypes.c_int
    observed = Observations()
    a, b = (secrets.token_urlsafe(18).encode("ascii") for _ in range(2))
    require(a != b, "test aliases collided")
    result = run(number, a, len(a), b, len(b), ctypes.byref(observed))
    require(result == 0, f"fixture initialization failed at step {result}")
    return {name: getattr(observed, name) for name in FIELDS}


def evaluate(number, got):
    success, refusal = number == 0, number == 1
    healthy = success or refusal
    backing_is_old = number in (1, 2)
    expected = {
        "status": 0 if success else 8, "mode": 1 if healthy else 3, "provider_flags": 3 if healthy else 33,
        "can_enter": 0, "call_order": 121, "kept_old_until_readback": 1, "audited_after_readback": 1,
        "fixture_valid": 1, "backing_old": int(backing_is_old), "backing_new": int(not backing_is_old),
        "core_old": int(refusal), "core_new": int(success),
        "a_status": 1 if success else 0 if refusal else 3, "b_status": 0 if success else 1 if refusal else 3,
    }
    for name, value in expected.items():
        require(got[name] == value, f"{CASES[number]} {name}: expected {value}, got {got[name]}")
    access = {0: "accepted", 1: "denied", 3: "session_revoked"}
    return {
        "fixture": CASES[number], "passed": True, "A_to_B": "AP_OK" if success else "AP_STORAGE_FAILED",
        "uefi_calls": ["GetVariable", "SetVariable", "GetVariable"], "prior_core_record_through_readback": True,
        "matching_SetVariable_status_audited_after_readback": True,
        "mode_after_operation": "enabled_locked" if healthy else "fault_session_revoked",
        "modeled_backing_record_bytes_after_operation": "A" if backing_is_old else "B",
        "active_core_record_bytes_after_operation": "B" if success else "A" if refusal else "neither",
        "credential_attempts_after_operation": {"A": access[got["a_status"]], "B": access[got["b_status"]]},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cap", type=Path, default=FEATURE / "candidate/PWW790SG.CAP")
    parser.add_argument("--readback", type=Path, default=FEATURE / "readback.json")
    parser.add_argument("--board-cache", type=Path, default=Path(".tmp-codex/W790E-SAGE-SE"))
    parser.add_argument("--build", type=Path, help="one run-* directory from the matching Provider build")
    parser.add_argument("--zig", type=Path)
    parser.add_argument("--output", type=Path, default=HERE / "storage-result.json")
    parser.add_argument("--case", type=int, choices=range(len(CASES)), help=argparse.SUPPRESS)
    parser.add_argument("--dll", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.case is not None:
        print(json.dumps(child_case(args.dll, args.case)))
        return
    board_cache = args.board_cache.resolve()
    zig = (args.zig or board_cache / "tools/zig-x86_64-windows-0.14.1/zig.exe").resolve()
    scratch = board_cache / "optional-storage"
    scratch.mkdir(parents=True, exist_ok=True)
    if args.build:
        choices = [args.build.resolve()]
    else:
        build_root = board_cache / "optional-1904"
        choices = sorted(
            (path for folder in ("final-build", "build") for path in (build_root / folder).glob("run-*")),
            key=lambda p: p.stat().st_mtime, reverse=True,
        )
    cap_hash, provider_hash, build, source, info = verify_provider(args.cap, args.readback, choices)
    with tempfile.TemporaryDirectory(dir=scratch) as directory:
        temp = Path(directory)
        env = dict(os.environ, TMP=str(temp), TEMP=str(temp), TMPDIR=str(temp), PYTHONDONTWRITEBYTECODE="1",
                   UV_CACHE_DIR=str(temp / "uv"), PIP_CACHE_DIR=str(temp / "pip"),
                   ZIG_GLOBAL_CACHE_DIR=str(temp / "zig-global"), ZIG_LOCAL_CACHE_DIR=str(temp / "zig-local"))
        dll = compile_fixture(zig, build, source, temp, env)
        cases = []
        for number in range(len(CASES)):
            worker = subprocess.run([sys.executable, "-B", __file__, "--case", str(number), "--dll", str(dll)],
                                    cwd=temp, env=env, check=True, capture_output=True, text=True)
            cases.append(evaluate(number, json.loads(worker.stdout)))
    report = {
        "board": "ASUS Pro WS W790E-SAGE SE", "version": "1904", "cases_passed": len(cases),
        "cap_sha256": cap_hash, "provider_pe_sha256": provider_hash,
        "production_objects_sha256": {name: info["objects"][name] for name in OBJECTS},
        "services_source_sha256": info["sources"]["services.c"],
        "actor": "host fixture invoking production ap_set_password and ap_unlock",
        "execution": "Original Provider, password core and crypto COFF objects linked with read_record and "
                     "persist_record extracted from the matching production services.c.",
        "fixtures": "Separate process with empty in-memory variable storage for each case. Runtime variable services, "
                    "clock, entropy, ownership and TPL callbacks supplied by the fixture. Initial A uses production enrollment.",
        "hardware_scope": "ASUS browser, ordinary F10 settings save, physical flash and power-cycle persistence pending hardware.",
        "results": cases,
    }
    args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(cases)} storage cases passed for CAP {cap_hash}")


if __name__ == "__main__":
    main()

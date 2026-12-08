"""Check blank/cleared and unreadable credential handling with the bundled Provider's objects."""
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
OBJECTS = ("provider.obj", "password_core.obj", "password_crypto.obj", "ui.obj", "cpu_entropy.obj")
CASES = ("blank_entry", "blank_confirm_mismatch", "blank_cancel_new", "blank_cancel_confirm",
         "existing_cleared_record", "invalid_checksum", "truncated_record", "read_access_denied",
         "invalid_attributes", "success_empty_record", "buffer_too_small")
COUNTERS = ("checks", "read_calls", "write_calls", "key_reads", "output_calls", "current_prompts",
            "new_prompts", "confirm_prompts", "mismatch_messages", "cold_flags")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Observation(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint) for name in COUNTERS]


def worker(dll, which):
    library = ctypes.CDLL(str(dll))
    run_case = library.default_case
    run_case.argtypes = (ctypes.c_uint, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(Observation))
    run_case.restype = ctypes.c_int
    a = secrets.token_hex(8).encode("ascii")
    b = (b"x" + secrets.token_hex(8).encode("ascii"))[:len(a)]
    scripts = {1: a+b"\r"+b+b"\r\r", 2: b"\x1b", 3: a+b"\r\x1b"}
    script = bytearray(scripts.get(which, b""))
    inputs = (ctypes.c_ubyte * len(script)).from_buffer(script) if script else None
    seen = Observation()
    failed_line = run_case(which, inputs, len(script), ctypes.byref(seen))
    for i in range(len(script)):
        script[i] = 0
    require(not failed_line, f"{CASES[which]} failed C fixture line {failed_line}; "
            + str({k: getattr(seen, k) for k in COUNTERS}))
    print(json.dumps({"case": CASES[which], "passed": True, **{k: getattr(seen, k) for k in COUNTERS}}))


def provider_from_cap(cap):
    validation = BOARD / "validation-20261208" if (BOARD / "validation-20261208").is_dir() else BOARD
    sys.path[:0] = [str(validation / "native-menu"), str(BOARD / "native-path-1904")]
    import firmware
    import probe
    ffs = probe.source_files(firmware, cap)["Provider"]
    (pe,) = [section[4:] for kind, section in firmware.sections(ffs[24:]) if kind == 0x10]
    return pe


def run(args):
    work_root = args.scratch.resolve()
    work_root.mkdir(parents=True, exist_ok=True)
    cap = args.cap.read_bytes()
    pe = provider_from_cap(cap)
    pe_sha = sha(pe)
    expected = json.loads((FEATURE / "readback.json").read_text(encoding="utf-8"))
    require(expected["sha256"] == sha(cap) and expected["components"]["Provider"]["sha256"] == pe_sha,
            "Final CAP or extracted Provider differs from the board readback")
    build_dirs = [args.build.resolve()] if args.build else sorted(args.build_root.resolve().glob("run-*"),
                                                                 key=lambda d: d.stat().st_mtime, reverse=True)
    for run_dir in build_dirs:
        build = run_dir / "provider" / "build"
        record = build / "build.json"
        if record.is_file() and json.loads(record.read_text(encoding="utf-8"))["efi_sha256"] == pe_sha:
            break
    else:
        raise ValueError("Rebuild the final CAP to provide objects for its extracted Provider")
    metadata = json.loads(record.read_text(encoding="utf-8"))
    require((build / "AiTweakerNativeProvider1904.UNSIGNED.review.efi").read_bytes() == pe,
            "Extracted Provider differs from the linked image")
    source = build.parent / "source"
    for name, digest in metadata["sources"].items():
        require(sha((source / name).read_bytes()) == digest, f"Provider source changed: {name}")
    for name in OBJECTS:
        require(sha((build / name).read_bytes()) == metadata["objects"][name], f"Provider object changed: {name}")

    zig = args.zig.resolve()
    with tempfile.TemporaryDirectory(dir=work_root, prefix="execution-") as tmp:
        work = Path(tmp)
        env = dict(os.environ, TEMP=tmp, TMP=tmp, TMPDIR=tmp, ZIG_GLOBAL_CACHE_DIR=str(work / "zig-global"),
                   ZIG_LOCAL_CACHE_DIR=str(work / "zig-local"), PYTHONDONTWRITEBYTECODE="1")
        obj, dll = work/"fixture.obj", work/"default_check.dll"
        subprocess.run([str(zig), "clang", "-target", "x86_64-unknown-windows-msvc", "-nostdinc",
                        "-isystem", str(zig.parent/"lib/include"), "-I", str(source), "-O2", "-std=c11",
                        "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                        "-mno-red-zone", "-mno-stack-arg-probe", "-fshort-wchar",
                        "-c", str(HERE/"default_check.c"), "-o", str(obj)], cwd=work, env=env, check=True)
        subprocess.run([str(zig), "lld-link", "/dll", "/noentry", "/nodefaultlib", "/machine:x64",
                        "/timestamp:0", "/out:"+str(dll), str(obj), *(str(build/n) for n in OBJECTS)],
                       cwd=work, env=env, check=True)
        results = []
        for i in range(len(CASES)):
            checked = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve()), "--worker", str(dll),
                                      str(i)], cwd=work, env=env, stdout=subprocess.PIPE, text=True, check=True)
            results.append(json.loads(checked.stdout))
    evidence = {
        "board": "ASUS Pro WS W790E-SAGE SE", "firmware": "1904 NATIVE12",
        "actor": "Windows x64 host fixture invokes the native Provider protocol, page gate and management UI",
        "boundaries": "Each case starts a fresh process. The actual variable adapter and prompt are compiled "
                      "from services.c. The host simulates EFI variables, console, clock, TPL, session-owner "
                      "verification and HII refresh. ASUS Setup does not initiate these calls. No physical "
                      "FlashBack, cold boot, power-cut persistence or physical key input is observed.",
        "cap_sha256": sha(cap), "extracted_provider_sha256": pe_sha,
        "linked_object_sha256": {name: metadata["objects"][name] for name in OBJECTS},
        "variable_adapter_source_sha256": metadata["sources"]["services.c"],
        "escape_inputs": {"blank_cancel_new": "UEFI scan code 0x17", "blank_cancel_confirm": "Unicode U+001B"},
        "case_count": len(results), "assertion_count": sum(r["checks"] for r in results), "cases": results,
    }
    args.out.write_text(json.dumps(evidence, indent=2)+"\n", encoding="utf-8", newline="\n")
    print(f"PASS {len(results)} cases, {evidence['assertion_count']} assertions; no credential values logged")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--worker":
        worker(Path(sys.argv[2]), int(sys.argv[3]))
    else:
        cache = Path.cwd() / ".tmp-codex" / "W790E-SAGE-SE"
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("--cap", type=Path, default=FEATURE/"candidate/PWW790SG.CAP")
        parser.add_argument("--build", type=Path, help="specific per-run directory")
        final_build = cache/"optional-1904/final-build"
        parser.add_argument("--build-root", type=Path,
                            default=final_build if final_build.is_dir() else cache/"optional-1904/build")
        parser.add_argument("--zig", type=Path, default=cache/"tools/zig-x86_64-windows-0.14.1/zig.exe")
        parser.add_argument("--scratch", type=Path, default=cache/"optional-default")
        parser.add_argument("--out", type=Path, default=HERE/"default-result.json")
        run(parser.parse_args())

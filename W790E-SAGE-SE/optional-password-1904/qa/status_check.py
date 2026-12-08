"""Replay the shipped Provider's status logic in a Windows host-owned UEFI protocol fixture."""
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
PACKAGE = HERE.parent
PE = "provider/build/AiTweakerNativeProvider1904.UNSIGNED.review.efi"
LANGUAGES = ("en-US", "zh-chs", "zh-cht")
# Order of the instrumented counters returned by status_info in status_check.c.
(WRITES, READBACKS, STRING_CALLS, TIMER_REQUESTS, TIMER_ARMED, PREMATURE_TITLES, UNEXPECTED_VARIABLES,
 DONE, STORAGE_ERROR, MODE, CAN_ENTER, POOL_ACTIVE, REDRAWS, UNEXPECTED_DXE_CALLS, INCOMPLETE_REDRAWS) = range(15)
UNSET = ("Ai Tweaker Password [Not Set]", "Ai Tweaker 密码 [未设置]", "Ai Tweaker 密碼 [未設定]")
SET = ("Ai Tweaker Password [Set]", "Ai Tweaker 密码 [已设置]", "Ai Tweaker 密碼 [已設定]")
FAULT = ("Ai Tweaker Password [Unavailable]", "Ai Tweaker 密码 [状态未知]", "Ai Tweaker 密碼 [狀態未知]")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def match_build(capsule, readback, search, explicit):
    sys.path.insert(0, str(PACKAGE))
    import build

    meta = json.loads(readback.read_bytes())
    cap = capsule.read_bytes()
    require(digest(cap) == meta["sha256"] and len(cap) == meta["bytes"], "CAP differs from readback report")
    actual = build.executable(build.probe.source_files(build.fw, cap)["Provider"])
    component = meta["components"]["Provider"]
    require(digest(actual) == component["sha256"] and len(actual) == component["bytes"], "Provider readback mismatch")
    runs = [explicit.resolve()] if explicit else sorted(search.resolve().glob("*/run-*"))
    for run in runs:
        pe = run / PE
        if not pe.is_file() or pe.read_bytes() != actual:
            continue
        src = run / "provider/source"
        build_meta = json.loads((run / "provider/build/build.json").read_bytes())
        require(build_meta["efi_sha256"] == component["sha256"], "Provider build report mismatch")
        for name, expected in build_meta["sources"].items():
            require(digest((src/name).read_bytes()) == expected, f"Provider source changed since build: {name}")
        return src, meta["sha256"], component["sha256"], build_meta["sources"]
    raise ValueError("No matching completed Provider build. Pass --build with its run directory.")


def compile_fixture(src, zig, work, env):
    units = [HERE/"status_check.c", src/"ui.c", src/"password_core.c", src/"password_crypto.c"]
    objects = []
    for unit in units:
        obj = work / (unit.stem + ".obj")
        cmd = [zig, "clang", "-target", "x86_64-unknown-windows-msvc", "-nostdinc", "-isystem",
               zig.parent/"lib/include", "-I", src, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
               "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe",
               "-fshort-wchar", "-ffunction-sections", "-fdata-sections", "-c", unit, "-o", obj]
        subprocess.run(cmd, cwd=work, env=env, check=True)
        objects.append(obj)
    dll = work / "status_check.dll"
    subprocess.run([zig, "lld-link", "/dll", "/noentry", "/nodefaultlib", "/machine:x64",
                    "/opt:ref", "/timestamp:0", "/out:"+str(dll), *objects], cwd=work, env=env, check=True)
    return dll


def exercise(library):
    i, u, ptr, n = ctypes.c_int, ctypes.c_uint, ctypes.c_char_p, ctypes.c_size_t
    fun = lambda name, args, result: ctypes.WINFUNCTYPE(result, *args)((name, library))
    start = fun("status_start", [], i)
    op = fun("status_operation", [i, ptr, n], i)
    verify = fun("status_verify", [ptr, n], i)
    timer = fun("status_timer", [i], None)
    fail = fun("status_fail", [i], None)
    label = fun("status_label", [u], ctypes.c_wchar_p)
    info = fun("status_info", [u], u)
    cases = []

    def check(case, condition):
        require(condition, case)
        cases.append(case)

    def labels():
        return tuple(label(idx) for idx in range(len(LANGUAGES)))

    def action(data, clear=False):
        return op(int(clear), data, len(data))

    def accepts(value):
        return verify(value, len(value)) == 1

    def fields(*values):
        return b"\r".join(values) + b"\r\r"

    def still_a():
        return labels() == SET and not accepts(b) and accepts(a)

    a, b = secrets.token_hex(8).encode(), secrets.token_hex(8).encode()
    require(a != b, "regenerate distinct test aliases")
    check("blank variable, three unset titles, no write or registration, open policy",
          start() == 1 and labels() == UNSET and info(WRITES) == 0 and info(READBACKS) == 0 and info(CAN_ENTER) == 1)
    check("first registration, A/B mismatch keeps unset", action(fields(a, b)) == 0 and labels() == UNSET and info(WRITES) == 0)
    check("first registration, Esc at confirmation keeps unset",
          action(a+b"\r\x1b") == 0 and labels() == UNSET and info(WRITES) == 0)
    fail(1)
    check("first registration, explicit write refusal shows mode-neutral storage error and keeps unset and open",
          action(fields(a, a)) == 0 and labels() == UNSET and info(DONE) == 0 and info(STORAGE_ERROR) == 1
          and info(WRITES) == 1 and info(READBACKS) == 0 and info(CAN_ENTER) == 1)
    check("first registration, A confirmed and written then read back before three set titles",
          action(fields(a, a)) == 1 and info(DONE) == 1 and info(READBACKS) == 1 and info(TIMER_REQUESTS) == 0 and still_a())
    writes_before = info(WRITES)
    check("change, wrong current B leaves A and three set titles",
          action(fields(b, b, b)) == 0 and info(DONE) == 0 and info(WRITES) == writes_before and still_a())
    check("change, mismatched B/A confirmation leaves A and three set titles",
          action(fields(a, b, a)) == 0 and info(DONE) == 0 and info(WRITES) == writes_before and still_a())
    check("change, Esc during new confirmation leaves A and three set titles",
          action(a+b"\r"+b+b"\r\x1b") == 0 and info(DONE) == 0 and info(WRITES) == writes_before and still_a())
    fail(1)
    check("change, explicit variable write refusal leaves A and three set titles",
          action(fields(a, b, b)) == 0 and info(DONE) == 0 and info(STORAGE_ERROR) == 1 and
          info(WRITES) == writes_before+1 and info(READBACKS) == 1 and still_a())
    before = info(STRING_CALLS)
    check("change from A to B, read back, no redundant title write, reject A and accept B",
          action(fields(a, b, b)) == 1 and info(DONE) == 1 and info(READBACKS) == 2 and labels() == SET
          and info(STRING_CALLS) == before and not accepts(a) and accepts(b))
    check("clear with superseded A denied, B remains valid, three titles remain set",
          action(a+b"\ry\r", clear=True) == 0 and info(DONE) == 0 and labels() == SET and accepts(b))
    check("clear with B returns to open policy and three unset titles after write and readback",
          action(b+b"\ry\r", clear=True) == 1 and info(DONE) == 1 and info(READBACKS) == 3 and labels() == UNSET and info(CAN_ENTER) == 1)

    def partial():
        fail(2)
        before, draws = info(READBACKS), info(REDRAWS)
        return (action(fields(a, a)) == 1 and info(DONE) == 1 and info(READBACKS) == before+1
                and labels() == (SET[0], UNSET[1], UNSET[2]) and info(TIMER_ARMED) == 1 and info(REDRAWS) == draws)

    check("SetString refused at zh-chs, retained credential, partial title and pending retry", partial())
    timer(0)
    check("owned test session, real timer callback retries all three strings, disarms, A remains valid",
          labels() == SET and info(TIMER_ARMED) == 0 and accepts(a))
    check("clear A after protocol recovery", action(a+b"\ry\r", clear=True) == 1 and labels() == UNSET)
    check("second partial multilingual refresh, verified enrollment A", partial())
    check("clear A before pending retry restores all three titles even when mode returns to prior disabled value",
          action(a+b"\ry\r", clear=True) == 1 and labels() == UNSET and info(CAN_ENTER) == 1)
    timer(0)
    check("pending timer disarms with all titles unset after reversed credential transition", labels() == UNSET and info(TIMER_ARMED) == 0)
    check("redraw requested after each full title transition, never from a partially updated title",
          info(REDRAWS) == 5 and info(INCOMPLETE_REDRAWS) == 0)
    before = info(READBACKS)
    fail(3)
    check("variable accepted, readback failed, operation reports storage failure without success or access",
          action(fields(b, b)) == 0 and info(READBACKS) == before and info(DONE) == 0 and info(STORAGE_ERROR) == 1
          and info(MODE) == 3 and info(CAN_ENTER) == 0 and info(TIMER_ARMED) == 1)
    timer(1)
    check("idle retry labels access failure as unavailable in all languages",
          labels() == FAULT and info(TIMER_ARMED) == 0 and info(REDRAWS) == 6 and info(INCOMPLETE_REDRAWS) == 0)
    check("no title preceded its verified credential, no other variable written, test pool released",
          info(PREMATURE_TITLES) == 0 and info(UNEXPECTED_VARIABLES) == 0 and info(POOL_ACTIVE) == 0)
    check("test used its own session and never entered native DXE initialization or owner recovery", info(UNEXPECTED_DXE_CALLS) == 0)
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=Path.cwd())
    parser.add_argument("--cap", type=Path, default=PACKAGE/"candidate/PWW790SG.CAP")
    parser.add_argument("--readback", type=Path, default=PACKAGE/"readback.json")
    parser.add_argument("--build", type=Path, help="one unpacked build.py run directory")
    parser.add_argument("--zig", type=Path)
    parser.add_argument("--result", type=Path, default=HERE/"status-result.json")
    args = parser.parse_args()
    cache = args.project.resolve()/".tmp-codex/W790E-SAGE-SE"
    scratch = cache/"optional-status"
    scratch.mkdir(parents=True, exist_ok=True)
    zig = (args.zig or cache/"tools/zig-x86_64-windows-0.14.1/zig.exe").resolve()
    src, cap_hash, pe_hash, sources = match_build(args.cap, args.readback, cache/"optional-1904", args.build)
    with tempfile.TemporaryDirectory(prefix="run-", dir=scratch) as workname:
        work = Path(workname)
        env = dict(os.environ, TMP=str(work), TEMP=str(work), TMPDIR=str(work), PYTHONDONTWRITEBYTECODE="1",
                   PIP_CACHE_DIR=str(scratch/"pip"), UV_CACHE_DIR=str(scratch/"uv"),
                   ZIG_GLOBAL_CACHE_DIR=str(scratch/"zig-global"), ZIG_LOCAL_CACHE_DIR=str(scratch/"zig-local"))
        dll = ctypes.WinDLL(str(compile_fixture(src, zig, work, env)))
        try:
            cases = exercise(dll)
        finally:
            import _ctypes
            _ctypes.FreeLibrary(dll._handle)
    result = {"status":"PASS", "board":"ASUS Pro WS W790E-SAGE SE", "bios_version":"1904",
              "initiator":"Windows host test, with private console, variable service, HII token and session",
              "execution":"Compiled production prompt, manage_password, password core and crypto, persist_record, "
                          "write_string, refresh_management_status and discover timer callback. The fixture supplies "
                          "the session ownership decision, redraw request receiver, timers and firmware protocols.",
              "native_asus_browser_or_keyboard_observed":False, "physical_power_cycle_observed":False,
              "credential_values_logged":False, "cap_sha256":cap_hash, "extracted_provider_sha256":pe_hash,
              "fixture_c_sha256":digest((HERE/"status_check.c").read_bytes()),
              "fixture_py_sha256":digest(Path(__file__).read_bytes()),
              "matched_provider_source_sha256":sources, "language_order":LANGUAGES,
              "strings":{"unset":UNSET, "set":SET, "unavailable":FAULT}, "passed":len(cases), "cases":cases}
    args.result.write_text(json.dumps(result, ensure_ascii=False, indent=2)+"\n", encoding="utf-8", newline="\n")
    print(f"{len(cases)} HII status checks passed. CAP {cap_hash}")


if __name__ == "__main__":
    main()

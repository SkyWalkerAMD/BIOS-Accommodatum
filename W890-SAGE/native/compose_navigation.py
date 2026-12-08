"""Drive the release gate before real, unmodified AMITSE navigation in Unicorn."""

import argparse
import ctypes as C
import json
from pathlib import Path
import secrets
import subprocess
import sys

from replay_native import run
from verify_native import DEFAULT_INPUT, TRACK, require
from build import build, compiler_environment, sha

sys.path.insert(0, str(TRACK / "password"))
import test_core as core_tests


class Gate(C.Structure):
    _fields_ = [("credentials", C.POINTER(core_tests.Core)), ("visit", C.c_uint64), ("form", C.c_uint16)]


def test_library(zig, firmware, work):
    # Use the same objects that actually went into this deterministic EFI build.
    release = build(zig, firmware, work)
    dll = work / "w890_gate_native_replay.dll"
    gate_names = ["sage_leave", "sage_manage", "sage_visit", "sage_may_edit"]
    core_names = ["w890_store_init", "ap_session_begin", "ap_session_end", "ap_can_enter",
                  "ap_unlock", "ap_set_password", "ap_clear_password"]
    args = [str(zig), "lld-link", "/dll", "/noentry", "/nodefaultlib", "/machine:x64", "/timestamp:0",
            "/out:" + str(dll), *("/export:" + name for name in gate_names + core_names),
            *(str(work / (name + ".obj")) for name in ("gate", "password_core", "password_crypto", "w890_store"))]
    subprocess.run(args, env=compiler_environment(zig, work), check=True)
    lib = core_tests.load(dll)
    gp = C.POINTER(Gate)
    ptr, size = C.c_void_p, C.c_size_t
    for name, args, result in (("sage_leave", [gp], None),
                                ("sage_visit", [gp, C.c_uint16, ptr, size], C.c_int),
                                ("sage_manage", [gp, C.c_int, C.c_int, ptr, size, ptr, size], C.c_int),
                                ("sage_may_edit", [gp], C.c_int)):
        fn = getattr(lib, name)
        fn.argtypes, fn.restype = args, result
    return lib, release, sha(dll)


def verify(zig, firmware, work, expected_efi=None):
    lib, release, dll_sha = test_library(zig, firmware, work)
    if expected_efi:
        require(sha(expected_efi) == release["sha256"], "Rebuilt EFI differs from the supplied delivery file")
    profile = json.loads((work / "board_profile.json").read_text(encoding="utf-8"))

    def exercise(proof, dispatch, dispatch_f10, get_page):
        service = core_tests.VariableService()
        session = core_tests.Session(lib, service, core_tests.MISSING)
        gate = Gate(C.pointer(session.core), 0, profile["root"])
        gate_ptr = C.byref(gate)
        lib.sage_leave(gate_ptr)
        protected = {row["id"] for row in profile["protected_forms"]}
        require(protected == {int(row["form"], 16) for row in proof["native_protected_subtree"]},
                "Rebuilt gate and the native protected form set differ")
        good, wrong = (secrets.token_hex(12).encode("ascii") for _ in range(2))
        require(good != wrong, "Test secret generation collision")
        results = []

        def visit(label, route, form, secret, expected, advance_ms=6000):
            original = get_page()
            service.ms += advance_ms
            status = lib.sage_visit(gate_ptr, form, secret, len(secret) if secret else 0)
            require(status == expected, label + " gate status")
            if status == core_tests.OK:
                dispatch(route, form)
                require(gate.form == form, label + " gate destination")
            else:
                require(get_page() == original, label + " changed native page on rejection")
            results.append({"case": label, "form": hex(form), "route": route, "gate_status": status,
                            "native_dispatched": status == core_tests.OK, "native_page_after": get_page()})

        def save(label, dirty, expected):
            # The fixture supplies the same dirty/clean choice as the test UI.
            # Editing permission is always obtained from the linked C function.
            allowed = not dirty or bool(lib.sage_may_edit(gate_ptr))
            require(allowed == expected, label + " save access")
            if allowed:
                dispatch_f10()
            results.append({"case": label, "dirty_protected_value": dirty, "reached_stock_f10_save_handler": allowed})

        root, sec, ai, child = (profile[key] for key in ("root", "security", "tweaker", "sample_child"))
        ok, denied = core_tests.OK, core_tests.DENIED
        visit("empty_store_ref", "ref", ai, None, core_tests.MISSING)
        visit("public_security", "ref", sec, None, ok)
        require(lib.sage_manage(gate_ptr, 0, 0, None, 0, good, len(good)) == denied,
                "Unprivileged caller was allowed to enroll")
        require(lib.sage_manage(gate_ptr, 1, 0, None, 0, good, len(good)) == ok,
                "Privileged fixture enrollment failed")
        results.append({"case": "enrollment", "credential_authority": "synthetic owner privilege", "stored": True})
        visit("public_root", "ref", root, None, ok)
        visit("wrong_secret_ref", "ref", ai, wrong, denied)
        visit("valid_secret_during_throttle", "ref", ai, good, core_tests.RATE, advance_ms=0)
        visit("valid_secret_ref", "ref", ai, good, ok)
        visit("child_in_same_visit", "ref", child, None, ok)
        save("authorized_f10", True, True)
        visit("leave_protected_tree", "tab", root, None, ok)
        save("stale_dirty_f10_denied", True, False)
        save("public_clean_f10", False, True)
        visit("reentry_wrong_secret_tab", "tab", ai, wrong, denied)
        visit("reentry_valid_secret_tab", "tab", ai, good, ok)
        visit("leave_for_favorites", "tab", profile["favorites"], None, ok)
        # The request for a specific favorite is synthetic. The destination
        # and unmodified native REF callback follow the same test path.
        visit("direct_child_wrong_secret", "ref", child, wrong, denied)
        visit("direct_child_valid_secret", "ref", child, good, ok)
        require(service.unexpected_keys == 0, "The credential adapter touched an unexpected variable")
        return {"stock_cap_sha256": proof["stock_cap_sha256"], "AMITSE_sha256": proof["AMITSE_sha256"],
                "same_object_files_efi_sha256": release["sha256"], "test_dll_sha256": dll_sha,
                "compared_to_supplied_efi": expected_efi is not None,
                "native_protected_form_count": len(protected), "cases": results,
                "scope": "Synthetic dispatcher calls the actual compiled release gate before dispatching original stock x64 browser code.",
                "boundaries": ["The dispatcher, privilege, EFI variable services and browser objects are test fixtures.",
                               "The direct child request is synthetic. The stock REF executes up to its page assignment.",
                               "F10 executes up to the stock save handler. The fixture does not confirm or perform an OEM save."]}

    return run(firmware, composition=exercise)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", nargs="?", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--zig", type=Path, required=True)
    parser.add_argument("--work", type=Path, default=Path(".tmp-codex/W890-SAGE/nativescan/composition"))
    parser.add_argument("--deps", type=Path, help="Directory containing an offline Unicorn Python installation")
    parser.add_argument("--efi", type=Path, help="Require byte identity with this separately built or delivered EFI")
    args = parser.parse_args()
    if args.deps:
        sys.path.insert(0, str(args.deps.resolve()))
    print(json.dumps(verify(args.zig.resolve(), args.firmware.resolve(), args.work.resolve(), args.efi), indent=2))

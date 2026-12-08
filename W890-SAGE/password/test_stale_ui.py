"""Exercise protected navigation, editing and F10 after a second resident rotates the password."""
import argparse
import ctypes as C
import json
from pathlib import Path
import secrets
import sys

from test_core import (ARG, CLOCK, Core, FAULT_MODE, GET, HERE, MISSING, OK, PTR, RNG, SET,
                       SZ, TRACK, Session, VariableService, baseline, build, ensure, load)
from board_profile import c_profile, profile_from_setup


class Action(C.Structure):
    _fields_ = [(name, C.c_uint32) for name in
                ("at_root", "credential_mode", "active_visit", "saved", "staged", "writes")]


TRACE = C.CFUNCTYPE(None, C.c_char_p)


def run(lib):
    lib.qa_open_and_edit.argtypes = [GET, SET, RNG, CLOCK, PTR, SZ]
    lib.qa_open_and_edit.restype = C.c_int
    lib.qa_next_key.argtypes = [C.c_uint16, C.c_uint16, TRACE, C.POINTER(Action)]
    lib.qa_next_key.restype = None
    results = []
    keys = (("child navigation", 0, ord("R")), ("edit", 0, ord("E")), ("F10 save", 0x14, 0))
    for name, scan, ch in keys:
        service = VariableService()
        old, new = (secrets.token_urlsafe(24).encode("ascii") for _ in range(2))
        owner = Session(lib, service, MISSING)
        ensure(owner.set(b"", old), OK, "Owner enrollment")
        ensure(lib.qa_open_and_edit(*service.callbacks, old, len(old)), OK,
               "Second resident did not unlock and stage a protected edit")
        ensure(owner.set(old, new), OK, "First resident failed to rotate the credential")
        state = Action()
        markers = []
        capture = TRACE(lambda marker: markers.append(marker.decode("ascii")))
        lib.qa_next_key(scan, ch, capture, C.byref(state))
        expected = "W890_F10_FAILED" if scan == 0x14 else "W890_VISIT_REVOKED"
        ensure(markers, [expected, "W890_MENU_MAIN"], "Stale protected page was not closed")
        ensure((state.at_root, state.credential_mode, state.active_visit), (1, FAULT_MODE, 0),
               "Old grant survived in the view or credential core")
        ensure((state.saved, state.staged, state.writes), (0, 0, 0),
               "Staged sample was displayed, retained or committed after revocation")
        ensure(service.unexpected_keys, 0, "Unexpected UEFI variable access")
        results.append({"first_key_after_rotation": name, "markers": markers,
                        "staged_change_discarded": True, "protected_writes": state.writes,
                        "returned_to_main": True})
    return results


def direct_navigation(lib, profile):
    lib.qa_direct_visit.argtypes = [C.POINTER(Core), C.c_uint16, C.POINTER(C.c_uint16),
                                    C.POINTER(C.c_int)]
    lib.qa_direct_visit.restype = C.c_int
    service = VariableService()
    instance = Session(lib, service, MISSING)
    password = secrets.token_urlsafe(24).encode("ascii")
    protected = [form["id"] for form in profile["protected_forms"]]
    public = [profile[key] for key in ("root", "security", "advanced", "favorites")]
    ensure(len(protected), 27, "Stock protected target count")
    counts = {}
    for mode, expected in (("factory", MISSING), ("enabled_without_password", ARG),
                           ("after_authorized_clear", OK)):
        if mode == "enabled_without_password":
            instance.begin()
            ensure(instance.set(b"", password), OK, "Target sweep enrollment")
        elif mode == "after_authorized_clear":
            instance.begin()
            ensure(instance.clear(password), OK, "Target sweep authorized clear")
        for target in protected + public:
            actual, editable = C.c_uint16(), C.c_int()
            status = lib.qa_direct_visit(instance.ptr, target, C.byref(actual), C.byref(editable))
            wanted = expected if target in protected else OK
            ensure(status, wanted, "Direct navigation returned unexpected status")
            ensure(actual.value, target if wanted == OK else profile["root"], "Unexpected visible form")
            ensure(bool(editable.value), target in protected and wanted == OK, "Unexpected edit grant")
        counts[mode] = {"protected_forms": len(protected), "public_forms": len(public),
                        "protected_direct_access": "allowed" if expected == OK else "denied"}
    ensure(service.unexpected_keys, 0, "Route sweep touched an unexpected variable")
    return {"protected_form_ids": [f"0x{value:04X}" for value in protected],
            "public_form_ids": [f"0x{value:04X}" for value in public], "states": counts}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", required=True, type=Path)
    parser.add_argument("--stock", type=Path,
                        default=TRACK / "baseline" / baseline.METADATA["firmware"]["zip_name"])
    parser.add_argument("--scratch", type=Path, default=Path(".tmp-codex/W890-SAGE/core/ui-live"))
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    ensure((sys.platform, C.sizeof(PTR)), ("win32", 8), "Host test requires 64-bit Windows Python")
    scratch = args.scratch.resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    setup = baseline.unpack_setup(baseline.stock_cap(args.stock))
    profile = profile_from_setup(setup)
    (scratch / "sage_profile.h").write_bytes(c_profile(profile).encode("ascii"))
    dll, built = build(args.zig.resolve(), scratch, library_name="w890_stale_ui_host",
                       extra_sources=[TRACK / "ui" / "gate.c", HERE / "test_stale_ui.c"],
                       include_dirs=[HERE, scratch])
    lib = load(dll)
    report = {"result": "PASS", "hardware_tested": False, "stock_cap_sha256": profile["cap_sha256"],
              "scope": "production key dispatcher and credential core, host mock UEFI services",
              "build": built, "cases": run(lib), "direct_navigation": direct_navigation(lib, profile)}
    encoded = json.dumps(report, indent=2)
    if args.report:
        args.report.write_text(encoded + "\n", encoding="utf-8", newline="\n")
    print(encoded)


if __name__ == "__main__":
    main()

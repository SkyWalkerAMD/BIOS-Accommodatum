"""Exercise child-form ownership and role rechecks in the actual A5710 policy archive."""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import sys
from uuid import UUID

BOARD = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BOARD))
sys.path.insert(0, str(BOARD / "password"))
from build import compiler_environment
from test_core import (CLOCK, DENIED, GET, MISSING, OK, PTR, RNG, SET, SZ, U64,
                       Core, Session, Store, VariableService, check_record, ensure, load)

CHILD = UUID("a5710603-7be5-46e1-b8c7-241d3629a202")
SETUP = UUID("7b59104a-c00d-4158-87ff-f04d6396a915")
CHILD_FORM, CHILD_ACTION = 0x7001, 0x70F4
CHANGING, CHANGED = 0, 1
UNTOUCHED = -1000
ROLE = C.CFUNCTYPE(C.c_int, PTR)
MASKED = C.CFUNCTYPE(C.c_int, PTR, C.c_int, PTR, SZ, C.POINTER(SZ))


class Gate(C.Structure):
    _fields_ = [("core", C.POINTER(Core)), ("visit", U64), ("form", C.c_uint16)]


class Services(C.Structure):
    _fields_ = [("context", PTR), ("setup", PTR), ("role", ROLE), ("masked", MASKED),
                ("get", GET), ("set", SET), ("random", RNG), ("clock", CLOCK), ("child", PTR)]


class Policy(C.Structure):
    _fields_ = [("core", Core), ("store", Store), ("gate", Gate), ("services", Services),
                ("browser_epoch", U64), ("navigation", U64)]


class Page(C.Structure):
    _fields_ = [("hii", PTR), ("guid", C.POINTER(C.c_ubyte)), ("form", C.c_uint16)]


def link(zig, archive, work):
    env = compiler_environment(zig, work)
    exports = ("w890_init", "w890_enter_page", "w890_security_action", "w890_store_init",
               "ap_session_begin", "ap_session_end", "ap_can_enter", "ap_unlock",
               "ap_set_password", "ap_clear_password")
    dll = work / "ownership.dll"
    subprocess.run([zig, "lld-link", "/dll", "/noentry", "/nodefaultlib", "/machine:x64",
                    "/timestamp:0", "/out:" + str(dll),
                    *("/export:" + name for name in exports), archive], cwd=work, env=env, check=True)
    lib = load(dll)
    p = C.POINTER(Policy)
    lib.w890_init.argtypes = [p, C.POINTER(Services)]
    lib.w890_enter_page.argtypes = [p, Page]
    lib.w890_security_action.argtypes = [p, Page, SZ, C.c_uint16, C.POINTER(C.c_int)]
    return lib


class StoreTrace(VariableService):
    def __init__(self, record):
        super().__init__()
        self.record = record
        self.read_sizes_after_write = []

    def get(self, name, guid, attrs, size, output):
        result = super().get(name, guid, attrs, size, output)
        if result == 0 and self.writes:
            self.read_sizes_after_write.append(size[0])
        return result


class Trial:
    def __init__(self, lib, record, old, new, *, deny_at=None, denied_role=0, open_child=True):
        self.lib, self.policy = lib, Policy()
        self.trace = []
        self.store = StoreTrace(record)
        self.handles = {name: C.c_uint8() for name in ("child", "setup", "foreign")}
        self.secrets = {1: old, 2: new, 3: new}
        self.checks = 0

        def role(_context):
            self.checks += 1
            value = denied_role if deny_at is not None and self.checks >= deny_at else 1
            self.trace.append("admin" if value == 1 else "denied")
            return value

        def masked(_context, kind, output, capacity, length):
            self.trace.append({1: "current", 2: "new", 3: "confirm"}.get(kind, "unexpected"))
            value = self.secrets.get(kind)
            if value is None or len(value) > capacity:
                return DENIED
            C.memmove(output, value, len(value))
            length[0] = len(value)
            return OK

        self.services = Services(None, C.addressof(self.handles["setup"]), ROLE(role), MASKED(masked),
                                 *self.store.callbacks, C.addressof(self.handles["child"]))
        ensure(lib.w890_init(C.byref(self.policy), C.byref(self.services)), OK, "load existing A")
        if open_child:
            ensure(lib.w890_enter_page(C.byref(self.policy), self.page()), OK, "open child")

    def page(self, handle="child", formset=CHILD, form=CHILD_FORM):
        guid = None if formset is None else (C.c_ubyte * 16).from_buffer_copy(formset.bytes_le)
        address = None if handle is None else C.addressof(self.handles[handle])
        return Page(address, guid, form)

    def invoke(self, page, phase=CHANGING, question=CHILD_ACTION):
        status = C.c_int(UNTOUCHED)
        handled = self.lib.w890_security_action(C.byref(self.policy), page, phase, question, C.byref(status))
        return handled, status.value

    def unchanged(self, record, old):
        ensure(self.store.writes, 0, "negative case called SetVariable")
        ensure(self.store.record, record, "negative case changed persisted bytes")
        ensure(Session(self.lib, self.store, OK).enter(old), OK, "fresh session rejected A")
        ensure(self.store.unexpected_keys, 0, "unexpected UEFI variable access")
        return {"writes": self.store.writes, "identical_bytes": len(record), "fresh_A_accepted": True}


def run(lib):
    old, new = (secrets.token_hex(16).encode("ascii") for _ in range(2))
    initial = VariableService()
    ensure(Session(lib, initial, MISSING).set(b"", old), OK, "prepare enabled credential A")
    record = initial.record
    check_record(record, old, 1)
    rows = []
    origins = [
        ("different_hii", "foreign", CHILD, CHILD_FORM, CHANGING, CHILD_ACTION),
        ("missing_hii", None, CHILD, CHILD_FORM, CHANGING, CHILD_ACTION),
        ("different_formset", "child", SETUP, CHILD_FORM, CHANGING, CHILD_ACTION),
        ("missing_formset", "child", None, CHILD_FORM, CHANGING, CHILD_ACTION),
        ("different_form", "child", CHILD, 0x271D, CHANGING, CHILD_ACTION),
        ("different_question", "child", CHILD, CHILD_FORM, CHANGING, 0x70F2),
        ("changed", "child", CHILD, CHILD_FORM, CHANGED, CHILD_ACTION),
    ]
    for question in (0x17, 0x18):
        origins += [(f"stock_{question:02x}", "setup", SETUP, 0x271D, CHANGING, question),
                    (f"child_{question:02x}", "child", CHILD, CHILD_FORM, CHANGING, question)]
    for name, handle, fs, form, phase, question in origins:
        trial = Trial(lib, record, old, new)
        result = trial.invoke(trial.page(handle, fs, form), phase, question)
        ensure(result, (0, UNTOUCHED), name + " must fall through")
        ensure(trial.trace, [], name + " called a service")
        rows.append({"case": name, "handled": False, "status_untouched": True,
                     "trace": trial.trace, **trial.unchanged(record, old)})

    # A well-formed child selection still needs a live visit to that child.
    trial = Trial(lib, record, old, new, open_child=False)
    ensure(trial.invoke(trial.page()), (1, DENIED), "no active child must be denied")
    ensure(trial.trace, [], "inactive child called a service")
    rows.append({"case": "own_action_before_open", "handled": True, "status": "AP_DENIED",
                 "trace": trial.trace, **trial.unchanged(record, old)})

    valid_trace = ["admin", "admin", "current", "admin", "new", "admin", "confirm", "admin"]
    checkpoints = [("user", 1, 0), ("unknown_identity", 1, -1), ("unrecognized_role", 1, 2),
                   ("role_lost_before_current", 2, 0), ("role_lost_before_new", 3, 0),
                   ("role_lost_before_confirmation", 4, 0), ("role_lost_before_commit", 5, 0)]
    for name, deny_at, denied_role in checkpoints:
        trial = Trial(lib, record, old, new, deny_at=deny_at, denied_role=denied_role)
        ensure(trial.invoke(trial.page()), (1, DENIED), name + " must deny")
        cutoff = [i for i, event in enumerate(valid_trace) if event == "admin"][deny_at - 1]
        ensure(trial.trace, valid_trace[:cutoff] + ["denied"], name + " prompt order")
        rows.append({"case": name, "handled": True, "status": "AP_DENIED",
                     "trace": trial.trace, **trial.unchanged(record, old)})

    trial = Trial(lib, record, old, new)
    ensure(trial.invoke(trial.page()), (1, OK), "positive rotation must succeed")
    ensure(trial.trace, valid_trace, "positive role and prompt order")
    ensure(trial.store.writes, 1, "positive SetVariable count")
    # Record what the policy read through GetVariable before returning success.
    sizes = list(trial.store.read_sizes_after_write)
    ensure(sizes, [128], "full immediate readback")
    ensure(trial.invoke(trial.page(), CHANGED), (0, UNTOUCHED), "post-commit CHANGED fallthrough")
    ensure(trial.trace, valid_trace, "post-commit CHANGED prompted again")
    ensure(trial.store.writes, 1, "post-commit CHANGED wrote again")
    check_record(trial.store.record, new, 2)
    ensure(Session(lib, trial.store, OK).enter(old), DENIED, "fresh session accepted A after rotation")
    ensure(Session(lib, trial.store, OK).enter(new), OK, "fresh session rejected B after rotation")
    ensure(trial.store.unexpected_keys, 0, "positive variable namespace")
    rows.append({"case": "administrator_changes_A_to_B", "handled": True, "status": "AP_OK",
                 "trace": trial.trace, "writes": trial.store.writes, "readback_before_return": sizes,
                 "changed_after_commit_handled": False, "record_generation": 2,
                 "fresh_A_rejected": True, "fresh_B_accepted": True})
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("library", "zig", "work", "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    library = args.library.resolve()
    cases = run(link(args.zig.resolve(), library, args.work.resolve()))
    report = {"board": "ASUS Pro WS W890-SAGE", "project": "A5710", "version": "0603",
              "library": library.name, "library_sha256": hashlib.sha256(library.read_bytes()).hexdigest(),
              "method": "Windows x64 host directly invokes the linked COFF policy; synthetic HII handles, role, masked input and UEFI variable services.",
              "coverage": "Subpage policy ownership, role checks and record retention. Native dispatch, firmware login provider and hardware are separate tests.",
              "child_formset": str(CHILD), "form": "0x7001", "action": "0x70F4", "passes": len(cases), "cases": cases}
    args.report.write_bytes((json.dumps(report, indent=2) + "\n").encode("utf-8"))
    print(f"{len(cases)} ownership and role cases passed")


if __name__ == "__main__":
    main()

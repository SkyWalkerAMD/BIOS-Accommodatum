"""Run one host boot with the original 0603 register and ConfigAccess dispatch."""
import ctypes as C
import json
from pathlib import Path
import sys

from fixture_record import seed
sys.path.insert(0, str(Path(sys.argv[1]) / "tests/host"))
from cases import change, enter, independent_record
from platform_fixture import (AI, Browser, DENIED, ERROR, GRANTED, MAIN, NEW, NATIVE_REQUEST,
                              OLD, SECURITY, SET_PASSWORD, U64, UNSUPPORTED, WRONG)


def visit_checks(b, accepted, rejected):
    b.expect("Leave the previous visit", b.open(MAIN) == 0)
    b.expect("Reentry rejects the other password", b.open(AI, enter(rejected) + "!") == DENIED)
    b.time_ms += 5000
    b.expect("A fresh Ai Tweaker visit accepts the expected password", b.open(AI, enter(accepted)) == 0)
    b.expect("Same-page check succeeds", b.dll.w890_menu_check() == 0)


def platform_actions(b):
    calls, writes, dialogs = len(b.original_calls), b.record.writes, b.dll.test_dialogs()
    b.open(SECURITY)
    for qid in (0x271e, 0x271f):
        for token, status in ((1, 0), (2, DENIED), (3, DENIED)):
            b.expect(f"Stock fixed action {qid:#x} receives platform input {token} with original arguments",
                     b.action(qid, token=token) == status and b.last_request == NATIVE_REQUEST and
                     b.original_calls[-1] == b.last_args)
    b.expect("All six calls reached fixed stock endpoints without a private dialog or write",
             len(b.original_calls) == calls + 6 and b.record.writes == writes and
             b.dll.test_dialogs() == dialogs and b.dll.test_routing_intact())


def guards(b):
    old = b.record.record
    dialogs = b.dll.test_dialogs()
    b.dll.test_login(0)
    b.expect("A privileged-looking form without an authenticated login is denied",
             b.action(SET_PASSWORD) == DENIED)
    b.dll.test_login(11)
    for form, manage, ours in [(SECURITY, False, True), (AI, True, True), (SECURITY, True, False)]:
        b.page(form, manage, ours)
        b.expect(f"Owner denies invalid visit {form:#x}/{manage}/{ours}", b.action(SET_PASSWORD) == DENIED)
    b.page(SECURITY)
    b.expect("Selected question is independently checked", b.action(SET_PASSWORD, selected=0x271e) == DENIED)
    b.expect("ConfigAccess owner identity is checked", b.dll.test_other_owner() == DENIED)
    for fail in (1, 2):
        b.dll.test_fail_lookup(fail)
        b.expect(f"AMITSE propagates lookup failure {fail} before reaching the action",
                 b.action(SET_PASSWORD) == ERROR | 14)
    b.dll.test_fail_lookup(0)
    b.expect("Unknown browser action is unsupported", b.action(SET_PASSWORD, action=2) == UNSUPPORTED)
    b.expect("Wrong IFR type is unsupported", b.action(SET_PASSWORD, kind=0) == UNSUPPORTED)
    b.expect("All entry guards ran before any prompt", b.dll.test_dialogs() == dialogs)
    def relogin():
        b.dll.test_login(12)
        b.dll.test_repaint()
    b.on_key(1, relogin)
    b.expect("Reauthentication as another admin during input invalidates the original turn",
             b.action(SET_PASSWORD, change(OLD, NEW)) == DENIED)
    def refresh():
        b.generation += 1
        b.page(SECURITY)
        b.dll.test_select(SET_PASSWORD)
        b.dll.test_repaint()
    b.on_key(1, refresh)
    b.expect("Refreshing the HII generation during input cancels the change",
             b.action(SET_PASSWORD, change(OLD, NEW)) == DENIED)
    b.expect("Failed owner checks preserve all bytes", b.record.writes == 0 and b.record.record == old)
    platform_actions(b)


def success(b):
    before, events = b.record.record, []
    original_lookups = b.dll.test_lookup_pairs()
    def after_set():
        events.append(("readback", "Done." in b.dll.test_text(), independent_record(b.record.record, 2, NEW)))
    def at_set():
        events.append(("set", "Done." in b.dll.test_text(), b.record.record == before))
        b.record.on_get = after_set
    b.record.on_set = at_set
    b.expect("Registered action CHANGING completes", b.action(SET_PASSWORD, change(OLD, NEW)) == 0)
    b.expect("Original AMITSE and the owner each resolve the selected HII ConfigAccess",
             b.dll.test_lookup_pairs() == original_lookups + 2)
    output = b.dll.test_text()
    prompts = [output.index(label) for label in ("Current password:", "New password:", "Confirm password:", "Done.")]
    b.expect("Current, new, confirmation and success appear in order with masked input",
             prompts == sorted(prompts) and OLD not in output and NEW not in output)
    b.expect("Success was still absent at SetVariable and at exact-byte readback",
             events == [("set", False, True), ("readback", False, True)] and b.record.writes == 1)
    after = b.record.record
    b.expect("Readback is a full generation-2 B record with a fresh salt",
             independent_record(after, 2, NEW) and not independent_record(after, 2, OLD) and
             before[32:64] != after[32:64])
    dialogs = b.dll.test_dialogs()
    b.expect("CHANGED acknowledges without rereading keys or rewriting the credential",
             b.action(SET_PASSWORD, action=1) == 0 and
             b.dll.test_dialogs() == dialogs and b.record.writes == 1)
    visit_checks(b, NEW, OLD)
    platform_actions(b)


def failure(b, case):
    before = b.record.record
    if case == "cancel":
        for where, prefix in [("current", ""), ("new", enter(OLD)), ("confirmation", enter(OLD) + enter(NEW))]:
            b.expect(f"Escape at {where} cancels without reporting success",
                     b.action(SET_PASSWORD, prefix + "\x1b") == DENIED and "Done." not in b.dll.test_text())
    else:
        if case in ("reject", "false-success", "unreadable"):
            b.record.failure = case
        script = (change(WRONG, NEW) if case == "wrong" else
                  enter(OLD) + enter(NEW) + enter(WRONG) + "!" if case == "mismatch" else change(OLD, NEW))
        b.expect(f"{case} returns an error and displays no success",
                 b.action(SET_PASSWORD, script) == DENIED and "Done." not in b.dll.test_text())
    if case in ("false-success", "unreadable"):
        b.expect("Unconfirmed storage faults the provider for this boot", b.dll.test_flags() & 32)
        return
    b.expect("Rejected operation leaves all 128 previous bytes intact",
             b.record.record == before and b.record.writes == int(case == "reject"))
    b.time_ms += 5000
    visit_checks(b, OLD, NEW)


def main():
    case, dll, path = sys.argv[2], Path(sys.argv[3]), Path(sys.argv[4])
    if case not in ("missing", "cold"):
        path.write_bytes(seed(case != "disabled", OLD))
    b = Browser(dll, case, path)
    b.dll.test_login.argtypes = [U64]
    b.dll.test_login.restype = None
    b.dll.test_other_owner.restype = U64
    b.expect("Stock registrar handles missing authority, allocation retry and duplicate registration",
             b.dll.test_registration() == 7 and b.init == (6 if case == "missing" else 0))
    b.page(SECURITY)
    if case in ("missing", "disabled"):
        old = b.record.record
        b.expect("Change-only action requires an existing enabled credential",
                 b.action(SET_PASSWORD) == DENIED and b.dll.test_dialogs() == 0 and
                 b.record.writes == 0 and b.record.record == old)
    elif case == "guards":
        guards(b)
    elif case == "change":
        success(b)
    elif case == "cold":
        b.expect("New process starts locked with the persisted B record",
                 independent_record(b.record.record, 2, NEW) and not b.dll.test_flags() & GRANTED)
        visit_checks(b, NEW, OLD)
        b.expect("Cold-start verification makes no credential writes", b.record.writes == 0)
    else:
        failure(b, case)
    print(json.dumps(b.finish()))


if __name__ == "__main__":
    main()

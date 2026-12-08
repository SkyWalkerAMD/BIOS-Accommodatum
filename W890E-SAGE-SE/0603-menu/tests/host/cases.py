"""Run one boot of the board menu in a new Windows process."""
import ctypes as C
import hashlib
import json
from pathlib import Path
import struct
import sys

from platform_fixture import (
    ADMIN_QUESTIONS, AI, CLEAR, DENIED, DISABLED, ERROR, FAULT, GRANTED, MAIN,
    NATIVE_REQUEST, NEW, OLD, SECURITY, SET_PASSWORD, U16, U64, UNSUPPORTED,
    VERIFY, WRONG, Browser,
)


def enter(password):
    return password + "\r"


def change(current, replacement):
    return enter(current) + enter(replacement) * 2 + "!"


def independent_record(data, generation, password):
    """Check the committed bytes using hashlib, independent of the C decoder."""
    if data is None or len(data) != 128 or hashlib.sha256(data[:96]).digest() != data[96:]:
        return False
    magic, schema, length, enabled, algorithm, rounds, seq = struct.unpack_from("<8sHHIIIQ", data)
    if (magic, schema, length, seq) != (b"AITWKP01", 1, 128, generation):
        return False
    if password is None:
        return (enabled, algorithm, rounds) == (0, 0, 0) and data[32:96] == bytes(64)
    if (enabled, algorithm, rounds) != (1, 1, 600000) or len(set(data[32:64])) < 2:
        return False
    return hashlib.pbkdf2_hmac("sha256", password.encode(), data[32:64], rounds) == data[64:96]


def ordinary(browser):
    b = browser
    dialogs, writes = b.dll.test_dialogs(), b.record.writes
    b.expect("Ordinary Main opens and renders", b.open(MAIN) == 0 and b.dll.w890_menu_check() == 0)
    b.expect("Stock Main OneOf 0x0009 returns its original value and status",
             b.action(0x0009, action=2, kind=0) == 0 and b.last_value == 3 and
             b.last_request == NATIVE_REQUEST and b.original_calls[-1] == b.last_args)
    b.expect("Ordinary native failure, OUT and all six arguments preserved",
             b.action(0x0009, action=1, kind=0) == (ERROR | 7) and
             b.last_request == NATIVE_REQUEST and b.original_calls[-1] == b.last_args)
    b.expect("Security opens at original user privilege", b.open(SECURITY, manage=False) == 0)
    for qid in ADMIN_QUESTIONS:
        for token, expected, label in [(2, DENIED, "private input rejected"), (1, 0, "platform input accepted")]:
            status = b.action(qid, kind=8 if qid < 0x20 else 10, token=token)
            b.expect(f"Native 0x{qid:04x} {label} with original arguments and OUT",
                     status == expected and b.original_calls[-1] == b.last_args and
                     b.last_request == NATIVE_REQUEST)
    b.expect("Native and platform questions use no private dialog or write",
             b.record.writes == writes and b.dll.test_dialogs() == dialogs)
    b.expect("The original ExtractConfig and RouteConfig pointers stay intact", b.dll.test_routing_intact())


def enroll_change(b):
    b.expect("Absent variable initializes as unconfigured", b.init == 6 and b.record.record is None)
    ordinary(b)
    start = b.dll.test_dialogs()
    b.expect("Unprivileged Security cannot enroll",
             b.action(SET_PASSWORD) == DENIED and b.record.writes == 0 and b.dll.test_dialogs() == start)
    b.expect("An absent record denies entry to Ai Tweaker", b.open(AI, "!") == DENIED)
    b.expect("Privileged Security opens", b.open(SECURITY) == 0)
    b.expect("Action type is checked before input", b.action(SET_PASSWORD, kind=0) == UNSUPPORTED)
    b.expect("Unsupported browser action is rejected", b.action(SET_PASSWORD, action=9) == UNSUPPORTED)
    b.expect("Selected question must match the private action", b.action(SET_PASSWORD, selected=0x271E) == DENIED)
    b.expect("Escape during enrollment confirmation makes no write",
             b.action(SET_PASSWORD, enter(OLD) + "\x1b") == DENIED and b.record.writes == 0)
    b.expect("Mismatched confirmation makes no write",
             b.action(SET_PASSWORD, enter(OLD) + enter(WRONG) + "!") == DENIED and b.record.writes == 0)

    nested = []
    def repeat_in_callback():
        value, request = U16(0), U64(0)
        nested.append(b.dll.test_action(0, SET_PASSWORD, 10, C.byref(value), C.byref(request)))
    b.record.on_set = repeat_in_callback
    b.expect("Enrollment commits exactly once despite callback reentry",
             b.action(SET_PASSWORD, enter(OLD) * 2 + "!") == 0 and nested == [DENIED] and
             b.last_request == 0 and b.record.writes == 1)
    first = b.record.record
    b.expect("Independent PBKDF2 and checksum match the first 128-byte record",
             independent_record(first, 1, OLD))
    text = b.dll.test_text()
    b.expect("The real enrollment dialog masks both entries",
             OLD not in text and text.count("*") == 2 * len(OLD))
    dialogs = b.dll.test_dialogs()
    first_ack = b.action(SET_PASSWORD, action=1)
    second_ack = b.action(SET_PASSWORD, action=1)
    b.expect("CHANGED and a repeated acknowledgement cannot prompt or commit",
             first_ack == 0 and second_ack in (0, DENIED) and b.record.record == first and
             b.dll.test_dialogs() == dialogs and b.record.writes == 1)
    b.expect("A repeated CHANGING action cannot reuse credentials from the completed dialog",
             b.action(SET_PASSWORD, "\x1b") == DENIED and b.dll.test_used() == 1 and
             b.record.writes == 1 and b.record.record == first)
    b.expect("Incorrect current password cannot change the record",
             b.action(SET_PASSWORD, change(WRONG, NEW)) == DENIED and b.record.record == first and
             b.record.writes == 1)
    b.expect("Safe forms remain available during the retry delay",
             b.open(MAIN) == 0 and b.open(SECURITY) == 0)
    b.expect("A retry after leaving and reentering Security still observes the same boot delay",
             b.action(SET_PASSWORD, "!") == DENIED and b.dll.test_used() == 1 and b.record.writes == 1)
    b.time_ms += 5000
    b.expect("Correct current password commits the replacement",
             b.action(SET_PASSWORD, change(OLD, NEW)) == 0 and b.record.writes == 2)
    second = b.record.record
    b.expect("New salt, generation and verifier match the new password",
             independent_record(second, 2, NEW) and first[32:64] != second[32:64] and
             not independent_record(second, 2, OLD))
    b.expect("Security verify accepts the stored password without writing",
             b.action(VERIFY, enter(NEW)) == 0 and b.record.writes == 2)
    b.expect("A Security verify cannot authorize the next Ai Tweaker visit",
             b.open(AI, "\x1b") == DENIED and b.dll.test_used() == 1 and b.record.writes == 2)


def cold_clear(b):
    keep = b.record.record
    b.expect("Fresh process starts enabled and locked using the changed record",
             b.init == 0 and not b.dll.test_flags() & GRANTED and independent_record(keep, 2, NEW))
    b.expect("Previous password fails after a cold start", b.open(AI, enter(OLD) + "!") == DENIED)
    b.time_ms += 5000
    b.expect("Current password opens Ai Tweaker after a cold start", b.open(AI, enter(NEW)) == 0)
    dialogs = b.dll.test_dialogs()
    b.expect("Rendering the same visit does not reprompt", b.dll.w890_menu_check() == 0 and
             b.dll.test_dialogs() == dialogs)
    b.expect("Leaving for Main and reentering prompts again",
             b.open(MAIN) == 0 and b.open(AI, "\x1b") == DENIED and b.dll.test_used() == 1)
    b.expect("A fresh visit accepts the current password again", b.open(AI, enter(NEW)) == 0)
    b.dll.w890_menu_invalidate()
    b.expect("Form close invalidates the rendered visit", b.dll.w890_menu_check() == DENIED)
    b.expect("A new FORM_OPEN verifies the current password", b.open(AI, enter(NEW)) == 0)
    b.generation += 1
    b.page(AI)
    b.expect("A changed HII generation invalidates the old render without notification",
             b.dll.w890_menu_check() == DENIED)
    b.expect("Refreshed form may be cancelled while locked", b.open(AI, "\x1b") == DENIED)
    b.expect("Refreshed form requires fresh valid input", b.open(AI, enter(NEW)) == 0)
    ordinary(b)
    b.expect("Password management opens on Security", b.open(SECURITY) == 0)
    b.expect("Wrong current password cannot clear the record",
             b.action(CLEAR, enter(OLD) + "Y!") == DENIED and b.record.record == keep)
    b.time_ms += 5000
    b.expect("Declining clear confirmation retains every stored byte",
             b.action(CLEAR, enter(NEW) + "N") == DENIED and b.record.record == keep and
             b.record.writes == 0)
    b.expect("Confirmed clear with the current password succeeds",
             b.action(CLEAR, enter(NEW) + "Y!") == 0 and b.record.writes == 1)
    b.expect("Clear commits a valid disabled record and removes the verifier",
             independent_record(b.record.record, 3, None))
    dialogs = b.dll.test_dialogs()
    b.expect("Cleared Ai Tweaker opens without a dialog",
             b.open(AI) == 0 and b.dll.test_dialogs() == dialogs)


def cold_disabled(b):
    b.expect("Disabled state survives another cold start",
             b.init == 0 and independent_record(b.record.record, 3, None) and
             b.dll.test_flags() & DISABLED)
    b.expect("Cleared Ai Tweaker opens across cold start without credentials",
             b.open(AI) == 0 and b.dll.test_dialogs() == 0 and b.record.writes == 0)
    ordinary(b)


def rejected(b):
    previous = b.record.record
    b.expect("Enabled record opens Security", b.init == 0 and b.open(SECURITY) == 0)
    for qid, script in [(SET_PASSWORD, change(NEW, OLD)), (CLEAR, enter(NEW) + "Y!")]:
        b.record.failure = "reject"
        writes = b.record.writes
        b.expect(f"Rejected 0x{qid:04x} with identical readback is retryable",
                 b.action(qid, script) == DENIED and b.record.record == previous and
                 b.record.writes == writes + 1 and not b.dll.test_flags() & FAULT)
    b.expect("A rejected change does not replace the valid password", b.open(AI, enter(NEW)) == 0)
    b.expect("Failed replacement is rejected on reentry", b.open(AI, enter(OLD) + "!") == DENIED)
    b.time_ms += 5000
    b.expect("Clean write failure can be retried successfully via Security",
             b.open(SECURITY) == 0 and b.action(SET_PASSWORD, change(NEW, OLD)) == 0 and
             independent_record(b.record.record, 3, OLD))


def interrupted(b, mode):
    b.expect("Security starts with valid data", b.init == 0 and b.open(SECURITY) == 0)
    previous = b.record.record
    if mode == "external-change":
        changed = bytearray(previous)
        changed[96] ^= 1
        b.record.path.write_bytes(changed)
    elif mode == "false-success-gop-change":
        b.record.on_set = b.dll.test_replace_gop
        b.record.failure = "false-success"
    elif mode == "late-error-refresh":
        def repaint_another_form():
            b.dll.w890_menu_invalidate()
            b.generation += 1
            b.page(MAIN)
            b.dll.test_repaint()
        b.record.on_set = repaint_another_form
        b.record.failure = "late-error"
    else:
        b.record.failure = mode
    b.expect("Inconsistent persistence outcome is reported as failure",
             b.action(SET_PASSWORD, change(NEW, OLD)) == DENIED)
    attempted = 0 if mode == "external-change" else 1
    b.expect("Uncertain write closes the provider for this boot with no compensating write",
             b.dll.test_flags() & FAULT and b.record.writes == attempted)
    b.expect("Faulted provider cannot grant a private visit", b.open(AI) == DENIED)
    ordinary(b)
    if mode in ("false-success", "false-success-gop-change"):
        expected = b.record.record == previous
    elif mode in ("late-error", "late-error-refresh", "unreadable", "warning"):
        expected = independent_record(b.record.record, 3, OLD)
    else:
        expected = not independent_record(b.record.record, 2, NEW) and not independent_record(b.record.record, 3, OLD)
    b.expect("Actual durable bytes agree with the injected device outcome", expected)


def cold_after(b, mode):
    if mode in ("torn", "external-change", "attributes"):
        b.expect("Cold boot rejects invalid data or attributes", b.init == 5 and b.dll.test_flags() & FAULT)
        b.expect("Invalid data cannot become enrollment authority", b.open(AI) == DENIED)
        ordinary(b)
        b.expect("Corruption leaves private data untouched",
                 b.open(SECURITY) == 0 and b.action(SET_PASSWORD) == DENIED and b.record.writes == 0)
        return
    expected, other = (NEW, OLD) if mode == "false-success" else (OLD, NEW)
    b.expect("Cold boot starts from durable state with no old grant", b.init == 0 and not b.dll.test_flags() & GRANTED)
    b.expect("Password absent from durable state is rejected", b.open(AI, enter(other) + "!") == DENIED)
    b.time_ms += 5000
    b.expect("Password actually committed is accepted without recovery writes",
             b.open(AI, enter(expected)) == 0 and b.record.writes == 0)


def session_events(b):
    previous = b.record.record
    def refresh():
        b.dll.w890_menu_invalidate()
        b.generation += 1
        b.page(SECURITY)
        b.dll.test_repaint()
    b.expect("Real input dialog starts from Security", b.init == 0 and b.open(SECURITY) == 0)
    b.on_key(3, refresh)
    b.expect("Refresh during ReadKey discards a partially entered password",
             b.action(SET_PASSWORD, change(NEW, OLD)) == DENIED and b.record.record == previous and
             b.record.writes == 0)
    b.expect("Revoked dialog leaves the new framebuffer intact and can be reopened",
             not b.dll.test_console_errors() and not b.dll.test_flags() & FAULT and b.open(SECURITY) == 0)
    b.record.on_get = refresh
    b.expect("Refresh during persistence pre-read prevents SetVariable",
             b.action(SET_PASSWORD, change(NEW, OLD)) == DENIED and b.record.writes == 0 and
             b.record.record == previous)
    b.expect("After pre-read revocation the prior credential still works",
             not b.dll.test_flags() & FAULT and b.open(AI, enter(NEW)) == 0)
    def change_generation_without_notification():
        b.generation += 1
        b.page(AI)
        b.dll.test_repaint()
    b.on_key(2, change_generation_without_notification)
    b.expect("A lost HII notification cannot authorize the old Ai Tweaker dialog",
             b.open(AI, enter(NEW)) == DENIED and not b.dll.test_console_errors() and
             not b.dll.test_flags() & FAULT)
    b.expect("Security reopens before the post-commit interruption", b.open(SECURITY) == 0)
    b.record.on_set = refresh
    b.expect("A revoked visit cannot report success even when the write commits",
             b.action(SET_PASSWORD, change(NEW, OLD)) == DENIED and b.record.writes == 1 and
             independent_record(b.record.record, 3, OLD))
    b.expect("New visits use the record confirmed by readback", b.open(AI, enter(OLD)) == 0)
    b.expect("A foreign HII handle cannot borrow a protected visit", b.open(AI, own=False) == DENIED)


def run(case, dll, path):
    b = Browser(dll, case, path, bad_attributes=case == "cold-attributes")
    flows = {"enroll-change": enroll_change, "cold-clear": cold_clear, "cold-disabled": cold_disabled,
             "reject": rejected, "session-events": session_events}
    if case in flows:
        flows[case](b)
    elif case.startswith("cold-"):
        cold_after(b, case.removeprefix("cold-"))
    else:
        interrupted(b, case)
    print(json.dumps(b.finish()))


if __name__ == "__main__":
    run(sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3]))

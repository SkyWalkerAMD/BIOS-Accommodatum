"""Link the released A5710 archives and verify the credential adapter's write contract."""
import argparse
import ctypes as C
import json
from pathlib import Path
import secrets
import subprocess
import sys


HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
sys.path.insert(0, str(BOARD))
sys.path.insert(0, str(BOARD / "password"))
from build import compiler_environment
from test_core import (DENIED, DEVICE_ERROR, ENABLED, FAULT, FAULT_MODE, GUID, MISSING,
                       NAME, OK, STORAGE, Session, VariableService, check_record, ensure,
                       load, sha256)


LEGACY = BOARD / "oem-integration" / "W890-SAGE-0603-AiTweaker-OEM.lib"
LEGACY_SHA256 = "9ebb29366ffc863ffb90332206f9222469d3555cc905bdfe8c157fa410f87204"
WRITE_PROTECTED = (1 << 63) | 8
EXPORTS = ("w890_store_init", "ap_session_begin", "ap_session_end", "ap_can_enter",
           "ap_unlock", "ap_set_password", "ap_clear_password")
STATUS = {OK: "AP_OK", STORAGE: "AP_STORAGE_FAILED", FAULT: "AP_CREDENTIAL_ERROR"}


def load_archive(archive, zig, work, env, name):
    dll = work / (name + ".dll")
    subprocess.run([zig, "lld-link", "/dll", "/noentry", "/nodefaultlib", "/machine:x64",
                    "/timestamp:0", "/out:" + str(dll), *("/export:" + n for n in EXPORTS),
                    archive], env=env, check=True)
    return load(dll)


class ObservedVariables(VariableService):
    def __init__(self, original, scenario):
        super().__init__()
        self.record = original
        self.scenario = scenario
        self.write_mode = {"refused": "reject", "discarded": "drop",
                           "error_after_commit": "error_after_commit"}.get(scenario, "normal")
        self.events = []
        self.candidate = None
        self.awaiting_read = False

    def set(self, name, guid, attrs, size, data):
        self.candidate = C.string_at(data, size)
        result = super().set(name, guid, attrs, size, data)
        if self.scenario == "refused" and result == DEVICE_ERROR and not self.unexpected_keys:
            result = WRITE_PROTECTED
        self.events.append({"call": "SetVariable", "efi_status": hex(result),
                            "bytes": size, "attributes": attrs})
        self.awaiting_read = True
        return result

    def get(self, name, guid, attrs, size, output):
        after_write = self.awaiting_read
        self.awaiting_read = False
        durable = self.record
        if after_write and durable is not None:
            if self.scenario == "mismatch":
                self.record = durable[:-1] + bytes([durable[-1] ^ 1])
            elif self.scenario == "short":
                self.record = durable[:-1]
        try:
            result = super().get(name, guid, attrs, size, output)
        finally:
            self.record = durable
        event = {"call": "GetVariable", "efi_status": hex(result)}
        if result == 0:
            event.update(bytes=size[0], attributes=attrs[0])
            if after_write:
                event["matches_set_payload"] = C.string_at(output, size[0]) == self.candidate
        self.events.append(event)
        return result


def check_rotation(lib, original, old, new, scenario, expected_status, expected_mode,
                   durable_new, set_status, read_bytes, exact):
    service = ObservedVariables(original, scenario)
    session = Session(lib, service, OK)
    start = len(service.events)
    result = session.set(old, new)
    ensure(result, expected_status, "Change result " + scenario)
    ensure(session.core.mode, expected_mode, "In-session mode " + scenario)
    transaction = service.events[start:]
    ensure([e["call"] for e in transaction], ["GetVariable", "GetVariable", "SetVariable", "GetVariable"],
           "Session check, prewrite snapshot, one write and one readback " + scenario)
    ensure(service.writes, 1, "Write count " + scenario)
    snapshot = {"call": "GetVariable", "efi_status": "0x0", "bytes": 128, "attributes": 3}
    ensure(transaction[:2], [snapshot, snapshot], "Session and prewrite snapshots " + scenario)
    ensure(transaction[2], {"call": "SetVariable", "efi_status": hex(set_status),
                            "bytes": 128, "attributes": 3}, "Set parameters " + scenario)
    ensure(transaction[3], {"call": "GetVariable", "efi_status": "0x0", "bytes": read_bytes,
                            "attributes": 3, "matches_set_payload": exact}, "Readback " + scenario)
    check_record(service.candidate, new, 2)
    generation = 2 if durable_new else 1
    check_record(service.record, new if durable_new else old, generation)
    ensure(service.record, service.candidate if durable_new else original, "Durable bytes " + scenario)
    for attempt, accepted in ((old, not durable_new), (new, durable_new)):
        fresh = Session(lib, service, OK)
        ensure(fresh.enter(attempt), OK if accepted else DENIED, "Fresh challenge " + scenario)
        fresh.end()
    ensure(service.writes, 1, "Reopen or challenge wrote to storage " + scenario)
    ensure(service.unexpected_keys, 0, "Unexpected variable or write metadata " + scenario)
    return {"case": scenario, "change_status": STATUS[result], "success_confirmed": result == OK,
            "post_call_mode": "enabled" if expected_mode == ENABLED else "fault",
            "transaction": transaction, "fixture_backing_store_generation": generation,
            "fresh_session_accepts": "B" if durable_new else "A",
            "fresh_session_rejects": "A" if durable_new else "B"}


def run(library, zig, work):
    ensure(sha256(LEGACY), LEGACY_SHA256, "Archived pre-upgrade library identity")
    env = compiler_environment(zig, work)
    legacy = load_archive(LEGACY, zig, work, env, "pre-upgrade")
    current = load_archive(library, zig, work, env, "current")
    old, new = (secrets.token_hex(16).encode("ascii") for _ in range(2))
    ensure(old != new, True, "Synthetic credential collision")
    original = ObservedVariables(None, "normal")
    enrollment = Session(legacy, original, MISSING)
    ensure(enrollment.set(b"", old), OK, "Legacy manual enrollment")
    ensure(original.writes, 1, "Legacy enrollment write count")
    ensure(original.unexpected_keys, 0, "Legacy storage namespace")
    check_record(original.record, old, 1)
    enrollment.end()
    upgrade = Session(current, original, OK)
    ensure(upgrade.enter(old), OK, "Legacy record recognized by the delivered archive")
    ensure(original.writes, 1, "Upgrade silently rewrote the legacy record")
    ensure(original.unexpected_keys, 0, "Unexpected variable on upgrade")
    upgrade.end()
    cases = (
        ("normal", OK, ENABLED, True, 0, 128, True),
        ("refused", STORAGE, ENABLED, False, WRITE_PROTECTED, 128, False),
        ("discarded", STORAGE, ENABLED, False, 0, 128, False),
        ("mismatch", FAULT, FAULT_MODE, True, 0, 128, False),
        ("short", FAULT, FAULT_MODE, True, 0, 127, False),
        ("error_after_commit", FAULT, FAULT_MODE, True, DEVICE_ERROR, 128, True),
    )
    results = [check_rotation(current, original.record, old, new, *case) for case in cases]
    return {"board": "A5710", "version": "0603", "policy_sha256": sha256(library),
            "legacy_policy_sha256": LEGACY_SHA256, "key": {"name": NAME, "guid": str(GUID),
            "attributes": 3, "wire_format": "W890SPW1", "version": 1, "bytes": 128},
            "fixture": "Windows x64 DLLs linked directly from both COFF archives. Variable services are supplied by the host.",
            "scope": "Credential adapter and fresh session authentication. Durable outcomes describe the injected backing store.",
            "legacy_enrollment": {"generation": 1, "recognized_without_rewrite": True},
            "independent_record_checks": ["header", "generation", "SHA-256", "PBKDF2-HMAC-SHA256"],
            "cases": results}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, required=True)
    parser.add_argument("--zig", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.library.resolve(), args.zig.resolve(), args.work.resolve())
    args.report.write_bytes((json.dumps(result, indent=2) + "\n").encode("utf-8"))
    print("Verified", len(result["cases"]), "storage transactions for", result["policy_sha256"])

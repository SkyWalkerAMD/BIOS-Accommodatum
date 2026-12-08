"""Build and test the production C core and UEFI variable adapter on Windows x64."""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import secrets
import struct
import subprocess
import sys

from verify_namespace import GUID, NAME, TRACK, baseline, verify


HERE = Path(__file__).resolve().parent
SOURCES = ("password_core.c", "password_crypto.c", "w890_store.c")
OK, DENIED, ARG, OUTSIDE, STALE, FAULT, MISSING, RATE, STORAGE, ENTROPY = range(10)
UNCONFIGURED, ENABLED, DISABLED, FAULT_MODE = range(4)
EFI_ERROR = 1 << 63
DEVICE_ERROR = EFI_ERROR | 7
NOT_FOUND = EFI_ERROR | 14
BUFFER_TOO_SMALL = EFI_ERROR | 5
ROUNDS = 600_000


def ensure(actual, expected, label):
    # Do not include the values; assertions can involve synthetic credentials.
    if actual != expected:
        raise AssertionError(label)


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def build(zig, scratch, *, extra_sources=(), include_dirs=(), library_name="w890_credential_tests"):
    temp = scratch / "tmp"
    temp.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    for name in ("TMP", "TEMP", "TMPDIR"):
        env[name] = str(temp)
    for name, folder in {
        "CARGO_HOME": "cargo-home", "CARGO_TARGET_DIR": "cargo-target",
        "GOCACHE": "go-build", "GOMODCACHE": "go-mod", "GARBLE_CACHE": "garble-cache",
        "UV_CACHE_DIR": "uv-cache", "PIP_CACHE_DIR": "pip-cache",
        "npm_config_cache": "npm-cache", "ZIG_LOCAL_CACHE_DIR": "zig-local",
        "ZIG_GLOBAL_CACHE_DIR": "zig-global",
    }.items():
        env[name] = str(scratch / folder)
    version = subprocess.check_output([zig, "version"], env=env, text=True).strip()
    ensure(version, "0.14.1", "Zig 0.14.1 is required for this reproducibility check")
    flags = ["-target", "x86_64-unknown-windows-msvc", "-nostdinc",
             "-isystem", str(zig.parent / "lib" / "include"), "-std=c11", "-O2",
             "-g0", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
             "-mno-red-zone", "-Wall", "-Wextra", "-Werror", "-DAITWK_TEST_EXPORT"]
    for folder in include_dirs:
        flags.extend(["-I", str(folder)])
    sources = [*(HERE / name for name in SOURCES), *extra_sources]
    binaries = []
    for folder in ("build-a", "build-b"):
        out = scratch / folder
        out.mkdir(exist_ok=True)
        objects = []
        for source in sources:
            obj = out / (source.stem + ".obj")
            subprocess.run([zig, "clang", *flags, "-c", source, "-o", obj],
                           env=env, check=True)
            objects.append(obj)
        dll = out / (library_name + ".dll")
        subprocess.run([zig, "lld-link", "/dll", "/noentry", "/nodefaultlib",
                        "/machine:x64", "/timestamp:0", "/out:" + str(dll), *objects],
                       env=env, check=True)
        binaries.append(dll)
    ensure(binaries[0].read_bytes(), binaries[1].read_bytes(), "Independent test DLL builds differ")
    raw = binaries[0].read_bytes()
    pe = struct.unpack_from("<I", raw, 0x3c)[0]
    ensure(raw[pe:pe + 4], b"PE\0\0", "PE signature")
    ensure(struct.unpack_from("<HH", raw, pe + 4)[0], 0x8664, "Test binary architecture")
    ensure(struct.unpack_from("<H", raw, pe + 24)[0], 0x20b, "Test binary PE32+ type")
    ensure(struct.unpack_from("<II", raw, pe + 24 + 112 + 8), (0, 0), "Unexpected imports")
    return binaries[0], {"zig_version": version, "zig_exe_sha256": sha256(zig),
                         "type": "host test DLL, PE32+ x86-64", "imports": 0,
                         "independent_builds": 2, "bytes": len(raw), "sha256": sha256(binaries[0])}


class Env(C.Structure):
    _fields_ = [(key, C.c_void_p) for key in ("context", "read", "persist", "entropy", "clock")]


class Core(C.Structure):
    _fields_ = [("env", Env), ("record", C.c_ubyte * 128),
                ("token", C.c_uint64), ("last_ms", C.c_uint64), ("retry_at", C.c_uint64),
                ("failures", C.c_uint32), ("mode", C.c_uint32), ("active", C.c_ubyte),
                ("unlocked", C.c_ubyte), ("busy", C.c_ubyte), ("clock_valid", C.c_ubyte)]


class Store(C.Structure):
    _fields_ = [(key, C.c_void_p) for key in ("core", "get", "set", "platform", "random", "clock")]


PTR = C.c_void_p
SZ = C.c_size_t
U64 = C.c_uint64
GET = C.CFUNCTYPE(U64, PTR, PTR, C.POINTER(C.c_uint32), C.POINTER(SZ), PTR)
SET = C.CFUNCTYPE(U64, PTR, PTR, C.c_uint32, SZ, PTR)
RNG = C.CFUNCTYPE(C.c_int, PTR, PTR, SZ)
CLOCK = C.CFUNCTYPE(C.c_int, PTR, C.POINTER(U64))


def load(dll):
    lib = C.CDLL(str(dll))
    cp = C.POINTER(Core)
    for name, (result, args) in {
        "w890_store_init": (C.c_int, [cp, C.POINTER(Store), GET, SET, PTR, RNG, CLOCK]),
        "ap_session_begin": (U64, [cp]), "ap_session_end": (None, [cp]),
        "ap_can_enter": (C.c_int, [cp]),
        "ap_unlock": (C.c_int, [cp, U64, PTR, SZ]),
        "ap_set_password": (C.c_int, [cp, U64, PTR, SZ, PTR, SZ]),
        "ap_clear_password": (C.c_int, [cp, U64, PTR, SZ]),
    }.items():
        fn = getattr(lib, name)
        fn.argtypes, fn.restype = args, result
    return lib


class VariableService:
    """UEFI storage and injectable failures. Credentials are generated for each run."""

    def __init__(self):
        self.record = None
        self.attrs = 3
        self.ms = 10_000
        self.write_mode = "normal"
        self.next_read_error = self.rng_error = False
        self.on_clock = None
        self.writes = self.unexpected_keys = 0
        self.callbacks = (GET(self.get), SET(self.set), RNG(self.random), CLOCK(self.clock))

    def key_ok(self, name, guid):
        ok = C.wstring_at(name) == NAME and C.string_at(guid, 16) == GUID.bytes_le
        if not ok:
            self.unexpected_keys += 1
        return ok

    def get(self, name, guid, attrs, size, output):
        if not self.key_ok(name, guid) or self.next_read_error:
            self.next_read_error = False
            return DEVICE_ERROR
        if self.record is None:
            return NOT_FOUND
        capacity = size[0]
        attrs[0], size[0] = self.attrs, len(self.record)
        if capacity < len(self.record):
            return BUFFER_TOO_SMALL
        C.memmove(output, self.record, len(self.record))
        return 0

    def set(self, name, guid, attrs, size, data):
        if not self.key_ok(name, guid):
            return DEVICE_ERROR
        self.writes += 1
        if attrs != 3 or size != 128:
            self.unexpected_keys += 1
            return DEVICE_ERROR
        if self.write_mode == "reject":
            return DEVICE_ERROR
        if self.write_mode == "drop":
            return 0
        record = C.string_at(data, size)
        self.record = record
        if self.write_mode == "torn":
            self.record = record[:-1]
        if self.write_mode == "unreadable":
            self.next_read_error = True
        return DEVICE_ERROR if self.write_mode == "error_after_commit" else 0

    def random(self, opaque, target, size):
        if self.rng_error:
            return 1
        C.memmove(target, secrets.token_bytes(size), size)
        return 0

    def clock(self, opaque, target):
        if self.on_clock:
            callback, self.on_clock = self.on_clock, None
            callback()
        target[0] = self.ms
        return 0


class Session:
    def __init__(self, lib, service, expected_status):
        self.lib, self.service = lib, service
        self.core, self.store = Core(), Store()
        self.ptr = C.byref(self.core)
        get, put, rng, now = service.callbacks
        status = lib.w890_store_init(self.ptr, C.byref(self.store), get, put, None, rng, now)
        ensure(status, expected_status, "Initialization status")
        self.begin()

    def begin(self):
        self.token = self.lib.ap_session_begin(self.ptr)

    def end(self):
        self.lib.ap_session_end(self.ptr)

    def enter(self, password, token=None):
        return self.lib.ap_unlock(self.ptr, self.token if token is None else token,
                                  password, len(password))

    def allowed(self):
        return bool(self.lib.ap_can_enter(self.ptr))

    def set(self, old, new):
        return self.lib.ap_set_password(self.ptr, self.token, old, len(old), new, len(new))

    def clear(self, old):
        return self.lib.ap_clear_password(self.ptr, self.token, old, len(old))


def check_record(record, password, generation):
    enabled = password is not None
    header = struct.unpack_from("<8sHHIIIQ", record)
    expect = (b"W890SPW1", 1, 128, int(enabled), int(enabled), ROUNDS if enabled else 0, generation)
    ensure(header, expect, "Wire record header")
    ensure(hashlib.sha256(record[:96]).digest(), record[96:], "Integrity digest")
    if enabled:
        expected = hashlib.pbkdf2_hmac("sha256", password, record[32:64], ROUNDS, 32)
        ensure(record[64:96], expected, "Independent PBKDF2-SHA256 oracle")
    else:
        ensure(record[32:96], bytes(64), "Cleared record contains residual credential")


def run_tests(lib):
    passed = []
    service = VariableService()
    old, new, wrong = (secrets.token_urlsafe(24).encode("ascii") for _ in range(3))
    active = Session(lib, service, MISSING)
    ensure(active.core.mode, UNCONFIGURED, "Factory mode")
    ensure(active.allowed(), False, "Factory state requires explicit enrollment")
    ensure(active.enter(old), MISSING, "Factory state must not grant access")
    ensure(active.set(b"", b"short"), ARG, "Short enrollment")
    ensure(active.set(b"", bytes(129)), ARG, "Oversized enrollment")
    service.rng_error = True
    ensure(active.set(b"", old), ENTROPY, "Entropy error")
    ensure(service.writes, 0, "Write on invalid input")
    service.rng_error = False
    service.write_mode = "reject"
    ensure(active.set(b"", old), STORAGE, "Failed first enrollment")
    ensure(service.record, None, "Failed enrollment left a record")
    service.write_mode = "normal"
    ensure(active.set(b"", old), OK, "First enrollment")
    original = service.record
    check_record(original, old, 1)
    ensure(active.allowed(), False, "Enrollment implicitly unlocked menu")
    passed.append("factory state, length policy, entropy failure and verified enrollment")

    writes = service.writes
    ensure(active.enter(wrong), DENIED, "Incorrect password")
    ensure(active.enter(old), RATE, "Immediate retry")
    previous_token = active.token
    active.end()
    ensure(active.enter(old), OUTSIDE, "Access outside a visit")
    active.begin()
    ensure(active.enter(old, previous_token), STALE, "Stale visit token")
    ensure(active.enter(old), RATE, "Re-entry lost the cooldown")
    service.ms += 5000
    ensure(active.enter(old), OK, "Correct access credential")
    ensure(active.allowed(), True, "Correct entry did not grant access")
    ensure(active.set(wrong, new), DENIED, "Wrong current credential after unlocking")
    service.ms += 5000
    ensure(active.clear(wrong), DENIED, "Wrong current credential on clear")
    ensure(service.writes, writes, "Unauthorized management attempted to write storage")
    active.end()
    active.begin()
    ensure(active.allowed(), False, "Grant survived exit/re-entry")
    service.ms += 5000
    passed.append("wrong credential, cooldown, stale visit and management reauthentication")

    service.write_mode = "reject"
    ensure(active.set(old, new), STORAGE, "Change with write error")
    ensure(service.record, original, "Failed change modified NVRAM")
    ensure(bytes(active.core.record), original, "Failed change modified RAM")
    ensure(active.enter(old), OK, "Old credential after failed change")
    ensure(Session(lib, service, OK).enter(old), OK, "Old credential after failed save and reload")
    service.write_mode = "normal"
    ensure(active.set(old, new), OK, "Authorized change")
    ensure(active.allowed(), False, "Change retained previous grant")
    changed = service.record
    check_record(changed, new, 2)
    ensure(original[32:64] != changed[32:64], True, "Replacement salt was reused")
    restarted = Session(lib, service, OK)
    ensure(restarted.enter(old), DENIED, "Old credential accepted after reopening")
    service.ms += 5000
    ensure(restarted.enter(new), OK, "New credential rejected after reopening")
    passed.append("failed change retains old bytes, new salt, new/old credentials after reload")

    service.write_mode = "drop"
    ensure(restarted.clear(new), STORAGE, "Dropped write reported as success")
    ensure(service.record, changed, "Dropped clear changed storage")
    again = Session(lib, service, OK)
    ensure(again.enter(new), OK, "Credential lost after failed clear and reload")
    service.write_mode = "normal"
    ensure(again.clear(new), OK, "Authorized clear")
    cleared = service.record
    check_record(cleared, None, 3)
    fresh = Session(lib, service, OK)
    ensure(fresh.core.mode, DISABLED, "Authorized clear not retained")
    ensure(fresh.allowed(), True, "Authorized clear remained locked")
    ensure(fresh.set(b"", old), OK, "Re-enrollment after explicit clear")
    check_record(service.record, old, 4)
    ensure(fresh.allowed(), False, "Re-enrollment failed to relock")
    passed.append("failed clear survives reload, verified clear, persistent disabled, re-enroll")

    mismatched = b"AITWKP01" + changed[8:96]
    bad_records = (b"", changed[:-1], changed + b"x", bytes(128),
                   changed[:-1] + bytes([changed[-1] ^ 1]),
                   mismatched + hashlib.sha256(mismatched).digest())
    for record in bad_records:
        service.record = record
        faulty = Session(lib, service, FAULT)
        ensure(faulty.core.mode, FAULT_MODE, "Malformed data mode")
        ensure(faulty.allowed(), False, "Malformed data allowed access")
        ensure(faulty.set(b"", old), FAULT, "Malformed data allowed enrollment")
    service.record = changed
    service.attrs = 7
    faulty = Session(lib, service, FAULT)
    ensure(faulty.allowed(), False, "Unexpected runtime attributes")
    service.attrs = 3
    service.next_read_error = True
    faulty = Session(lib, service, FAULT)
    ensure(faulty.allowed(), False, "Read error allowed entrance")
    passed.append("empty, torn, oversized, corrupt, foreign record, bad attributes and read failure")

    for mode in ("torn", "unreadable", "error_after_commit"):
        service.record = changed
        service.write_mode = mode
        visit = Session(lib, service, OK)
        ensure(visit.clear(new), FAULT, "Ambiguous commit was reported as a clean failure")
        ensure(visit.core.mode, FAULT_MODE, "Ambiguous commit retained cached authority")
        ensure(visit.allowed(), False, "Ambiguous commit retained grant")
        recovery_status = FAULT if mode == "torn" else OK
        recovered = Session(lib, service, recovery_status)
        ensure(recovered.allowed(), recovery_status == OK, "Recovery did not follow actual NVRAM")

    service.write_mode = "normal"
    service.record = changed
    outdated = Session(lib, service, OK)
    service.record = cleared
    writes = service.writes
    ensure(outdated.clear(new), FAULT, "Stale writer was allowed to replace a newer record")
    ensure(service.writes, writes, "Stale writer invoked SetVariable")
    ensure(service.record, cleared, "Stale writer overwrote newer bytes")
    ensure(service.unexpected_keys, 0, "Native or unexpected variable names were touched")
    passed.append("ambiguous outcomes fault closed; actual reload and stale writer protection")

    service.record = changed
    owner, granted, waiting = (Session(lib, service, OK) for _ in range(3))
    ensure(granted.enter(new), OK, "Second instance did not unlock with then-current credential")
    ensure(granted.allowed(), True, "Second instance lacked its initial grant")
    ensure(owner.set(new, old), OK, "Owner failed to rotate the credential")
    ensure(granted.allowed(), False, "Previously granted instance retained old protected access")
    ensure(granted.core.mode, FAULT_MODE, "Stale grant failed to revoke its cached credentials")
    ensure(waiting.enter(new), FAULT, "Idle second instance accepted stale old password")
    ensure(Session(lib, service, OK).enter(old), OK, "Current state did not reload after rotation")

    service.record = cleared
    previously_open = Session(lib, service, OK)
    ensure(previously_open.allowed(), True, "Disabled baseline should permit entry")
    ensure(Session(lib, service, OK).set(b"", old), OK, "Re-enrollment by another owner")
    ensure(previously_open.allowed(), False, "Re-enrollment left an old disabled grant open")
    service.record = changed
    reader = Session(lib, service, OK)
    service.on_clock = lambda: setattr(service, "record", cleared)
    ensure(reader.enter(new), FAULT, "Record changed during authentication but granted access")
    ensure(reader.allowed(), False, "In-flight credential change left a grant")
    service.record = changed
    reader = Session(lib, service, OK)
    ensure(reader.enter(new), OK, "Valid grant before read failure")
    service.next_read_error = True
    ensure(reader.allowed(), False, "Point-of-use read failure left an old grant active")
    ensure(reader.core.mode, FAULT_MODE, "Read failure did not invalidate old cached authority")
    ensure(service.unexpected_keys, 0, "Point-of-use revalidation touched other variable keys")
    passed.append("independent instances, changed record during authentication, live grant revocation")
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zig", required=True, type=Path, help="Path to Zig 0.14.1 zig.exe")
    parser.add_argument("--scratch", type=Path, default=Path(".tmp-codex/W890-SAGE/core"))
    parser.add_argument("--stock", type=Path,
                        default=TRACK / "baseline" / baseline.METADATA["firmware"]["zip_name"])
    parser.add_argument("--report", type=Path, help="Optional JSON test report")
    args = parser.parse_args()
    ensure((sys.platform, C.sizeof(PTR)), ("win32", 8), "Host tests require 64-bit Windows Python")
    namespace = verify(args.stock)
    dll, build_report = build(args.zig.resolve(), args.scratch.resolve())
    passed = run_tests(load(dll))
    report = {"result": "PASS", "hardware_tested": False, "scope": "host C core and UEFI service mock",
              "stock_namespace": namespace, "build": build_report, "passed": passed}
    encoded = json.dumps(report, ensure_ascii=True, indent=2)
    if args.report:
        args.report.write_text(encoded + "\n", encoding="utf-8", newline="\n")
    print(encoded)


if __name__ == "__main__":
    main()

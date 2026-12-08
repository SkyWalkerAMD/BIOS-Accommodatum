"""Verify the compiled native publisher against a fault-injected, in-memory HII owner."""
import argparse
import ctypes as C
import hashlib
from importlib import import_module
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
BOARD = HERE.parents[1]
sys.path.insert(0, str(BOARD))
from build_component import build_library, compile_flags
from build_support import SCRATCH, environment, find_zig


STOCK_SHA = "75a727401471a17eeec7d8f96547332faf38a58dfae30750a1f81117a230b4fa"
ALLOCATE, RELEASE, EXPORT, UPDATE, WINDOW, IDENTITY, ACCEPT, RESTORED = range(8)
OK, DENIED, INVALID, IO, ROLLED_BACK, DIRTY, ENDED, BUSY = range(8)
ERROR = (1 << 63) | 7
HOOK = C.CFUNCTYPE(C.c_uint64, C.c_uint32, C.c_size_t, C.c_size_t)


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def parts(data):
    offset = 20
    items = []
    while offset < len(data):
        size = int.from_bytes(data[offset:offset + 3], "little")
        require(4 <= size <= len(data) - offset, "Invalid fixture package extent")
        items.append(data[offset:offset + size])
        offset += size
    return items


def join(header, items):
    body = b"".join(items)
    return header[:16] + struct.pack("<I", len(body) + 20) + body


def normalize(data, slots):
    """Mirror exactly OVMF's additional SKIP2 block in the keyword language."""
    items = parts(data)
    keyword = items[-2]
    require(keyword[46:].startswith(b"x-UEFI-AMI\0") and not keyword[-1], "Unexpected keyword package")
    new_size = len(keyword) + 3
    items[-2] = new_size.to_bytes(3, "little") + keyword[3:-1] + bytes((0x21, slots, 0, 0))
    return join(data, items)


def edit_existing_string(data):
    items = parts(data)
    edited = bytearray(items[1])
    edited[-6] ^= 1
    items[1] = edited
    return join(data, items)


class Database:
    def __init__(self, dll, stock, mode="", owner_path=False):
        self.dll = dll
        self.stock = self.data = stock
        self.mode = mode
        self.owner_path = owner_path
        self.window = True
        self.allocations = {}
        self.errors = []
        self.writes = []
        self.exports = 0
        self.accepted = self.restored = 0
        self.reenter = None
        self.nested = []
        self.hook = HOOK(self.callback)
        dll.native_fixture_bind(self.hook)

    def buffer(self, data):
        block = C.create_string_buffer(data) if isinstance(data, bytes) else (C.c_uint8 * data)()
        address = C.addressof(block)
        self.allocations[address] = block
        return address

    def exported(self):
        if not self.owner_path:
            return self.data
        items = parts(self.data)
        # A database-created DEVICE_PATH containing an End Entire node.
        items.insert(-1, bytes.fromhex("08000008 7fff0400"))
        return join(self.data, items)

    def callback(self, op, a, b):
        try:
            if self.reenter == op:
                self.reenter = None
                self.nested.append([self.dll.native_fixture_call(x) for x in (1, 2, 3)])
            if op == WINDOW:
                return int(self.window)
            if op == IDENTITY:
                return 1
            if op == ALLOCATE:
                if self.mode == "allocate":
                    self.mode = ""
                    return 0
                return self.buffer(a)
            if op == RELEASE:
                del self.allocations[a]
                return 0
            if op == EXPORT:
                self.exports += 1
                if self.mode == "concurrent" and self.exports == 2:
                    self.data = edit_existing_string(self.data)
                data = self.exported()
                C.c_uint64.from_address(a).value = len(data)
                return self.buffer(data)
            if op == UPDATE:
                return self.update(C.string_at(a, b))
            if op == ACCEPT:
                require(tuple((C.c_uint16 * 6).from_address(a)) == tuple(range(5135, 5141)),
                        "Publisher handed off different string IDs")
                require(C.string_at(b, 32) == hashlib.sha256(parts(self.data)[0]).digest(),
                        "Publisher handed off a different forms digest")
                self.accepted += 1
                return int(self.mode != "refuse")
            if op == RESTORED:
                require(self.data == self.stock, "Restoration callback preceded complete restoration")
                self.restored += 1
                return 1
            raise ValueError(f"Unknown fixture operation {op}")
        except BaseException as error:
            self.errors.append(repr(error))
            return 0

    def update(self, data):
        require(all(p[3] != 8 for p in parts(data)), "Attempt to submit an owner DEVICE_PATH")
        self.writes.append(sha(data))
        if len(self.writes) != 1 or data == self.stock:
            self.data = data
            return 0
        if self.mode == "false-success":
            return 0
        if self.mode == "error":
            self.data = data
            return ERROR
        if self.mode == "mixed":
            self.data = join(data, [parts(data)[0], *parts(self.stock)[1:]])
            return ERROR
        if self.mode == "foreign":
            self.data = edit_existing_string(data)
            return ERROR
        if self.mode == "lease":
            self.window = False
        slots = {"normalized": 6, "unknown-keyword": 5}.get(self.mode)
        self.data = normalize(data, slots) if slots is not None else data
        return 0

    def call(self, op):
        result = self.dll.native_fixture_call(op)
        require(not self.errors, f"Model callback error: {self.errors}")
        return result


def cases(dll, stock):
    passed = []
    for mode, path in (("", False), ("normalized", False), ("normalized", True)):
        db = Database(dll, stock, mode, path)
        require(db.call(1) == OK and db.accepted == 1 and len(db.writes) == 1,
                "Exact validated publication failed")
        require(db.call(2) == OK and db.restored == 1 and db.data == stock, "Exact restore failed")
        require(db.call(3) == OK and not db.allocations, "Dispose did not release all live snapshots")
        passed.append("publish_restore_" + ("owner_path_" if path else "") + (mode or "exact"))

    for mode, writes in (("false-success", 1), ("error", 2), ("mixed", 2), ("refuse", 2)):
        db = Database(dll, stock, mode)
        require(db.call(1) == ROLLED_BACK and db.restored == 1 and db.data == stock and
                len(db.writes) == writes, f"Unsafe rollback for {mode}")
        require(db.call(3) == OK and not db.allocations, f"Dispose failed for {mode}")
        passed.append(mode)

    for mode in ("foreign", "unknown-keyword"):
        db = Database(dll, stock, mode)
        require(db.call(1) == DIRTY and len(db.writes) == 1 and db.restored == 0,
                "Unrelated HII content was overwritten")
        before = db.data
        require(db.call(2) == DIRTY and db.data == before and len(db.writes) == 1,
                "Rollback retried a foreign mutation")
        passed.append(mode)

    db = Database(dll, stock, "lease")
    require(db.call(1) == DIRTY and len(db.writes) == 1 and db.accepted == 0, "Lease loss was accepted")
    db.window = True
    require(db.call(2) == OK and db.data == stock and db.call(3) == OK, "Reacquired rollback failed")
    passed.append("lease_loss_then_restoration")

    for mode in ("allocate", "concurrent"):
        db = Database(dll, stock, mode)
        require(db.call(1) == IO and len(db.writes) == 0 and not db.allocations,
                "Pre-write failure left a snapshot or changed the database")
        if mode == "concurrent":
            require(db.data != stock, "Concurrent edit fixture did not take effect")
            db.data = stock  # The external owner restores its own edit.
            db.mode = ""
        require(db.call(1) == OK and db.call(2) == OK and db.call(3) == OK and not db.allocations,
                "Pre-write failure prevented a clean retry")
        passed.append(mode + "_retry")

    db = Database(dll, stock)
    db.reenter = WINDOW
    require(db.call(1) == OK and db.nested == [[BUSY] * 3], "Reentrant owner preflight was accepted")
    require(db.call(2) == OK, "Restore before dispose failed")
    db.reenter = RELEASE
    require(db.call(3) == OK and db.nested == [[BUSY] * 3] * 2 and not db.allocations,
            "Reentrant snapshot release was accepted")
    passed.append("publish_and_dispose_reentry")
    return passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path, help="factory 0603 CAP or its verified raw stock HII package")
    parser.add_argument("--library", type=Path, help="link the host fixture to this release archive")
    parser.add_argument("--report", type=Path, default=BOARD / "validation/native.json")
    args = parser.parse_args()
    if os.name != "nt" or C.sizeof(C.c_void_p) != 8:
        raise SystemExit("Use 64-bit Windows Python")
    if args.firmware.stat().st_size == 1779284:
        stock = args.firmware.read_bytes()
    else:
        stock = import_module("verify-stock").stock_packages(args.firmware)
    require(sha(stock) == STOCK_SHA, "Unrecognized 0603 stock package")
    zig = find_zig()
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="native-", dir=SCRATCH) as temp:
        work = Path(temp)
        env = environment(work)
        lib = args.library.resolve(strict=True) if args.library else build_library(zig, work, env)
        # Also link every production unit including the genuine native identity,
        # bridge and publisher. The test-only callbacks participate only below.
        def run(arguments):
            return subprocess.run([str(zig), *arguments], cwd=work, env=env, check=True)
        run(["lld-link", "/dll", "/noentry", "/machine:x64", "/nodefaultlib", "/opt:noref",
             "/timestamp:0", "/wholearchive:" + str(lib), "/out:native-link.dll"])
        run(["clang", *compile_flags(zig), "-c", str(HERE / "fault_fixture.c"), "-o", "fixture.obj"])
        run(["lld-link", "/dll", "/noentry", "/machine:x64", "/nodefaultlib", "/timestamp:0",
             "fixture.obj", str(lib), "/out:fault-tests.dll"])
        target = work / "fault-tests.dll"
        dll = C.CDLL(str(target))
        try:
            dll.native_fixture_bind.argtypes = [HOOK]
            dll.native_fixture_bind.restype = None
            dll.native_fixture_call.argtypes = [C.c_uint32]
            dll.native_fixture_call.restype = C.c_int
            passed = cases(dll, stock)
        finally:
            # Release the module handle before removing the temporary directory on Windows.
            import _ctypes
            _ctypes.FreeLibrary(dll._handle)
        result = {
            "status": "PASS", "stock_hii_sha256": STOCK_SHA, "component_sha256": sha(lib.read_bytes()),
            "production_whole_archive_link": "PASS", "host_fixture_sha256": sha(target.read_bytes()),
            "cases": passed, "asserted_boundaries": {
                "publisher_and_rollback": "release library",
                "owner_hii_database_window_and_allocations": "host fixtures",
                "physical_hardware": False, "native_asus_setup": False,
            },
        }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"PASS | {len(passed)} native publication transaction cases | {result['component_sha256']}")


if __name__ == "__main__":
    main()

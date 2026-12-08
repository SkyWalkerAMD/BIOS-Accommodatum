"""Check optional Ai Tweaker password boundaries in the submitted A5710 policy library (Windows x64)."""
import argparse
import ctypes as C
import json
from pathlib import Path
import secrets
import subprocess
import sys
from uuid import UUID


HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
sys.path[:0] = [str(BOARD), str(BOARD / "password")]
import test_core as credential
from build import compiler_environment
from verify_baseline import METADATA, digest, stock_cap


U16, U64, PTR, SIZE = C.c_uint16, C.c_uint64, C.c_void_p, C.c_size_t
GUID = C.c_ubyte * 16
STOCK_FORMSET = GUID.from_buffer_copy(UUID("7b59104a-c00d-4158-87ff-f04d6396a915").bytes_le)
ROOT_FORM, TWEAKER, SUBFORM = 0x2710, 0x2713, 0x2ec7


class Page(C.Structure):
    _fields_ = [("handle", PTR), ("formset", C.POINTER(GUID)), ("form", U16)]


class Gate(C.Structure):
    _fields_ = [("core", C.POINTER(credential.Core)), ("visit", U64), ("form", U16)]


Prompt = C.CFUNCTYPE(C.c_int, PTR, C.c_int, PTR, SIZE, C.POINTER(SIZE))


class Services(C.Structure):
    _fields_ = [("context", PTR), ("stock_handle", PTR), ("admin", PTR), ("prompt", Prompt),
                ("get", credential.GET), ("set", credential.SET), ("random", credential.RNG),
                ("clock", credential.CLOCK), ("child_handle", PTR)]


class Policy(C.Structure):
    _fields_ = [("core", credential.Core), ("store", credential.Store), ("gate", Gate),
                ("services", Services), ("epoch", U64), ("navigation", U64)]


class Edit(C.Structure):
    _fields_ = [("owner", PTR), ("epoch", U64), ("form", U16), ("question", U16),
                ("credential_digest", C.c_ubyte * 32), ("value_digest", C.c_ubyte * 32)]


class Variables(credential.VariableService):
    def __init__(self, record=None, attrs=3):
        self.reads = 0
        super().__init__()
        self.record, self.attrs = record, attrs

    def get(self, *args):
        self.reads += 1
        return super().get(*args)


class BrowserFixture:
    """Supplies a stock page origin and a prompt spy. Executes the actual library for each policy decision."""

    def __init__(self, lib, store, expected, password=None):
        self.lib, self.store = lib, store
        self.policy, self.edit = Policy(), Edit()
        self.password, self.prompts = password, []
        self.handle = C.c_ubyte()
        handle = C.addressof(self.handle)
        self.prompt_callback = Prompt(self.prompt)
        self.services = Services(None, handle, None, self.prompt_callback, *store.callbacks, None)
        credential.ensure(lib.w890_init(C.byref(self.policy), C.byref(self.services)), expected,
                          "Unexpected credential initialization")

    def prompt(self, context, kind, dest, capacity, length):
        self.prompts.append(kind)
        if self.password is None or kind != 0 or len(self.password) > capacity:
            return credential.DENIED
        C.memmove(dest, self.password, len(self.password))
        length[0] = len(self.password)
        return credential.OK

    def page(self, form):
        return Page(C.addressof(self.handle), C.pointer(STOCK_FORMSET), form)

    def enter(self, form=TWEAKER):
        return self.lib.w890_enter_page(C.byref(self.policy), self.page(form))

    def edit_action(self, function):
        return function(C.byref(self.policy), self.page(TWEAKER), 1, b"v", 1, C.byref(self.edit))

    def prepare(self):
        return self.edit_action(self.lib.w890_prepare_edit)

    def submit(self):
        return self.edit_action(self.lib.w890_can_submit)


def link_library(library, zig, work):
    env = compiler_environment(zig, work)
    libfile = work / "empty_policy.dll"
    at_edit = [C.POINTER(Policy), Page, U16, PTR, SIZE, C.POINTER(Edit)]
    calls = {"w890_init": [C.POINTER(Policy), C.POINTER(Services)],
             "w890_enter_page": [C.POINTER(Policy), Page],
             "w890_prepare_edit": at_edit, "w890_can_submit": at_edit}
    core_calls = ("w890_store_init", "ap_session_begin", "ap_session_end", "ap_can_enter",
                  "ap_unlock", "ap_set_password", "ap_clear_password")
    exports = ["/export:" + name for name in (*calls, *core_calls)]
    subprocess.run([zig, "lld-link", "/dll", "/noentry", "/nodefaultlib", "/machine:x64",
                    "/timestamp:0", "/out:" + str(libfile), *exports, library], cwd=work, env=env, check=True)
    lib = credential.load(libfile)
    for name, argtypes in calls.items():
        function = getattr(lib, name)
        function.argtypes, function.restype = argtypes, C.c_int
    return lib, digest(libfile.read_bytes())


def exercise(lib):
    eq = credential.ensure
    store = Variables()
    fresh = BrowserFixture(lib, store, credential.MISSING)
    initial_reads = store.reads
    for form in (TWEAKER, SUBFORM, ROOT_FORM, TWEAKER):
        eq(fresh.enter(form), credential.OK, "Factory access on navigation")
    eq(fresh.prepare(), credential.OK, "Factory edit")
    eq(fresh.submit(), 1, "Factory submit")
    eq(store.reads > initial_reads, True, "Factory access never consulted storage")
    eq((fresh.prompts, store.writes, store.unexpected_keys, store.record), ([], 0, 0, None),
       "Factory entry prompted or created a credential")
    results = {"factory_absent": {"prompts": 0, "writes": 0, "edit": True, "submit": True,
                                  "leave_and_reenter": True, "protected_subpage": True}}

    password = secrets.token_hex(16).encode("ascii")
    original = None
    for change in ("became_enrolled", "variable_read_error"):
        store = Variables()
        rows = []
        fixtures = []
        for point in ("enter", "prepare", "submit"):
            active = BrowserFixture(lib, store, credential.MISSING)
            eq(active.enter(), credential.OK, "Could not establish factory visit")
            eq(active.prepare(), credential.OK, "Could not establish factory edit")
            fixtures.append((point, active))
        if change == "became_enrolled":
            writer = credential.Session(lib, store, credential.MISSING)
            eq(writer.set(b"", password), credential.OK, "Concurrent first enrollment")
            credential.check_record(store.record, password, 1)
            original = store.record
        writes = store.writes
        for point, active in fixtures:
            store.next_read_error = change == "variable_read_error"
            reads = store.reads
            outcome = getattr(active, point)()
            eq(outcome, {"enter": credential.FAULT, "prepare": credential.DENIED, "submit": 0}[point],
               "A stale factory permission survived at " + point)
            eq(active.policy.core.mode, credential.FAULT_MODE, "Factory grant survived live discrepancy")
            eq(store.reads > reads, True, "Missing point-of-use read at " + point)
            eq(active.prompts, [], "Fault prompted as an ordinary password")
            rows.append({"operation": point, "return": outcome, "live_read": True,
                         "credential_fault": True})
        eq(store.writes, 1 if change == "became_enrolled" else 0, "Unexpected total writes")
        eq((store.writes - writes, store.unexpected_keys), (0, 0), "A stale grant modified storage")
        eq(store.record, original if change == "became_enrolled" else None, "Record changed")
        results[change] = {"point_of_use": rows, "writes_during_checks": store.writes - writes}

    enrolled = Variables(original)
    cold = BrowserFixture(lib, enrolled, credential.OK, password)
    eq((cold.enter(), cold.prompts, cold.prepare()), (credential.OK, [0], credential.OK),
       "An intact record needs its current password")
    enrolled.record = None
    eq((cold.submit(), cold.policy.core.mode, enrolled.writes, enrolled.unexpected_keys),
       (0, credential.FAULT_MODE, 0, 0), "Deleted record was treated as factory-empty")
    results["enrolled_then_disappeared"] = {"authenticated_first": True, "pending_submit": False,
                                           "credential_fault": True, "writes": enrolled.writes}

    cases = [("checksum_damaged", original[:-1] + bytes([original[-1] ^ 1]), 3),
             ("short_127", original[:-1], 3), ("oversize_129", original + bytes(1), 3),
             ("zero_length_success", b"", 3), ("wrong_attributes", original, 7),
             ("device_error_instead_of_not_found", None, 3)]
    results["rejected_at_initialization"] = []
    for label, record, attrs in cases:
        store = Variables(record, attrs)
        store.next_read_error = label == "device_error_instead_of_not_found"
        faulty = BrowserFixture(lib, store, credential.FAULT)
        eq((faulty.enter(), faulty.policy.core.mode, faulty.submit()), (credential.FAULT, credential.FAULT_MODE, 0),
           "Invalid storage resulted in factory access: " + label)
        eq((faulty.prompts, store.record, store.writes, store.unexpected_keys), ([], record, 0, 0),
           "Faulty storage was changed: " + label)
        results["rejected_at_initialization"].append({"case": label, "access": False, "writes": 0})
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--library", type=Path, default=HERE / "A5710-0603-SubpagePolicy.lib")
    parser.add_argument("--stock", type=Path, default=BOARD / "baseline" / METADATA["firmware"]["zip_name"])
    for name in ("zig", "work", "report"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    stock_hash = digest(stock_cap(args.stock))
    library = args.library.resolve()
    lib, dll_hash = link_library(library, args.zig.resolve(), args.work.resolve())
    report = {"board": "A5710", "version": "0603", "stock_cap_sha256": stock_hash,
              "policy_library": library.name, "policy_sha256": digest(library.read_bytes()),
              "test_dll_sha256": dll_hash,
              "fixture": "Host x64 DLL linked from the supplied firmware library. Simulated UEFI variable services, page origins and prompt spy.",
              "cases": exercise(lib), "physical_machine": False}
    args.report.write_bytes((json.dumps(report, indent=2) + "\n").encode("utf-8"))


if __name__ == "__main__":
    main()

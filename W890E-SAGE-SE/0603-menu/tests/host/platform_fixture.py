"""Host-only services surrounding the compiled board menu, provider and masked UI."""
import ctypes as C
import hashlib
import uuid


PTR = C.c_void_p
U8, U16, U32, U64 = C.c_uint8, C.c_uint16, C.c_uint32, C.c_uint64
SIZE = C.c_size_t
GET = C.CFUNCTYPE(U64, PTR, PTR, C.POINTER(U32), C.POINTER(U64), PTR)
SET = C.CFUNCTYPE(U64, PTR, PTR, U32, U64, PTR)
MEMORY = C.CFUNCTYPE(C.c_int, PTR, SIZE, C.c_int)
ENTROPY = C.CFUNCTYPE(C.c_int, PTR, PTR, SIZE)
CLOCK = C.CFUNCTYPE(C.c_int, PTR, C.POINTER(U64))
ORIGINAL = C.CFUNCTYPE(U64, PTR, U64, U16, U8, PTR, C.POINTER(U64))
EVENT = C.CFUNCTYPE(None)

MAIN, AI, SECURITY = 0x2712, 0x2713, 0x271D
SET_PASSWORD, CLEAR, VERIFY = 0xFFD0, 0xFFD1, 0xFFD2
ADMIN_QUESTIONS = (0x271E, 0x271F, 0x0017, 0x0018)
ERROR = 1 << 63
DENIED, UNSUPPORTED = ERROR | 15, ERROR | 3
FAULT, GRANTED, DISABLED = 32, 4, 8
GUID = uuid.UUID("7aa1505b-ef11-4c41-9002-427f826903e6").bytes_le
NATIVE_REQUEST = 0x1122334455667788
REQUEST_SENTINEL = 0xFEDCBA9876543210


def synthetic_input(label):
    return hashlib.sha256(("W890 public host fixture " + label).encode()).hexdigest()[:16]


OLD, NEW, WRONG, ADMIN = [synthetic_input(tag) for tag in ("first", "next", "invalid", "platform")]


class MemoryRegion(C.Structure):
    _fields_ = [("base", PTR), ("allocation", PTR), ("allocation_flags", U32),
                ("partition", U16), ("length", SIZE), ("state", U32),
                ("flags", U32), ("kind", U32)]


virtual_query = C.WinDLL("kernel32", use_last_error=True).VirtualQuery
virtual_query.restype = SIZE
virtual_query.argtypes = (PTR, C.POINTER(MemoryRegion), SIZE)


def mapped(address, length, writable):
    """Hosted substitute for Runtime02's firmware page-table presence check."""
    if not address or not length or length > (1 << 64) - address:
        return 0
    end = address + length
    while address < end:
        region = MemoryRegion()
        if virtual_query(address, C.byref(region), C.sizeof(region)) != C.sizeof(region):
            return 0
        if region.state != 0x1000 or region.flags & 0x100:  # MEM_COMMIT, PAGE_GUARD
            return 0
        access = region.flags & 0xFF
        allowed = (4, 8, 64, 128) if writable else (2, 4, 8, 32, 64, 128)
        if access not in allowed or region.base + region.length <= address:
            return 0
        address = region.base + region.length
    return 1


class Nvram:
    """One durable private variable. Faults act below the real readback adapter."""
    def __init__(self, path):
        self.path = path
        self.reads = self.writes = 0
        self.attributes = 3
        self.failure = None
        self.readback_error = False
        self.on_get = self.on_set = None

    @property
    def record(self):
        return self.path.read_bytes() if self.path.is_file() else None

    @staticmethod
    def identify(name, guid):
        if C.wstring_at(name) != "AiTweakerPasswordW890V1" or C.string_at(guid, 16) != GUID:
            raise ValueError("attempt to access a different variable")

    def get(self, name, guid, attributes, size, output):
        self.identify(name, guid)
        self.reads += 1
        if self.on_get:
            event, self.on_get = self.on_get, None
            event()
        if self.readback_error:
            self.readback_error = False
            return ERROR | 7
        data = self.record
        if data is None:
            return ERROR | 14
        capacity, size[0] = size[0], len(data)
        if capacity < len(data):
            return ERROR | 5
        attributes[0] = self.attributes
        C.memmove(output, data, len(data))
        return 0

    def set(self, name, guid, attributes, size, source):
        self.identify(name, guid)
        if attributes != 3 or size != 128 or not source:
            raise ValueError("invalid credential attributes, size or deletion")
        self.writes += 1
        if self.on_set:
            event, self.on_set = self.on_set, None
            event()
        fault, self.failure = self.failure, None
        if fault == "reject":
            return ERROR | 9
        if fault == "false-success":
            return 0
        data = C.string_at(source, size)
        if fault == "torn":
            data = data[:64] + self.record[64:]
        self.path.write_bytes(data)
        self.readback_error = fault == "unreadable"
        if fault == "late-error":
            return ERROR | 7
        return 1 if fault == "warning" else 0


class Browser:
    def __init__(self, dll, case, record, bad_attributes=False):
        self.dll = C.CDLL(str(dll))
        self.record = Nvram(record)
        self.record.attributes = 7 if bad_attributes else 3
        self.case = case
        self.time_ms = 10_000
        self.salts = 0
        self.generation = 1
        self.errors = []
        self.checks = []
        self.original_calls = []
        self.admin_inputs = {1: ADMIN, 2: OLD, 3: NEW}
        self.callbacks = []
        signatures = {
            "test_start": (C.c_int, [MEMORY, GET, SET, ENTROPY, CLOCK, ORIGINAL]),
            "test_page": (None, [U16, U64, U8, C.c_int]),
            "test_select": (None, [U16]),
            "test_config": (PTR, []),
            "test_routing_intact": (C.c_int, []),
            "test_action": (U64, [U64, U16, U8, PTR, C.POINTER(U64)]),
            "test_flags": (U32, []),
            "test_keys": (C.c_int, [PTR, SIZE]),
            "test_used": (SIZE, []),
            "test_text": (C.c_wchar_p, []),
            "test_console_errors": (U32, []),
            "test_dialogs": (U32, []),
            "test_key_event": (None, [SIZE, EVENT]),
            "test_repaint": (None, []),
            "test_replace_gop": (None, []),
            "w890_menu_open": (U64, []),
            "w890_menu_check": (U64, []),
            "w890_menu_invalidate": (None, []),
        }
        for name, (result, args) in signatures.items():
            f = getattr(self.dll, name)
            f.restype, f.argtypes = result, args
        hooks = [(MEMORY, mapped, 0), (GET, self.record.get, ERROR | 7),
                 (SET, self.record.set, ERROR | 7), (ENTROPY, self.entropy, 1),
                 (CLOCK, self.clock, 1), (ORIGINAL, self.original, DENIED)]
        for prototype, function, fallback in hooks:
            self.callbacks.append(prototype(self.checked_callback(function, fallback)))
        self.init = self.dll.test_start(*self.callbacks)

    def checked_callback(self, function, fallback):
        def call(*args):
            try:
                return function(*args)
            except Exception as error:
                self.errors.append(f"{function.__name__}: {error}")
                return fallback
        return call

    def entropy(self, _, output, length):
        if length != 32:
            raise ValueError("unexpected salt length")
        self.salts += 1
        sample = hashlib.sha256(f"fixture/{self.case}/{self.salts}".encode()).digest()
        C.memmove(output, sample, len(sample))
        return 0

    def clock(self, _, output):
        output[0] = self.time_ms
        return 0

    def original(self, config, action, qid, kind, value, request):
        args = (config, action, qid, kind, value, C.cast(request, PTR).value)
        self.original_calls.append(args)
        request[0] = NATIVE_REQUEST
        if qid in ADMIN_QUESTIONS:
            token = C.cast(value, C.POINTER(U16))[0]
            return 0 if self.admin_inputs.get(token) == ADMIN else DENIED
        if qid == 0x0009 and action == 2:  # ordinary stock Main OneOf, RETRIEVE
            C.cast(value, C.POINTER(U8))[0] = 3
            return 0
        return ERROR | 7   # distinctive native failure for an ordinary question

    def expect(self, description, condition):
        if self.errors:
            raise AssertionError(f"{self.case}: callback errors: {self.errors}")
        if not condition:
            raise AssertionError(f"{self.case}: {description}")
        self.checks.append(description)

    def input(self, text=""):
        script = C.create_unicode_buffer(text)
        if not self.dll.test_keys(script, len(text)):
            raise ValueError("input fixture overflow")

    def page(self, form, manage=True, own=True):
        self.dll.test_page(form, self.generation, manage, own)

    def open(self, form, script="", manage=True, own=True):
        self.page(form, manage, own)
        self.input(script)
        return self.dll.w890_menu_open()

    def action(self, qid, script="", action=0, kind=10, selected=None, token=0):
        self.dll.test_select(qid if selected is None else selected)
        self.input(script)
        value, request = U16(token), U64(REQUEST_SENTINEL)
        result = self.dll.test_action(action, qid, kind, C.byref(value), C.byref(request))
        self.last_args = (self.dll.test_config(), action, qid, kind, C.addressof(value),
                          C.addressof(request))
        self.last_request = request.value
        self.last_value = value.value
        return result

    def on_key(self, index, event):
        callback = EVENT(self.checked_callback(event, None))
        self.callbacks.append(callback)
        self.dll.test_key_event(index, callback)

    def finish(self):
        errors = self.dll.test_console_errors()
        self.expect("All input requests used scripted keys", not errors & 1)
        self.expect("Every screen allocation is wiped and returned", not errors & 2)
        self.expect("No graphics transfer used a replaced protocol instance", not errors & 16)
        display = "Text attributes, cursor and framebuffer match the expected browser screen"
        self.expect(display + (f" (error bits {errors:#x})" if errors else ""), not errors & 12)
        return {"name": self.case, "checks": self.checks, "GetVariable": self.record.reads,
                "SetVariable_attempts": self.record.writes, "masked_dialogs": self.dll.test_dialogs()}

"""Observe the A5710 factory Setup owner, populated callback registry and menu entry points."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
from uuid import UUID

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM
import pefile
from unicorn import Uc, UcError, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn import x86_const as reg

from check_security_dispatch import AMITSE, CONFIG_ACCESS, SET, SETUP, UNSUPPORTED, factory_owner, map_pe, string_packages
from verify_native import Image, METADATA, artifacts, digest, english_names, inspect_static, native_pages
from verify_native import package_at, require, security_questions, u16, u32


HII_DATABASE = UUID("ef9fc172-a1b2-4693-b327-6d32fc416042")
HII_STRING = UUID("0fd96974-23aa-4cdc-b9cb-98d17750322a")
PACKAGE_LIST = UUID("6a1ee763-d47a-43b4-aabe-ef1de2ab56fc")
LOADED_DEVICE_PATH = UUID("bc62157e-3e33-4fec-9920-2d3b36d750df")
DEVICE_PATH = UUID("09576e91-6d3f-11d2-8e39-00a0c969723b")
FORMSET = UUID("7b59104a-c00d-4158-87ff-f04d6396a915")
CREDENTIAL = UUID("f8cc3901-9791-5bd2-b99b-12f68c6b2168")
VAR_NAME = "W890SageAiTweakerCredential"
STOCK_VAR = UUID("c811fa38-42c8-4579-a9bb-60e94eddfb34")
EFI_GLOBAL = UUID("8be4df61-93ca-11d2-aa0d-00e098032b8c")
HWM_SETUP = UUID("ec87d643-eba4-4bb5-a1e5-3f3e36b20da9")
FIXTURE = 0x3000000
STACK = FIXTURE + 0x1e000
RETURN = FIXTURE + 0x4000
NOT_FOUND, BUFFER_SMALL = (1 << 63) + 14, (1 << 63) + 5


def hii_resource(raw):
    pe = pefile.PE(data=raw)
    resource, = [e for e in pe.DIRECTORY_ENTRY_RESOURCE.entries if str(e.name) == "HII"]
    item = resource.directory.entries[0].directory.entries[0].data.struct
    data = pe.get_data(item.OffsetToData, item.Size)
    size = u32(data, 16)
    require(20 < size <= len(data), "Invalid factory HII resource length")
    return item.OffsetToData, data[:size]


def registrar_interfaces(setup):
    """Check the PE's public exports, direct calls and file-backed function pointers."""
    pe = pefile.PE(data=setup)
    code, = [section for section in pe.sections if section.Name.rstrip(b"\0") == b".text"]
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    decoder.detail = True
    decoder.skipdata = True
    calls = []
    for ins in decoder.disasm(code.get_data()[:code.Misc_VirtualSize], code.VirtualAddress):
        if ins.mnemonic in ("call", "jmp") and ins.operands[0].type == X86_OP_IMM and ins.operands[0].imm == 0x7630:
            calls.append(ins.address)
    export = pe.OPTIONAL_HEADER.DATA_DIRECTORY[0]
    pointers = [e.rva for block in pe.DIRECTORY_ENTRY_BASERELOC for e in block.entries
                if e.type == 10 and pe.get_qword_at_rva(e.rva) == 0x7630]
    require(calls == [0xf684, 0x1cbf5, 0x1d07b] and not pointers and (export.VirtualAddress, export.Size) == (0, 0),
            "Factory registrar references or public PE exports changed")
    return {"setup_pe_export_directory_present": False, "direct_text_calls_to_registrar": len(calls),
            "relocated_image_pointers_to_registrar": len(pointers)}


class FactorySession:
    """Two factory PEs with standard EFI services and a read-only board-variable fixture."""

    def __init__(self, setup, browser, *, menu_image=None):
        self.uc = Uc(UC_ARCH_X86, UC_MODE_64)
        loaded_setup = setup if menu_image is None else menu_image
        self.op, self.bp = Image(loaded_setup), Image(browser)
        map_pe(self.uc, loaded_setup, SETUP)
        map_pe(self.uc, browser, AMITSE)
        self.uc.mem_map(FIXTURE, 0x20000)
        self.pool = FIXTURE + 0x100000
        self.pool_end = self.pool + 0x200000
        self.uc.mem_map(self.pool, self.pool_end - self.pool)
        self.boot, self.rt, self.db, self.string = (FIXTURE+i for i in (0, 0x200, 0x400, 0x480))
        self.image, self.driver, self.hii = (FIXTURE+i for i in (0x600, 0x610, 0x620))
        self.protocols = {}
        self.packages = {}
        self.requests = []
        self.label_writes = []
        self.variable_reads = []
        self.sys = FIXTURE + 0x700
        self.uc.mem_write(self.sys + 8, struct.pack("<I", 0x20064))
        self.put(self.sys + 0x58, self.rt)
        self.put(self.sys + 0x60, self.boot)
        self.next_service = FIXTURE + 0x2000
        for table, offset, method in (
            (self.boot, 0x40, self.allocate), (self.boot, 0x48, self.free),
            (self.boot, 0x50, self.event), (self.boot, 0x98, self.handle_protocol),
            (self.boot, 0xa8, self.notify), (self.boot, 0x140, self.locate),
            (self.boot, 0x148, self.install), (self.boot, 0x160, self.copy), (self.boot, 0x168, self.set_mem),
            (self.rt, 0x48, self.get_variable), (self.rt, 0x58, self.unexpected_write), (self.db, 0, self.new_package),
            (self.db, 0x50, self.package_owner), (self.string, 8, self.get_string),
            (self.string, 0x10, self.set_string), (self.string, 0x18, self.languages)):
            self.bind(table + offset, method)
        self.guids = {HII_DATABASE: self.db, HII_STRING: self.string}
        self.vendor_variables = FIXTURE + 0x800
        self.bind(self.vendor_variables + 0x20, self.read_stock_status)
        self.guids[UUID("451175cf-377b-4bbc-b0c3-f592c4920871")] = self.vendor_variables
        # The conditional hardware monitor initializer gets 33 absent sensors.
        # No authenticated login, credentials, or Setup grant are synthesized.
        self.guids[UUID("78039142-4378-48ef-bb5d-f63bf2c5deb5")] = FIXTURE + 0x900
        package_rva, self.package_bytes = hii_resource(loaded_setup)
        self.package_address = SETUP + package_rva
        require(bytes(self.uc.mem_read(self.package_address, len(self.package_bytes))) == self.package_bytes,
                "Loaded factory package differs from its PE resource")
        first_size = int.from_bytes(self.package_bytes[20:23], "little")
        self.stock_forms = self.package_bytes[20:20+first_size]
        require(self.stock_forms[3] == 2, "Expected Setup FORMS as the first package")
        if menu_image is None:
            require(self.stock_forms == package_at(setup, "form_package", 2), "Factory FORMS differ")
        self.stock_titles = english_names(package_at(setup, "english_package", 4),
                                         {0x679, 0x67a, 0x67b, 0x67c})
        _, browser_hii = hii_resource(browser)
        self.browser_prompts = english_names(dict(string_packages(browser_hii, 20))["en-US"], {0x43, 0x44, 0x45})
        self.protocols[self.image, PACKAGE_LIST] = self.package_address
        end_path = FIXTURE + 0xa00
        self.uc.mem_write(end_path, bytes.fromhex("7fff0400"))
        self.protocols[self.image, LOADED_DEVICE_PATH] = end_path
        for rva, op, value in ((0x1b59, "488b05", self.boot), (0x1cbb9, "488b05", self.boot),
                               (0x1cb93, "488b05", self.rt), (0x1baa, "488b0d", self.image),
                               (0x260bc, "488b05", self.string)):
            self.put(SETUP + self.op.relative(rva, op), value)
        for rva, op, value in ((0x3ea8b, "488b05", self.db), (0x3ead6, "488b05", self.boot),
                               (0x3edd4, "488b15", self.sys)):
            self.put(AMITSE + self.bp.relative(rva, op), value)

    def get(self, addr):
        return struct.unpack("<Q", self.uc.mem_read(addr, 8))[0]

    def put(self, addr, value):
        self.uc.mem_write(addr, struct.pack("<Q", value))

    def wide(self, addr):
        value = bytearray()
        for offset in range(0, 1024, 2):
            char = self.uc.mem_read(addr + offset, 2)
            if char == b"\0\0":
                return value.decode("utf-16-le")
            value.extend(char)
        raise ValueError("Unterminated fixture text")

    def guid(self, ptr):
        return UUID(bytes_le=bytes(self.uc.mem_read(ptr, 16)))

    def reg(self, name):
        return self.uc.reg_read(getattr(reg, "UC_X86_REG_" + name))

    def stack_arg(self, n):
        return self.get(self.reg("RSP") + 8 + 8*n)

    def alloc(self, n):
        require(0 < n <= self.pool_end - self.pool, "Unexpected guest allocation")
        result = self.pool
        self.pool += (n + 15) & ~15
        return result

    def bind(self, slot, method):
        addr = self.next_service
        self.next_service += 16
        self.put(slot, addr)
        self.uc.mem_write(addr, b"\xc3")

        def service(uc, address, size, context):
            self.requests.append(method.__name__)
            status = method(*(self.reg(n) for n in ("RCX", "RDX", "R8", "R9")))
            uc.reg_write(reg.UC_X86_REG_RAX, status)

        self.uc.hook_add(UC_HOOK_CODE, service, begin=addr, end=addr)

    def start(self, at, until, limit=1500000):
        try:
            self.uc.emu_start(at, until, count=limit)
        except UcError as exc:
            raise ValueError(f"Factory replay stopped at {self.reg('RIP'):#x}: {exc}") from exc
        require(self.reg("RIP") == until, f"Factory replay missed {until:#x} at {self.reg('RIP'):#x}")

    def frame(self, *args):
        sp = STACK - 8
        self.uc.mem_write(sp - 0x1800, bytes(0x1900))
        self.uc.reg_write(reg.UC_X86_REG_RSP, sp)
        self.put(sp, RETURN)
        for name, value in zip(("RCX", "RDX", "R8", "R9"), list(args) + [0]*4):
            self.uc.reg_write(getattr(reg, "UC_X86_REG_"+name), value)
        for i, value in enumerate(args[4:]):
            self.put(sp + 0x28 + i*8, value)

    def call(self, at, *args):
        self.frame(*args)
        self.start(at, RETURN)
        return self.reg("RAX")

    def allocate(self, kind, count, output, _):
        self.put(output, self.alloc(count))
        return 0

    def free(self, address, *_):
        require(FIXTURE + 0x100000 <= address < self.pool, "Free outside fixture pool")
        return 0

    def event(self, *_):
        self.put(self.stack_arg(4), self.alloc(8))
        return 0

    def notify(self, guid, event, output, _):
        self.put(output, self.alloc(8))
        return 0

    def copy(self, dest, source, size, _):
        require(size < 0x10000, "Unexpected CopyMem extent")
        if size:
            self.uc.mem_write(dest, bytes(self.uc.mem_read(source, size)))
        return 0

    def set_mem(self, dest, size, value, _):
        require(size < 0x10000, "Unexpected SetMem extent")
        self.uc.mem_write(dest, bytes([value & 255]) * size)
        return 0

    def locate(self, guid, registration, output, _):
        interface = self.guids.get(self.guid(guid))
        if interface is None:
            return NOT_FOUND
        self.put(output, interface)
        return 0

    def handle_protocol(self, handle, guid, output, _):
        interface = self.protocols.get((handle, self.guid(guid)))
        if interface is None:
            return NOT_FOUND
        self.put(output, interface)
        return 0

    def install(self, output, guid, path, second):
        require(self.get(output) == 0 and self.guid(guid) == DEVICE_PATH and
                self.guid(second) == CONFIG_ACCESS and self.stack_arg(5) == 0, "Unexpected owner installation")
        require(self.guid(path+4) == FORMSET, "Device path and Setup formset differ")
        self.put(output, self.driver)
        self.protocols[self.driver, DEVICE_PATH] = path
        self.protocols[self.driver, CONFIG_ACCESS] = self.stack_arg(4)
        return 0

    def new_package(self, this, package, driver, output):
        require(this == self.db and package == self.package_address and driver == self.driver and
                (driver, CONFIG_ACCESS) in self.protocols and self.package_bytes[20:20+len(self.stock_forms)] ==
                self.stock_forms, "NewPackageList on the wrong owner or wrong package")
        self.packages[self.hii] = driver
        self.put(output, self.hii)
        return 0

    def package_owner(self, this, hii, output, _):
        require(this == self.db and hii in self.packages, "Unknown HII owner")
        self.put(output, self.packages[hii])
        return 0

    def sized(self, data, size_ptr, output):
        size = self.get(size_ptr)
        self.put(size_ptr, len(data))
        if size < len(data) or not output:
            return BUFFER_SMALL
        self.uc.mem_write(output, data)
        return 0

    def get_variable(self, name_ptr, guid, attrs, size):
        name = self.wide(name_ptr)
        self.variable_reads.append(name)
        key = (name, self.guid(guid))
        values = {("PlatformLang", EFI_GLOBAL): b"en-US\0", ("AsusHwmSetupOneof", HWM_SETUP): bytes(33)}
        if key not in values:
            return NOT_FOUND
        return self.sized(values[key], size, self.stack_arg(4))

    def unexpected_write(self, *_):
        raise ValueError("Observed SetVariable during a read-only factory scenario")

    def read_stock_status(self, name, guid, output, size):
        require(self.wide(name) == "AMITSESetup" and self.guid(guid) == STOCK_VAR, "Unexpected stock variable")
        self.variable_reads.append("AMITSESetup")
        self.put(output, self.alloc(0x100))
        self.put(size, 0x100)
        return 0

    def languages(self, this, hii, output, size):
        require(this == self.string and hii in self.packages, "Unregistered language lookup")
        return self.sized(b"en-US\0", size, output)

    def get_string(self, this, language, hii, token):
        require(this == self.string and hii in self.packages, "Unregistered string lookup")
        value = (self.stock_titles[token] + "\0").encode("utf-16-le")
        return self.sized(value, self.stack_arg(5), self.stack_arg(4))

    def set_string(self, this, hii, token, language):
        require(this == self.string and hii in self.packages, "Unregistered label update")
        self.label_writes.append((token, self.wide(self.stack_arg(4))))
        return 0

    def publish(self, interface, callback):
        self.frame()
        self.uc.reg_write(reg.UC_X86_REG_RBP, STACK)
        self.start(SETUP+0x1f64, SETUP+0x1f81)
        self.frame(0)
        self.start(SETUP+0x1b10, SETUP+0x1cbe)
        owner = self.packages[self.hii]
        require(self.protocols[owner, CONFIG_ACCESS] == SETUP+interface and
                self.get(SETUP+interface+0x10) == SETUP+callback and
                self.get(SETUP+self.op.relative(0x1c9e, "4c8d0d")) == self.hii,
                "Factory did not publish its own HII and callback together")

    def nodes(self):
        head = SETUP + self.op.relative(0x2345, "4c8d35")
        current, previous, entries = self.get(head), head, {}
        while current != head:
            require(len(entries) < 400 and self.get(current+8) == previous, "Broken factory registry")
            qid = u16(bytes(self.uc.mem_read(current+16, 2)), 0)
            require(qid not in entries, "Duplicate registered question")
            entries[qid] = self.get(current+24)
            previous, current = current, self.get(current)
        require(self.get(head+8) == previous, "Broken end of factory registry")
        return entries

    def populate(self):
        # Each function is selected from Setup's own post-publication list.
        # Their normal code alone chooses IDs and writes the list nodes.
        self.op.instruction(0x1d0b, "ba01000000ffd0")
        require(self.op.relative(0x1ce1, "488d3d") == 0, "Unexpected init table base")
        self.op.instruction(0x1d12, "488b84df8825040048ffc34885c075e2")
        table = 0x42588
        functions = [self.get(SETUP+table+i*8) for i in range(128)]
        functions = functions[:functions.index(0)]
        require(self.nodes() == {}, "Expected clean boot registry")
        after = []
        registrars = [fn for fn in functions if fn in {SETUP+0x1cb68, SETUP+0xf610, SETUP+0x1d018}]
        require(registrars == [SETUP+0x1cb68, SETUP+0xf610, SETUP+0x1d018], "Factory initialization table changed")
        for fn in registrars:
            self.call(fn, self.hii, 1)
            after.append(len(self.nodes()))
        require(after == [33, 327, 353] and SET not in self.nodes(), "Unexpected populated factory list")
        return after

    def factory_control(self, spf, row):
        descriptor, obj, slot, app = (self.alloc(n) for n in (64, 0x200, 8, 0x100))
        self.uc.mem_write(descriptor, spf[row:row+64])
        self.put(descriptor, self.hii)
        self.put(descriptor+40, self.package_address+20+u32(spf, row+40))
        self.put(slot, obj)
        self.frame()
        for name, value in (("R12", 0), ("R15", descriptor), ("RDI", slot), ("RBX", app)):
            self.uc.reg_write(getattr(reg, "UC_X86_REG_"+name), value)
        # As in replay_native, supply an allocated object at the constructor
        # boundary and let AMITSE look up its type and install its own callback.
        self.start(AMITSE+0x22839, AMITSE+0x22868)
        vtable = self.reg("RAX")
        binds_callback = self.uc.mem_read(self.reg("RDX") + self.reg("R14") + 16, 1)[0] != 0
        self.uc.reg_write(reg.UC_X86_REG_RAX, 0)
        self.start(AMITSE+0x2286a, AMITSE+(0x22899 if binds_callback else 0x228a0))
        require(self.get(obj+16) == (app if binds_callback else 0), "Native control callback owner mismatch")
        self.put(obj, vtable)
        self.uc.mem_write(obj+32, bytes(self.uc.mem_read(descriptor, 64)))
        return obj, app, self.get(vtable+32), self.get(obj+8)

    def visible_password(self, spf, named, input_question=0x18):
        # Boot services, the existing AMITSESetup cache, preallocated controls and
        # input events are fixtures. Original AMITSE code selects the methods and
        # owns the edit, mask, cancel and return. Only an empty prompt is cancelled.
        controls = {qid: self.factory_control(spf, named[qid]) for qid in (0x17, 0x18)}
        require(all((key, cb) == (AMITSE+0x78d64, AMITSE+0x230c4) for _, _, key, cb in controls.values()),
                "Wrong original PASSWORD control")
        obj, app, keyboard, _ = controls[input_question]
        require(u16(bytes(self.uc.mem_read(obj+32, 64)), 12) == input_question, "Wrong input control")
        variables = spf[u32(spf, 0x34):]
        descriptors = self.alloc(len(variables))
        self.uc.mem_write(descriptors, variables)
        self.put(AMITSE+self.bp.relative(0x1d453, "488b15"), descriptors)
        index = u32(spf, named[input_question]+8)
        cache = self.alloc(u32(variables, 0)*16)
        self.put(AMITSE+self.bp.relative(0x1d2b9, "488b15"), cache)
        self.put(cache+index*16, self.alloc(0x100))
        self.put(cache+index*16+8, 0x100)
        event = self.alloc(0x60)
        self.uc.mem_write(event+8, struct.pack("<H", 1))
        self.uc.mem_write(event+12, struct.pack("<HH", 0, 13))
        calls, prompt_ids = Counter(), []

        def trace(uc, address, size, context):
            calls[address] += 1
            if address == AMITSE+0x78ee0:
                prompt_ids.append(self.reg("RDX") & 0xffff)

        sites = [SETUP+0x2264, AMITSE+0x77f40, AMITSE+0x78ee0, AMITSE+0x7b68c, AMITSE+0x7b3dc, AMITSE+0x6e574]
        hooks = [self.uc.hook_add(UC_HOOK_CODE, trace, begin=a, end=a) for a in sites]
        try:
            self.frame(obj, event)
            self.start(keyboard, AMITSE+0x78f91)
            modal = self.get(self.reg("RBP")+0x38)
            require(self.uc.mem_read(modal+0xa0, 1) == b"\x01" and
                    u16(bytes(self.uc.mem_read(modal+0xc8, 2)), 0) == ord("*"), "Native popup did not select mask")
            # Omit layout, screen drawing and the hardware input poll. Use the
            # same live object and stack for native binding, Esc and cleanup.
            self.put(AMITSE+self.bp.relative(0x78fab, "488b0d"), app)
            self.put(app+0x20, event)
            self.start(AMITSE+0x78fab, AMITSE+0x78fd3)
            self.start(AMITSE+0x78fe5, AMITSE+0x78fec)
            self.uc.mem_write(event+12, struct.pack("<HH", 0x17, 0))
            self.start(AMITSE+0x79018, AMITSE+0x7b65d)
            self.bp.instruction(0x7b65d, "ff15a5c50200")  # redraw following the cancel callback
            self.start(AMITSE+0x7b663, AMITSE+0x7910a)
            require(self.reg("RAX") == UNSUPPORTED, "Stock popup did not return its cancel status")
            self.start(AMITSE+0x7910a, RETURN)
        finally:
            for hook in hooks:
                self.uc.hook_del(hook)
        require(prompt_ids == [0x44] and self.browser_prompts[0x44] == "Create New Password" and
                self.reg("RAX") == 0 and calls[SETUP+0x2264] == 0 and
                all(calls[a] == 1 for a in sites[1:]), "Unexpected stock Security password input route")
        return {"registered_questions": ["0x17", "0x18"], "native_type": 13, "input_question": hex(input_question),
                "stored_state_fixture": "empty stock AMITSESetup cache", "registered_control_callback_rva": "0x230c4",
                "enter_prompt_from_browser_hii": self.browser_prompts[0x44], "mask": "*",
                "escape_scancode": "0x17", "popup_cancel_return": hex(UNSUPPORTED), "control_return": "0x0",
                "config_access_changing_calls": 0, "text_entered": False, "screen_rendered": False}

    def dispatch(self, spf, row, qid, review_ifr=None):
        obj, _, _, _ = self.factory_control(spf, row)
        descriptor = obj+32
        if review_ifr is not None:
            # A dedicated review descriptor, never inserted into the factory packages.
            pointer = self.alloc(len(review_ifr))
            self.uc.mem_write(pointer, review_ifr)
            self.put(descriptor+40, pointer)
            self.uc.mem_write(descriptor+12, struct.pack("<H", qid))
        require(self.get(descriptor) == self.hii and u16(bytes(self.uc.mem_read(descriptor+12, 2)), 0) == qid,
                "Wrong dispatch descriptor")
        count = Counter()
        request_ptr = []

        def observed(uc, address, size, context):
            if address == SETUP+0x2264:
                require(self.reg("RCX") == self.protocols[self.driver, CONFIG_ACCESS] and
                        self.reg("RDX") == 0 and self.reg("R8") == qid, "Wrong native callback or phase")
                request_ptr.append(self.stack_arg(5))
            count[address] += 1

        watch = [SETUP+0x2264, SETUP+0x234e, SETUP+0xcdb4]
        hooks = [self.uc.hook_add(UC_HOOK_CODE, observed, begin=a, end=a) for a in watch]
        label_start, read_start = len(self.label_writes), len(self.variable_reads)
        try:
            self.frame()
            self.uc.reg_write(reg.UC_X86_REG_RSP, STACK)
            self.uc.reg_write(reg.UC_X86_REG_RDI, descriptor)
            self.uc.reg_write(reg.UC_X86_REG_R15, 1)
            self.start(AMITSE+0x6a8d9, AMITSE+0x3eb3c)
        finally:
            for hook in hooks:
                self.uc.hook_del(hook)
        require(len(request_ptr) == 1 and self.get(request_ptr[0]) == 0 and
                count[SETUP+0x234e] == len(self.nodes()), "Incomplete dynamic callback traversal")
        return {"phase": "CHANGING", "return": hex(self.reg("RAX")), "action_request": "NONE",
                "dynamic_rows_examined": count[SETUP+0x234e], "stock_status_handler_calls": count[SETUP+0xcdb4],
                "stock_variable_queries": self.variable_reads[read_start:],
                "english_status_label_updates": [[hex(t), value] for t, value in self.label_writes[label_start:]]}

    def dynamic_control(self, spf, row, qid):
        # A factory ONE_OF from another form is a positive control for the runtime list.
        obj, _, _, _ = self.factory_control(spf, row)
        ifr = bytes(self.uc.mem_read(self.get(obj+32+40), 15))
        require(ifr[0] == 5 and u16(ifr, 6) == qid and ifr[12] & 4, "Wrong dynamic positive control")
        target = self.nodes()[qid]
        self.frame(self.hii, qid, ifr[13] & 3, self.alloc(32), 0)
        self.start(AMITSE+0x3ea70, target)
        args = self.reg("RCX")
        require(self.get(args) == self.protocols[self.driver, CONFIG_ACCESS] and self.get(args+8) == 0 and
                u16(bytes(self.uc.mem_read(args+16, 2)), 0) == qid, "Wrong dynamic handler context")
        return {"question": hex(qid), "source": "factory ONE_OF outside Security", "phase": "CHANGING",
                "runtime_registered_handler_reached": True, "stop": "entry, before changing a setting"}

    def tweaker_entries(self, spf, proof):
        root_ref = proof["only_static_incoming_control"]
        obj, app, _, ref = self.factory_control(spf, int(root_ref["spf_record"], 16))
        require(root_ref["question"] == "0x3" and root_ref["to_form"] == "0x2713" and
                not root_ref["hii_callback"], "Wrong native entry")
        app_slot = AMITSE + self.bp.relative(0x22d58, "488b0d")
        self.put(app_slot, app)
        pages, event = self.alloc(0x100), self.alloc(0x40)
        self.put(app+0x30, pages)
        self.put(pages+8*6, self.alloc(0x100))
        tab = AMITSE + int(proof["native_controls"]["14"]["callback_rva"], 16)
        results = []
        for path in ("root REF", "tab"):
            self.uc.mem_write(app+0x28, struct.pack("<I", 4))
            self.uc.mem_write(event, struct.pack("<I", 1 if path == "root REF" else 8))
            self.uc.mem_write(event+8, struct.pack("<H", 6))
            start = len(self.requests)
            if path == "root REF":
                self.frame(app, obj, event)
                self.start(ref, AMITSE+0x22d79)
            else:
                menu, tabs = self.alloc(0x100), self.alloc(0x20)
                self.put(menu+8, tab)
                self.put(menu+16, app)
                self.put(menu+24, event)
                self.put(menu+0x80, tabs)
                self.uc.mem_write(tabs+8, struct.pack("<H", 6))
                self.call(AMITSE+0x6c6d4, menu, 0)
            require(u32(bytes(self.uc.mem_read(app+0x28, 4)), 0) == 6 and self.requests[start:] == [],
                    "Native entry diverged or issued a firmware service request before this boundary")
            results.append({"entry": path, "destination": "0x2713", "selected_page": 6,
                            "efi_calls_through_page_assignment": 0})
        return results


def run(stock, review):
    setup, spf, browser = artifacts(stock)
    proof = inspect_static(setup, spf, browser)
    pages = native_pages(spf)
    security = pages[4]
    require(security["form"] == 0x271d and len(security["controls"]) == 15, "Factory Security controls")
    named = {u16(spf, r+12): r for r in security["controls"] if u16(spf, r+12)}
    require(set(named) == {0x17, 0x18, 0x271e, 0x271f}, "Unexpected keyed Security control")
    interface, callback, owner = factory_owner(setup)
    m = FactorySession(setup, browser)
    require(SET not in security_questions(m.stock_forms), "Stock Security already defines the review ACTION")
    m.publish(interface, callback)
    publication = list(m.requests)
    populations = m.populate()
    visible = m.visible_password(spf, named)
    package = review.read_bytes()
    require(digest(package) == "3743623ea7cd4c9b7e5672af397451547d6dacdcb06b5eff1851187bdf32d1d6",
            "Wrong standalone review package")
    ifr = package[20:20 + int.from_bytes(package[20:23], "little")]
    where = security_questions(ifr)[SET]["ifr_offset"]
    probe = ifr[where:where+(ifr[where+1]&127)]
    hidden = m.dispatch(spf, named[0x271e], 0x271e)
    missing = m.dispatch(spf, named[0x271e], SET, probe)
    require(hidden["stock_status_handler_calls"] == 1 and hidden["english_status_label_updates"] ==
            [["0x679", "Not Installed"], ["0x67a", "Not Installed"]] and "AMITSESetup" in hidden["stock_variable_queries"],
            "Factory hidden action failed to refresh both stock status labels")
    require(missing["return"] == hex(UNSUPPORTED) and missing["stock_status_handler_calls"] == 0 and
            not missing["english_status_label_updates"] and not missing["stock_variable_queries"],
            "Unknown ACTION unexpectedly consumed")
    row, = [r for page in pages for r in page["controls"] if u16(spf, r+12) == 0x2759]
    positive = m.dynamic_control(spf, row, 0x2759)
    nav = m.tweaker_entries(spf, proof)
    require(all(VAR_NAME.encode(enc) not in blob for enc in ("utf-16-le", "ascii") for blob in (setup, spf, browser)) and
            all(CREDENTIAL.bytes_le not in blob for blob in (setup, spf, browser)), "Factory credential identifier present")
    return {"board": METADATA["model"], "project_id": "A5710", "version": "0603",
            "stock_cap_sha256": METADATA["firmware"]["cap_sha256"], "setup_sha256": digest(setup),
            "browser_sha256": digest(browser), "spf_sha256": digest(spf), "hii_resource_sha256": digest(m.package_bytes),
            "factory_publication_service_calls": publication, "config_access_callback_rva": owner["callback_rva"],
            "setup_formset": str(FORMSET), "security_form": hex(security["form"]),
            "factory_security_controls": len(security["controls"]), "set_action_in_stock_security": False,
            "executed_factory_set_variable_calls": m.requests.count("unexpected_write"),
            "registrar_image_evidence": registrar_interfaces(setup),
            "post_publication_registrations": populations, "compiled_question_rows": owner["compiled_entries"],
            "security_visible_password": visible, "security_hidden_action": hidden, "review_action": missing,
            "factory_dynamic_positive": positive, "factory_tweaker_entries": nav,
            "independent_credential_identifiers_in_setup_browser_or_spf": False,
            "full_browser_boot": False, "authenticated_asus_session_observed": False, "hardware_tested": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("stock", "review-package", "report"):
        parser.add_argument("--"+arg, type=Path, required=True)
    opts = parser.parse_args()
    result = run(opts.stock, opts.review_package)
    opts.report.write_bytes((json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode())
    print("Verified HII publication, stock Enter/mask/Esc, 353 registrations, CHANGING and Ai Tweaker selection")

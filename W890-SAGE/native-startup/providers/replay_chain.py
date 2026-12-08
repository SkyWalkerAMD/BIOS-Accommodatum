"""Execute both original DXE providers with the original default-SKU PCD service."""
import argparse
import json
from pathlib import Path
import struct
import sys
from uuid import UUID

from pcd import PCD_DB_HOB, PCD_DXE, PI_PCD, PRIVATE_PCD, pcd_hob, pcd_sections
from replay import CONFIG_HOBS, guid_at, pei_payload, read_struct, write_struct
from stock import (BOARD, DATA_PROTOCOL, DEFAULT_CAP, FUNCTION_PROTOCOL, HOB, METADATA, component_sections,
                   digest, main_fv, pe_image, require, stock_cap, u16, u32)

NOT_FOUND = 0x800000000000000e
HOB_LIST = UUID("7739f24c-93d7-11d4-9a3a-0090273fc14d")
DXE_SERVICES = UUID("05ad34ba-6f02-4214-952e-4da0398e2bb9")
LOADED_IMAGE = UUID("5b1b31a1-9562-11d2-8e3f-00a0c969723b")
FV2 = UUID("220e73b6-6bdb-4413-8405-b974b108619a")
CONFIG_PROTOCOL = UUID("76c8dfce-9908-4fc2-982f-6c0302dc2f6c")


def load_at(cpu, raw, at):
    """Apply only the PE/COFF image's own VA relocations, as an ordinary loader does."""
    preferred, entry, image = pe_image(raw)
    image = bytearray(image)
    opt = u32(raw, 0x3c) + 24
    require(u16(raw, opt) == 0x20b and at % 4096 == 0, "Expected aligned x64 image")
    pos, length = struct.unpack_from("<II", raw, opt + 112 + 5 * 8)
    end = pos + length
    require((not pos and not length and not u16(raw, opt - 2) & 1) or 0 < pos < end <= len(image),
            "Cannot rebase original image")
    while pos < end:
        rva, n = struct.unpack_from("<II", image, pos)
        require(8 <= n <= end - pos and not n % 2, "Invalid relocation block")
        for k in range(pos + 8, pos + n, 2):
            flags = u16(image, k)
            if flags >> 12 == 0:
                continue
            require(flags >> 12 == 10, "Unexpected x64 relocation")
            addr = rva + (flags & 4095)
            value = struct.unpack_from("<Q", image, addr)[0]
            struct.pack_into("<Q", image, addr, value + at - preferred)
        pos += n
    cpu.mem_map(at, (len(image) + 4095) & ~4095)
    cpu.mem_write(at, bytes(image))
    return at + entry


class Services:
    def __init__(self, pcd_raw, hobs):
        import unicorn as u
        from unicorn import x86_const as reg
        self.cpu = u.Uc(u.UC_ARCH_X86, u.UC_MODE_64)
        self.reg = reg
        self.cpu.mem_map(0x1000000, 0x400000)
        self.system, self.bs, self.dxe, self.cfg, self.stub = (0x1000000 + i * 4096 for i in range(5))
        self.image, self.device, self.fv = 0x1005000, 0x1006000, 0x1007000
        self.raw, self.next, self.stop = pcd_raw, 0x1100000, 0x1008ff0
        self.events, self.protocols, self.notes, self.publications = {}, {}, {}, []
        self.timer_reads, self.tpl, self.callback_levels = 0, 4, []
        write_struct(self.cpu, self.system + 0x58, "QQQQ", 0x1009000, self.bs, 2, self.cfg)
        write_struct(self.cpu, self.image + 24, "Q", self.device)
        arena = 0x1010000
        end = arena + 56
        for name, body in hobs.items():
            padded = (len(body) + 7) & ~7
            write_struct(self.cpu, end, "HHI", 4, padded + 24, 0)
            self.cpu.mem_write(end + 8, name.bytes_le)
            self.cpu.mem_write(end + 24, body)
            end += 24 + padded
        require(end < self.next, "HOB arena overflow")
        write_struct(self.cpu, end, "HHI", 0xffff, 8, 0)
        write_struct(self.cpu, arena, "HHIIIQQQQQ", 1, 56, 0, 9, 0, self.next, arena, self.next, end + 8, end)
        for i, (g, obj) in enumerate(((HOB_LIST, arena), (DXE_SERVICES, self.dxe))):
            self.cpu.mem_write(self.cfg + i * 24, g.bytes_le)
            write_struct(self.cpu, self.cfg + i * 24 + 16, "Q", obj)
        for slot in (0x18, 0x20, 0x28, 0x40, 0x50, 0x68, 0x70, 0x80, 0x98, 0xa8, 0x140, 0x148, 0x170):
            self.slot(self.bs, slot, slot)
        self.slot(self.fv, 0x18, 0x218)
        self.slot(self.dxe, 0x38, 0x238)
        self.slot(self.dxe, 0x40, 0x240)
        self.cpu.hook_add(u.UC_HOOK_CODE, self.service, begin=self.stub, end=self.stub + 0x250)
        self.cpu.hook_add(u.UC_HOOK_INSN, self.read_io, None, 1, 0, reg.UC_X86_INS_IN)
        # A signaled notification runs its original guest callback on the guest stack.
        self.callback = self.stub + 0x400
        self.cpu.mem_write(self.callback, bytes.fromhex("4883ec28ffd04883c42831c0c3"))
        self.cpu.hook_add(u.UC_HOOK_CODE, self.restore_callback_tpl,
                          begin=self.callback + 10, end=self.callback + 10)

    def restore_callback_tpl(self, cpu, pc, size, _):
        self.tpl = self.callback_levels.pop()

    def slot(self, table, slot, off):
        write_struct(self.cpu, table + slot, "Q", self.stub + off)
        self.cpu.mem_write(self.stub + off, b"\xc3")

    def argument(self, index):
        registers = (self.reg.UC_X86_REG_RCX, self.reg.UC_X86_REG_RDX, self.reg.UC_X86_REG_R8, self.reg.UC_X86_REG_R9)
        if index < 4:
            return self.cpu.reg_read(registers[index])
        sp = self.cpu.reg_read(self.reg.UC_X86_REG_RSP)
        return read_struct(self.cpu, sp + 8 * (index + 1), "Q")[0]

    def allocate(self, size, alignment=8):
        addr = (self.next + alignment - 1) & -alignment
        self.next = addr + size
        require(size > 0 and self.next <= 0x13e0000, "Modeled memory exhausted")
        return addr

    def publish(self, guid, interface):
        require(guid not in self.protocols and guid not in self.notes, "Unexpected reinstallation or immediate notify")
        self.protocols[guid] = interface
        self.publications.append(str(guid))

    def read_io(self, cpu, port, size, _):
        require(port == 0x508 and size == 4, "Unexpected I/O port")
        self.timer_reads += 1
        return self.timer_reads * 127 & 0xffffff

    def service(self, cpu, pc, size, _):
        r, w = self.reg, lambda addr, val: write_struct(cpu, addr, "Q", val)
        off = pc - self.stub
        a, b, c, d = (self.argument(i) for i in range(4))
        status = 0
        if off == 0x18:  # RaiseTPL
            status, self.tpl = self.tpl, a
        elif off == 0x20:  # RestoreTPL
            self.tpl = a
        elif off == 0x28:  # AllocatePages
            require(a == 1 and c == 1 and read_struct(cpu, d, "Q")[0] >= self.next + 4096, "Unexpected page request")
            w(d, self.allocate(4096, 4096))
        elif off == 0x40:  # AllocatePool
            w(c, self.allocate(b))
        elif off in (0x50, 0x170):  # CreateEvent / CreateEventEx
            event = self.allocate(8)
            self.events[event] = (b, c, d)
            w(self.argument(4 if off == 0x50 else 5), event)
        elif off == 0x68:  # SignalEvent, callback at the registered notify TPL
            level, notify, context = self.events[a]
            require(self.tpl <= level, "Unexpected deferred event")
            self.callback_levels.append(self.tpl)
            self.tpl = level
            cpu.reg_write(r.UC_X86_REG_RAX, notify)
            cpu.reg_write(r.UC_X86_REG_RCX, a)
            cpu.reg_write(r.UC_X86_REG_RDX, context)
            cpu.reg_write(r.UC_X86_REG_RIP, self.callback)
            return
        elif off == 0x70:
            self.events.pop(a)
        elif off in (0x80, 0x148):
            if read_struct(cpu, a, "Q")[0] == 0:
                w(a, self.allocate(8))
            if off == 0x80:
                require(c == 0, "Wrong native interface type")
                self.publish(guid_at(cpu, b), d)
            else:
                index = 1
                while self.argument(index):
                    self.publish(guid_at(cpu, self.argument(index)), self.argument(index + 1))
                    index += 2
        elif off == 0x98:  # HandleProtocol for the original PCD section's device
            g = guid_at(cpu, b)
            if a == self.handle and g == LOADED_IMAGE:
                w(c, self.image)
            elif a == self.device and g == FV2:
                w(c, self.fv)
            else:
                status = NOT_FOUND
        elif off == 0xa8:  # RegisterProtocolNotify
            self.notes.setdefault(guid_at(cpu, a), []).append(b)
            w(c, self.allocate(8))
        elif off == 0x140:
            g = guid_at(cpu, a)
            if g in self.protocols:
                w(c, self.protocols[g])
            else:
                status = NOT_FOUND
        elif off == 0x218:  # EFI_FIRMWARE_VOLUME2_PROTOCOL.ReadSection
            require(a == self.fv and guid_at(cpu, b) == PCD_DXE and c & 0xff == 0x19 and d == 0, "Wrong FV read")
            storage = self.allocate(len(self.raw))
            cpu.mem_write(storage, self.raw)
            w(self.argument(4), storage)
            w(self.argument(5), len(self.raw))
            write_struct(cpu, self.argument(6), "I", 0)
        elif off == 0x238:  # GCD GetMemorySpaceDescriptor for modeled guest RAM.
            if 0x1100000 <= a < self.next:
                write_struct(cpu, b, "QQQQI4xQQ", a & ~4095, 4096, 0x8000000000000008, 8, 2, 0, 0)
            else:
                status = NOT_FOUND
        elif off == 0x240:
            require(0x1100000 <= a < self.next and b == 4096, "Unexpected GCD attribute request")
        else:
            raise ValueError(f"Unexpected service offset {off:#x}")
        cpu.reg_write(r.UC_X86_REG_RAX, status)

    def call(self, entry, a, b=0, until=None):
        r, sp = self.reg, 0x13ff008
        end = self.stop if until is None else until
        self.cpu.reg_write(r.UC_X86_REG_RSP, sp)
        self.cpu.reg_write(r.UC_X86_REG_RCX, a)
        self.cpu.reg_write(r.UC_X86_REG_RDX, b)
        write_struct(self.cpu, sp, "Q", self.stop)
        try:
            self.cpu.emu_start(entry, end, count=1500000)
        except Exception as exc:
            raise RuntimeError(f"Guest stopped at {self.cpu.reg_read(r.UC_X86_REG_RIP):#x}: {exc}") from exc
        require(self.cpu.reg_read(r.UC_X86_REG_RIP) == end, "Stock routine did not reach its requested endpoint")
        return self.cpu.reg_read(r.UC_X86_REG_RAX)

    def start_driver(self, entry):
        self.handle = self.allocate(8)
        require(self.call(entry, self.handle, self.system) == 0, "Original driver failed to start")


def browser_first_hii_request(guest, volume):
    import unicorn as u
    sys.path.insert(0, str(BOARD / "native"))
    from verify_native import BROWSER, BROWSER_SHA, read_driver
    raw = read_driver(volume, BROWSER, 7, 0x10, "AMITSE")
    require(digest(raw) == BROWSER_SHA, "Unexpected AMITSE component")
    base = 0x700000
    entry = load_at(guest.cpu, raw, base)
    trace = []
    def on_locate(cpu, pc, size, _):
        requested = guid_at(cpu, guest.argument(0))
        require(requested in guest.protocols, "An earlier browser interface was missing")
        trace.append(str(requested))
    hook = guest.cpu.hook_add(u.UC_HOOK_CODE, on_locate, begin=guest.stub + 0x140, end=guest.stub + 0x140)
    guest.handle = guest.allocate(8)
    guest.call(entry, guest.handle, guest.system, until=base + 0x67b5)
    guest.cpu.hook_del(hook)
    guid = guid_at(guest.cpu, guest.argument(0))
    require(trace == [str(DATA_PROTOCOL), str(CONFIG_PROTOCOL)] and guid == UUID("0fd96974-23aa-4cdc-b9cb-98d17750322a")
            and guid not in guest.protocols, "Unexpected first unavailable browser interface")
    require(bytes(guest.cpu.mem_read(base + 0x67b5, 6)) == bytes.fromhex("ff9040010000") and
            guest.cpu.reg_read(guest.reg.UC_X86_REG_RAX) == guest.bs, "Not a normal BootServices.LocateProtocol call")
    return {"pe_sha256": BROWSER_SHA, "entry_rva": hex(entry - base), "successful_lookups": trace,
            "stopped_at_call_rva": "0x67b5", "service": "BootServices.LocateProtocol",
            "requested_protocol": "EFI_HII_STRING_PROTOCOL", "guid": str(guid),
            "scope": "Stopped at the original call instruction. This component model has no HII string service."}


def run(path):
    import unicorn as u
    cap = stock_cap(path)
    volume = main_fv(cap)
    board, data, function = component_sections(cap, volume)
    pei_pcd, dxe_pcd = pcd_sections(cap, volume)
    hobs = {}
    board_data, _ = pei_payload(board[0x10], config_bytes=hobs)
    require(set(hobs) == set(CONFIG_HOBS), "Unexpected board HOB inputs")
    hobs[HOB] = board_data
    hobs[PCD_DB_HOB] = pcd_hob(pei_pcd)
    guest = Services(dxe_pcd[0x19], hobs)
    pcd_at, data_at, function_at = 0x400000, 0x500000, 0x600000
    pcd_entry = load_at(guest.cpu, dxe_pcd[0x10], pcd_at)
    data_entry = load_at(guest.cpu, data[0x10], data_at)
    function_entry = load_at(guest.cpu, function[0x10], function_at)
    guest.start_driver(pcd_entry)
    require(PRIVATE_PCD in guest.protocols and PI_PCD in guest.protocols, "Missing genuine PCD services")
    pcd_table = guest.protocols[PRIVATE_PCD]
    get64 = read_struct(guest.cpu, pcd_table + 0x20, "Q")[0]
    set64 = read_struct(guest.cpu, pcd_table + 0x90, "Q")[0]
    require((get64, set64) == (pcd_at + 0x12b4, pcd_at + 0x1454), "Wrong PCD methods")
    require(all(guest.call(get64, token) == 0 for token in (0x20, 0x21)), "Wrong initial board token values")
    guest.start_driver(data_entry)
    require(bytes(guest.cpu.mem_read(guest.protocols[DATA_PROTOCOL], 0x390)) == board_data, "Board data mismatch")
    calls = []
    def access(cpu, pc, size, label):
        token = guest.argument(0)
        require(token in (0x20, 0x21), "Unexpected PCD token in companion path")
        caller_rva = read_struct(cpu, cpu.reg_read(guest.reg.UC_X86_REG_RSP), "Q")[0] - function_at
        calls.append({"method": label, "token": hex(token), "caller_return_rva": hex(caller_rva)})
    hooks = [guest.cpu.hook_add(u.UC_HOOK_CODE, access, name, addr, addr)
             for name, addr in (("Get64", get64), ("Set64", set64))]
    guest.start_driver(function_entry)
    for hook in hooks:
        guest.cpu.hook_del(hook)
    address = guest.call(get64, 0x20)
    require(0x1100000 <= address < guest.next and address % 4096 == 0 and guest.call(get64, 0x21) == 0,
            "Unexpected final token values")
    require(calls == [{"method": "Get64", "token": "0x20", "caller_return_rva": "0x1d43"},
                      {"method": "Set64", "token": "0x20", "caller_return_rva": "0x1d89"}], "Wrong PCD sequence")
    total = b"".join(hobs[g] for g in CONFIG_HOBS)
    require(bytes(guest.cpu.mem_read(guest.protocols[CONFIG_PROTOCOL], len(total))) == total,
            "Concatenated configuration did not match all three original source HOBs")
    require(guest.protocols[FUNCTION_PROTOCOL] == function_at + 0x5138 and guest.timer_reads > 1,
            "Companion failed to publish its original table")
    return {"stock_cap_sha256": METADATA["firmware"]["cap_sha256"], "emulator": "Unicorn " + u.__version__,
            "database_hob": {"size": len(hobs[PCD_DB_HOB]), "sha256": digest(hobs[PCD_DB_HOB]),
                             "source": "Unmodified default-SKU IA32 PcdPeim entry and stock RAW section."},
            "board_hobs": [str(g) for g in hobs if g != PCD_DB_HOB], "pcd_dxe_default_uint64": {"0x20": 0, "0x21": 0},
            "stock_function_driver_pcd_calls": calls, "0x20_after_start": "allocated modeled physical page",
            "0x21_after_start": 0, "pm_timer_reads": guest.timer_reads, "published_in_order": guest.publications,
            "browser_first_missing_standard_service": browser_first_hii_request(guest, volume),
            "outcome": "The original data and function providers returned EFI_SUCCESS and published both requested protocols.",
            "scope": "Three original DXE entries completed in a service model. A bounded AMITSE entry ran to its first unavailable standard service. The model contains no PI dispatcher or interactive UI."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", nargs="?", type=Path, default=DEFAULT_CAP)
    parser.add_argument("--deps", type=Path)
    args = parser.parse_args()
    if args.deps:
        sys.path.insert(0, str(args.deps.resolve()))
    print(json.dumps(run(args.firmware), indent=2))

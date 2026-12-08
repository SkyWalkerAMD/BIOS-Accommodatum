"""Replay original PEI creation and DXE publication of the 0603 early board-data HOB."""
import argparse
import json
from pathlib import Path
import struct
import sys
from uuid import UUID

from stock import DEFAULT_CAP, DATA_PROTOCOL, HOB, METADATA, digest, load, pe_image, require

CONFIG_HOBS = {
    UUID("3c1526ff-d33e-4ba8-970d-4b9f289250a5"): 0x121,
    UUID("7080648f-430e-430c-bc7a-6625d4583b74"): 0xa68,
    UUID("ac45d3d6-a36e-43a6-ad17-0a45bb47bed6"): 0x15c,
}


def start_cpu(raw, bits):
    import unicorn as u
    from unicorn import x86_const as reg
    cpu = u.Uc(u.UC_ARCH_X86, u.UC_MODE_32 if bits == 32 else u.UC_MODE_64)
    base, entry, image = pe_image(raw)
    low = base & ~4095
    cpu.mem_map(low, (base - low + len(image) + 4095) & ~4095)
    cpu.mem_write(base, image)
    cpu.mem_map(0x100000, 0x100000)
    return cpu, reg, u, base + entry


def read_struct(cpu, addr, fmt):
    return struct.unpack("<" + fmt, cpu.mem_read(addr, struct.calcsize("<" + fmt)))


def write_struct(cpu, addr, fmt, *values):
    cpu.mem_write(addr, struct.pack("<" + fmt, *values))


def guid_at(cpu, addr):
    return UUID(bytes_le=bytes(cpu.mem_read(addr, 16)))


def pei_entry(raw, arena, fill, file_raw=None):
    cpu, reg, u, entry = start_cpu(raw, 32)
    services, pointer, idt, stub, sentinel = 0x110000, 0x111000, 0x112000, 0x120000, 0x13fff0
    end, hi = arena + 56, 0x1e0000
    cpu.mem_write(arena, bytes([fill]) * (hi - arena))
    write_struct(cpu, arena, "HHIIIQQQQQ", 1, 56, 0, 9, 0, hi, arena, hi, end + 8, end)
    write_struct(cpu, end, "HHI", 0xffff, 8, 0)
    write_struct(cpu, pointer, "I", services)
    write_struct(cpu, idt - 4, "I", pointer)
    cpu.reg_write(reg.UC_X86_REG_IDTR, (0, idt, 0xff, 0))
    cpu.reg_write(reg.UC_X86_REG_ESP, 0x1f0000)
    file_handle, raw_address = 0x130000, 0x1c0000
    if file_raw is not None:
        cpu.mem_write(raw_address, file_raw)
    write_struct(cpu, 0x1f0000, "III", sentinel, file_handle, pointer)
    events, ppis, hob_offsets, notifications = [], {}, [], []
    for offset in (0x18, 0x20, 0x24, 0x30, 0x34, 0x40, 0x74):
        write_struct(cpu, services + offset, "I", stub + offset)
        cpu.mem_write(stub + offset, b"\xc3")

    def emulate_service(uc, address, size, unused):
        nonlocal end
        offset = address - stub
        sp = uc.reg_read(reg.UC_X86_REG_ESP)
        def arg(i):
            return read_struct(uc, sp + 4 * i, "I")[0]
        if offset != 0x74:
            require(arg(1) == pointer, "Unexpected PEI Services parameter")
        status = 0
        if offset == 0x74:  # RegisterForShadow takes only the file handle.
            require(arg(1) == file_handle, "Wrong PEIM shadow registration")
        elif offset == 0x40:  # FfsFindSectionData
            require(file_raw is not None and arg(2) == 0x19 and arg(3) == file_handle, "Unexpected PEIM section lookup")
            write_struct(uc, arg(4), "I", raw_address)
        elif offset == 0x30:  # GetHobList
            write_struct(uc, arg(2), "I", arena)
        elif offset == 0x34:  # CreateHob
            typ, length, output = arg(2), (arg(3) + 7) & ~7, arg(4)
            require(typ == 4 and 24 <= length <= 0xfff8 and end + length + 8 < hi, "Unexpected HOB allocation")
            hob_offsets.append(end)
            write_struct(uc, end, "HHI", typ, length, 0)
            write_struct(uc, output, "I", end)
            end += length
            write_struct(uc, end, "HHI", 0xffff, 8, 0)
            write_struct(uc, arena + 40, "QQ", end + 8, end)
        elif offset == 0x20:  # LocatePpi
            guid, instance, descriptor, interface = guid_at(uc, arg(2)), arg(3), arg(4), arg(5)
            if guid in ppis and instance < len(ppis[guid]):
                desc, value = ppis[guid][instance]
                if descriptor:
                    write_struct(uc, descriptor, "I", desc)
                write_struct(uc, interface, "I", value)
            else:
                status = 0x8000000e
            events.append({"locate": str(guid), "status": hex(status)})
        elif offset in (0x18, 0x24):  # InstallPpi / NotifyPpi
            desc = arg(2)
            while True:
                flags, name, value = read_struct(uc, desc, "III")
                guid = guid_at(uc, name)
                if offset == 0x18:
                    require(flags & 0x10 and guid not in notifications, "An unmodeled PEI notification would be due")
                    ppis.setdefault(guid, []).append((desc, value))
                    events.append({"install": str(guid)})
                else:
                    require(guid not in ppis, "An unmodeled immediate PEI notification would be due")
                    notifications.append(guid)
                if flags & 0x80000000:
                    break
                desc += 12
        else:
            raise ValueError("Unexpected PEI service")
        uc.reg_write(reg.UC_X86_REG_EAX, status)

    cpu.hook_add(u.UC_HOOK_CODE, emulate_service, begin=stub, end=stub + 0xff)
    cpu.emu_start(entry, sentinel, count=150000)
    require(cpu.reg_read(reg.UC_X86_REG_EIP) == sentinel and cpu.reg_read(reg.UC_X86_REG_EAX) == 0,
            "The stock PEIM did not return EFI_SUCCESS")
    return cpu, hob_offsets, ppis, events


def pei_payload(raw, arena=0x140000, fill=0, *, config_bytes=None):
    cpu, hob_offsets, ppis, events = pei_entry(raw, arena, fill)
    matching = [pos for pos in hob_offsets if guid_at(cpu, pos + 8) == HOB]
    require(len(matching) == 1 and read_struct(cpu, matching[0], "HH") == (4, 0x3a8), "Board HOB was not created")
    loc = matching[0] + 24
    data = bytes(cpu.mem_read(loc, 0x390))
    # Reject an emulated address entering a portable initial value. These two
    # bytes are the producer's compiled 16-bit field following its own zero-fill.
    require([(i, b) for i, b in enumerate(data) if b] == [(0x2c5, 0xf5), (0x2c6, 7)], "Unexpected early HOB contents")
    bindings = [str(g) for g, records in ppis.items() if any(p == loc for _, p in records)]
    require(len(bindings) == 1, "Stock PEI did not publish its own HOB payload")
    configs = {}
    for pos in hob_offsets:
        guid = guid_at(cpu, pos + 8)
        if guid not in CONFIG_HOBS:
            continue
        n = CONFIG_HOBS[guid]
        length = read_struct(cpu, pos + 2, "H")[0] - 24
        require(length == (n + 7) & ~7, "Unexpected GUID HOB length")
        body = bytes(cpu.mem_read(pos + 24, length))
        require(body[:n] == bytes(n), "Expected original PEIM zero initialization")
        require(body[n:] == bytes([fill]) * (length - n), "Unexpected alignment-byte write")
        if config_bytes is not None:
            config_bytes[guid] = body[:n]
        configs[str(guid)] = {"bytes": n, "sha256": digest(body[:n]), "nonzero_bytes": 0,
                              "pi_alignment_bytes": length - n, "alignment_hex": body[n:].hex(),
                              "sha256_including_alignment": digest(body)}
    require(len(configs) == len(CONFIG_HOBS), "Missing initial configuration HOB")
    return data, {"status": "EFI_SUCCESS", "created_guid_hobs": len(hob_offsets), "payload_bytes": len(data),
                  "payload_sha256": digest(data), "pointer_to_payload_published_as_ppi": bindings[0],
                  "nonzero_payload_byte_offsets": ["0x2c5", "0x2c6"], "ppi_calls": events,
                  "hob_arena": hex(arena), "allocator_fill": hex(fill), "config_hobs": configs,
                  "scope": "One original IA32 PEIM entry under modeled PI services, before subsequent PEIMs."}


def data_driver(raw, payload):
    cpu, reg, u, entry = start_cpu(raw, 64)
    system, bs, rt, dxe, cfg, arena, stub, page = (0x110000 + i * 4096 for i in range(8))
    stop, sp = 0x13fff0, 0x1f0008
    write_struct(cpu, system + 0x58, "QQQQ", rt, bs, 2, cfg)
    for i, (guid, address) in enumerate((("7739f24c-93d7-11d4-9a3a-0090273fc14d", arena),
                                          ("05ad34ba-6f02-4214-952e-4da0398e2bb9", dxe))):
        cpu.mem_write(cfg + i * 24, UUID(guid).bytes_le)
        write_struct(cpu, cfg + i * 24 + 16, "Q", address)
    end = arena + 56 + (24 + len(payload) if payload is not None else 0)
    write_struct(cpu, arena, "HHIIIQQQQQ", 1, 56, 0, 9, 0, 0x190000, arena, 0x190000, end + 8, end)
    if payload is not None:
        write_struct(cpu, arena + 56, "HHI", 4, 24 + len(payload), 0)
        cpu.mem_write(arena + 64, HOB.bytes_le)
        cpu.mem_write(arena + 80, payload)
    write_struct(cpu, end, "HHI", 0xffff, 8, 0)
    for off in (0x28, 0x50, 0x70, 0x80):
        write_struct(cpu, bs + off, "Q", stub + off)
        cpu.mem_write(stub + off, b"\xc3")
    write_struct(cpu, dxe + 0x38, "Q", stub + 0x138)
    cpu.mem_write(stub + 0x138, b"\xc3")
    cpu.reg_write(reg.UC_X86_REG_RSP, sp)
    cpu.reg_write(reg.UC_X86_REG_RCX, 0x180000)
    cpu.reg_write(reg.UC_X86_REG_RDX, system)
    write_struct(cpu, sp, "Q", stop)
    published, calls = [], []
    def guest_service(uc, address, size, unused):
        off = address - stub
        rcx, rdx, r8, r9 = (uc.reg_read(r) for r in (reg.UC_X86_REG_RCX, reg.UC_X86_REG_RDX,
                                                        reg.UC_X86_REG_R8, reg.UC_X86_REG_R9))
        status = 0
        if off == 0x50:
            slot = read_struct(uc, uc.reg_read(reg.UC_X86_REG_RSP) + 40, "Q")[0]
            write_struct(uc, slot, "Q", 0x181000 + len(calls))
            calls.append("CreateEvent")
        elif off == 0x70:
            calls.append("CloseEvent")
        elif off == 0x28:
            require((rcx, rdx, r8) == (1, 6, 1), "Unexpected page allocation")
            write_struct(uc, r9, "Q", page)
            calls.append("AllocatePages")
        elif off == 0x80:
            require(r8 == 0 and guid_at(uc, rdx) == DATA_PROTOCOL and r9 == page, "Unexpected installed protocol")
            require(payload is not None and bytes(uc.mem_read(r9, len(payload))) == payload,
                    "Published data differs from the stock-produced HOB")
            write_struct(uc, rcx, "Q", 0x182000)
            published.append(str(guid_at(uc, rdx)))
            calls.append("InstallProtocolInterface")
        elif off == 0x138:
            status = 0x800000000000000e
            calls.append("GetMemorySpaceDescriptor")
        else:
            raise ValueError("Unexpected DXE service")
        uc.reg_write(reg.UC_X86_REG_RAX, status)
    cpu.hook_add(u.UC_HOOK_CODE, guest_service, begin=stub, end=stub + 0x200)
    cpu.emu_start(entry, stop, count=100000)
    status = cpu.reg_read(reg.UC_X86_REG_RAX)
    require(cpu.reg_read(reg.UC_X86_REG_RIP) == stop, "Stock DXE failed to return")
    require(status == (0 if payload is not None else 0x800000000000000e) and
            len(published) == (1 if payload is not None else 0), "Unexpected start status or publication")
    return {"status": "EFI_SUCCESS" if status == 0 else "EFI_NOT_FOUND", "published_protocols": published, "service_calls": calls}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", nargs="?", type=Path, default=DEFAULT_CAP)
    parser.add_argument("--deps", type=Path)
    parser.add_argument("--early-data", type=Path, help="Save only the verified pointer-free PEIM-initialized test payload")
    args = parser.parse_args()
    if args.deps:
        sys.path.insert(0, str(args.deps.resolve()))
    from unicorn import __version__
    p, d, _ = load(args.firmware)
    data, pei = pei_payload(p)
    other_data, relocated = pei_payload(p, arena=0x161000, fill=0xa5)
    require(data == other_data, "Initial board HOB changed with the allocation address")
    report = {"stock_cap_sha256": METADATA["firmware"]["cap_sha256"], "emulator": "Unicorn " + __version__,
              "peim": pei, "peim_relocated_hob_arena": relocated,
              "no_board_hob": data_driver(d, None), "early_board_hob": data_driver(d, data),
              "scope": "Original PEIM and data DXE bytes executed with simulated services. No final board HOB or physical hardware observed."}
    if args.early_data:
        args.early_data.write_bytes(data)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

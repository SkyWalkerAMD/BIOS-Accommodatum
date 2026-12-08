"""Run the two historical pure menu functions, with synthetic HII string IDs."""
import json
import struct


def read_menu(context, module, composition, forms, formset, walk_forms):
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
    from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8,
                                   UC_X86_REG_R9, UC_X86_REG_RSP, UC_X86_REG_RIP)
    from verify_history import BUILD, MODULE_SHA, require, sha

    require(sha(module) == MODULE_SHA, "Unexpected native module")
    build = json.loads(context.read(BUILD + "build.json"))
    require(sha(context.read(BUILD + "build.json")) == composition["inputs"][1]["sha256"], "Wrong map")
    cpu = Uc(UC_ARCH_X86, UC_MODE_64)
    nt, = struct.unpack_from("<I", module, 60)
    base, = struct.unpack_from("<Q", module, nt + 24 + 24)
    # Every executable page comes from the recovered extension. The emulated
    # calls have no platform services, devices, persistent variables or login.
    for section in composition["added_sections"]:
        if section["name"] not in (".lk0", ".lk1"):
            continue
        start = base + section["rva"]
        size = (max(section["virtual_bytes"], section["raw_bytes"]) + 4095) & ~4095
        flags = UC_PROT_READ | (UC_PROT_EXEC if section["name"] == ".lk0" else 0)
        cpu.mem_map(start, size, flags)
        offset, length = section["file_offset"], section["raw_bytes"]
        cpu.mem_write(start, module[offset:offset + length])
    ram, stop = 0x60000000, 0x60100000
    stack = ram + 0xf0000 - 8
    cpu.mem_map(ram, 0x100000, UC_PROT_READ | UC_PROT_WRITE)
    cpu.mem_map(stop, 0x1000, UC_PROT_READ | UC_PROT_EXEC)

    def call(symbol, args):
        cpu.reg_write(UC_X86_REG_RSP, stack)
        cpu.mem_write(stack, struct.pack("<Q", stop))
        for reg, value in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), args):
            cpu.reg_write(reg, value)
        for index, value in enumerate(args[4:]):
            cpu.mem_write(stack + 40 + 8 * index, struct.pack("<Q", value))
        entry = base + composition["extension_rva"] + build["map_symbols"][symbol]
        cpu.emu_start(entry, stop, timeout=15_000_000, count=50_000_000)
        require(cpu.reg_read(UC_X86_REG_RIP) == stop, "Pure function failed to return")
        return cpu.reg_read(UC_X86_REG_RAX) & 0xffffffff

    tokens, dest, written = ram + 0x40000, ram + 0x50000, ram + 0x90000
    cpu.mem_write(ram, forms)
    cpu.mem_write(tokens, struct.pack("<6H", *range(0x140f, 0x1415)))
    require(call("w890_security_insert", (ram, len(forms), tokens, dest, len(forms) + 45, written)) == 1,
            "Historical publication function rejected the stock Forms resource")
    length, = struct.unpack("<Q", cpu.mem_read(written, 8))
    require(length == len(forms) + 45, "Unexpected historical Forms size")
    result = bytes(cpu.mem_read(dest, length))
    actions = []
    for scope, item in walk_forms(result):
        if item[0] == 0x0c:
            qid, = struct.unpack_from("<H", item, 6)
            if 0xffd0 <= qid <= 0xffd2:
                parent = [struct.unpack_from("<H", f, 2)[0] for f in scope if f[0] == 1]
                require(parent == [0x271d] and item[12] == 4, "Wrong action form or question flags")
                actions.append(hex(qid))
    require(actions == ["0xffd0", "0xffd1", "0xffd2"], "Unexpected old private actions")
    cpu.mem_write(tokens, formset)
    classes = {hex(f): call("w890_classify_form", (tokens, f)) for f in (0x2712, 0x2713, 0x271d)}
    require(classes == {"0x2712": 0, "0x2713": 1, "0x271d": 0}, "Unexpected protected page")
    return {"resource_source": "recovered PE function with stock Forms and six synthetic token IDs",
            "security_actions": actions, "generated_forms_bytes": length, "generated_forms_sha256": sha(result),
            "native_policy_classification": classes, "asus_browser_started": False}

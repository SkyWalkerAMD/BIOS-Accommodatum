"""Replay the A5709 0603 factory top-tab key handler from a read-back AMITSE."""
import struct

import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import (UC_X86_REG_R8, UC_X86_REG_RAX, UC_X86_REG_RCX,
                               UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP)

from verify_history import require


def run(actual, symbols):
    """Stop at the linked menu gate, before it authorizes or changes a page."""
    base = 0x10000000
    image = pefile.PE(data=actual)
    image.relocate_image(base)
    mapped = image.get_memory_mapped_image()
    size = (image.OPTIONAL_HEADER.SizeOfImage + 4095) & ~4095
    tab_handler = base + 0x6af98
    key_mapper = base + 0xff10
    selector = base + 0x6af54
    menu_gate = base + symbols["n05_menu"]
    forms = ("0x2712", "0x2713", "0x2714")

    def trial(name, source, event, scan, expect_gate):
        cpu = Uc(UC_ARCH_X86, UC_MODE_64)
        cpu.mem_map(base, size)
        cpu.mem_write(base, mapped)
        ram = 0x70000000
        cpu.mem_map(ram, 0x20000)
        app, table, pages, control, rows, key, ret, stack = (
            ram + off for off in (0x1000, 0x2000, 0x3000, 0x6000, 0x8000, 0x9000, 0x11000, 0x18008))

        def put(address, value, width=8):
            cpu.mem_write(address, value.to_bytes(width, "little"))

        def get(address, width=8):
            return int.from_bytes(cpu.mem_read(address, width), "little")

        descriptor = base + 0x943f0
        kind, vtable, _, callback, cookie = struct.unpack("<5Q", cpu.mem_read(descriptor, 40))
        require(kind == 14 and vtable == base + 0x95680 and callback == menu_gate and cookie == base + 0x94758
                and get(vtable + 0x20) == base + symbols["n05_native_control_input"],
                "Unexpected firmware top-tab descriptor or installed callback")
        require(get(cookie, 4) == 8, "Unexpected firmware navigation cookie")
        # Only the browser objects, displayed rows and input packet are modeled.
        # Actual key normalization, row selection and callback argument setup run from the CAP.
        put(base+0xafdd0, app)
        put(app+0x28, source, 4)
        put(app+0x2c, len(forms), 4)
        put(app+0x30, table)
        for i, form in enumerate(forms):
            page = pages + i*0x100
            put(table+8*i, page)
            put(page+0x2a, int(form, 16), 2)
            put(page+0x30, i, 2)
            put(rows+16*i+8, i, 2)
        put(control, vtable)
        put(control+8, callback)
        put(control+0x10, app)
        put(control+0x18, cookie)
        put(control+0x34, kind, 2)
        put(control+0x72, len(forms), 2)
        put(control+0x74, source, 2)
        put(control+0x80, rows)
        put(cookie+8, 0xffff, 2)
        put(key+8, event, 2)
        put(key+0xc, scan, 2)
        put(stack, ret)
        cpu.reg_write(UC_X86_REG_RSP, stack)
        cpu.reg_write(UC_X86_REG_RCX, control)
        cpu.reg_write(UC_X86_REG_RDX, key)
        seen = []

        def step(emulator, address, length, data):
            if address in (key_mapper, selector, menu_gate, ret):
                seen.append(address)
            if address in (menu_gate, ret):
                emulator.emu_stop()

        cpu.hook_add(UC_HOOK_CODE, step)
        cpu.emu_start(tab_handler, ret+1, timeout=3_000_000, count=75_000)
        stop = cpu.reg_read(UC_X86_REG_RIP)
        require(get(app+0x28, 4) == source, "Factory handler changed source before menu authorization")
        if expect_gate:
            require(seen == [key_mapper, selector, menu_gate] and stop == menu_gate
                    and get(cookie+8, 2) == 1 and cpu.reg_read(UC_X86_REG_RCX) == app
                    and cpu.reg_read(UC_X86_REG_RDX) == control and cpu.reg_read(UC_X86_REG_R8) == cookie,
                    "Factory direction key did not reach the menu gate for Ai Tweaker")
        else:
            require(stop == ret and menu_gate not in seen and selector not in seen
                    and get(cookie+8, 2) == 0xffff and cpu.reg_read(UC_X86_REG_RAX) == 0x8000000000000003,
                    "Unexpected top-tab selection for unrelated input")
        return {"input":name, "source_form":forms[source], "source_unchanged":True,
                "destination_form":forms[1] if expect_gate else None, "reached_menu_gate":expect_gate}

    return {"scope":"CAP factory top-tab key handler, key mapping, row selection and bound menu callback. "
                    "Test supplies the browser objects, rows and input event. Stops at the callback boundary.",
            "cases":[trial("Right", 0, 1, 3, True), trial("Left", 2, 1, 4, True),
                     trial("pointer event on type-14 handler", 0, 3, 0, False),
                     trial("F10 on type-14 handler", 0, 1, 0x14, False)]}

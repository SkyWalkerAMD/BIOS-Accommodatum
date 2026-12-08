"""Execute selected stock x64 browser paths in Unicorn with synthetic UI objects."""

import argparse
import json
from pathlib import Path
import struct
import sys

from verify_native import DEFAULT_INPUT, Image, artifacts, inspect_static, native_pages, require


RAM = 0x02000000
STACK = RAM + 0x10000
APP = RAM + 0x200
OBJECT = RAM + 0x600
OBJECT_SLOT = RAM + 0x900
DESCRIPTOR = RAM + 0x1000
EVENT = RAM + 0x1200
TAB_LIST = RAM + 0x1300
PAGE_LIST = RAM + 0x1800
RETURN = RAM + 0x2000


def run(path, composition=None):
    import unicorn
    from unicorn import x86_const as reg

    setup, spf, browser = artifacts(path)
    proof = inspect_static(setup, spf, browser)
    pe = Image(browser)
    app_ptr = pe.relative(0x22d58, "488b0d")
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    # The stock image declares a preferred base of zero. Keep the null page
    # unmapped, map its actual sections at their preferred RVAs, and keep
    # synthetic test objects separate from the firmware image.
    for rva, offset, length, virtual_size in pe.sections:
        uc.mem_map(rva, (max(length, virtual_size) + 4095) & ~4095)
        uc.mem_write(rva, browser[offset:offset + length])
    uc.mem_map(RAM, 0x20000)

    def put(addr, fmt, value):
        uc.mem_write(addr, struct.pack("<" + fmt, value))

    def get(addr, fmt):
        return struct.unpack("<" + fmt, uc.mem_read(addr, struct.calcsize("<" + fmt)))[0]

    def execute(start, stop):
        uc.emu_start(start, stop, count=4000)
        require(uc.reg_read(reg.UC_X86_REG_RIP) == stop, "Stock execution missed expected boundary")

    def start_call():
        uc.reg_write(reg.UC_X86_REG_RSP, STACK - 8)
        put(STACK - 8, "Q", RETURN)

    def set_arguments(rcx=0, rdx=0, r8=0):
        for register, value in ((reg.UC_X86_REG_RCX, rcx), (reg.UC_X86_REG_RDX, rdx), (reg.UC_X86_REG_R8, r8)):
            uc.reg_write(register, value)

    results = []
    cases = [(proof["only_static_incoming_control"], 1)]
    cases.extend((row, row["native_type"]) for row in proof["security"])
    handlers = proof["native_controls"]
    for row, kind in cases:
        # Execute AMITSE's table walk and actual registration helper. Only
        # the allocation/constructor is supplied as a completed test object.
        spf_offset = int(row["spf_record"], 16)
        uc.mem_write(DESCRIPTOR, spf[spf_offset:spf_offset + 64])
        uc.mem_write(OBJECT, bytes(0x100))
        put(OBJECT_SLOT, "Q", OBJECT)
        start_call()
        uc.reg_write(reg.UC_X86_REG_R12, 0)
        uc.reg_write(reg.UC_X86_REG_R15, DESCRIPTOR)
        uc.reg_write(reg.UC_X86_REG_RDI, OBJECT_SLOT)
        uc.reg_write(reg.UC_X86_REG_RBX, APP)
        execute(0x22839, 0x22868)
        vtable = uc.reg_read(reg.UC_X86_REG_RAX)
        require(get(vtable + 32, "Q") == int(handlers[str(kind)]["input_rva"], 16), "Wrong input method")
        uc.reg_write(reg.UC_X86_REG_RAX, 0)
        execute(0x2286a, 0x22899)
        callback = get(OBJECT + 8, "Q")
        require(callback == int(handlers[str(kind)]["callback_rva"], 16) and get(OBJECT + 16, "Q") == APP,
                "Stock control registration bound a different callback or owner")
        results.append({"path": "stock_factory_registration", "question": row["question"],
                        "native_type": kind, "callback_rva": hex(callback)})

    put(app_ptr, "Q", APP)
    put(APP + 0x30, "Q", PAGE_LIST)
    ref = int(handlers["1"]["callback_rva"], 16)
    for target, before in ((6, 3), (3, 6), (6, 3)):
        put(APP + 0x28, "I", before)
        put(PAGE_LIST + 8 * target, "Q", RAM + 0x3000)
        put(EVENT, "I", 1)
        put(EVENT + 8, "H", target)
        start_call()
        set_arguments(APP, OBJECT, EVENT)
        # Stop after target assignment, before focus, rendering and history.
        execute(ref, 0x22d79)
        require(get(APP + 0x28, "I") == target, "Wrong stock REF destination")
        results.append({"path": "native_ref_page_assignment", "from_page": before, "to_page": target})

    menu = int(handlers["14"]["callback_rva"], 16)
    put(OBJECT + 8, "Q", menu)
    put(OBJECT + 16, "Q", APP)
    put(OBJECT + 24, "Q", EVENT)
    put(OBJECT + 0x80, "Q", TAB_LIST)
    put(EVENT, "I", 8)
    for ix, target in enumerate((6, 3, 6)):
        put(TAB_LIST + ix * 16 + 8, "H", target)
        start_call()
        set_arguments(OBJECT, ix)
        execute(0x6c6d4, RETURN)
        require(get(APP + 0x28, "I") == target, "Wrong stock tab destination")
        results.append({"path": "native_tab_selection_and_callback", "to_page": target})

    put(APP + 0x28, "I", 3)
    put(EVENT, "I", 0)
    put(EVENT + 8, "H", 6)
    for name, cb in (("ref", ref), ("tab", menu)):
        start_call()
        set_arguments(APP, OBJECT, EVENT)
        execute(cb, RETURN)
        require(get(APP + 0x28, "I") == 3, "Unexpected navigation for unrelated event")
        results.append({"path": "native_unrelated_event", "control": name, "page": 3})

    start_call()
    set_arguments(APP)
    f10 = proof["f10"]
    execute(int(f10["callback_rva"], 16), int(f10["save_handler_rva"], 16))
    require(get(uc.reg_read(reg.UC_X86_REG_RSP), "Q") == 0x202e0, "Wrong F10 continuation")
    results.append({"path": "native_f10_to_save_handler", "scan": f10["scan"], "handler": f10["save_handler_rva"]})
    if composition:
        pages = native_pages(spf)
        owner = pages[6]["owner"]
        page_for = {entry["form"]: entry["index"] for entry in pages if entry["owner"] == owner}
        put(APP + 0x28, "I", page_for[0x2710])

        def dispatch(route, form):
            target = page_for[form]
            if route == "ref":
                put(PAGE_LIST + 8 * target, "Q", RAM + 0x3000)
                put(EVENT, "I", 1)
                put(EVENT + 8, "H", target)
                start_call()
                set_arguments(APP, OBJECT, EVENT)
                execute(ref, 0x22d79)
            elif route == "tab":
                put(EVENT, "I", 8)
                put(TAB_LIST + 8, "H", target)
                start_call()
                set_arguments(OBJECT, 0)
                execute(0x6c6d4, RETURN)
            else:
                raise ValueError("Unknown test dispatch route")
            require(get(APP + 0x28, "I") == target, "Stock browser and gate destination disagree")

        def dispatch_f10():
            start_call()
            set_arguments(APP)
            execute(int(f10["callback_rva"], 16), int(f10["save_handler_rva"], 16))

        return composition(proof, dispatch, dispatch_f10, lambda: get(APP + 0x28, "I"))
    return {"stock_cap_sha256": proof["stock_cap_sha256"], "AMITSE_sha256": proof["AMITSE_sha256"],
            "emulator": "Unicorn " + unicorn.__version__, "cases": results,
            "scope": "Stock control registration, REF page assignment, tab selection, related event filtering and entry into the F10 save handler.",
            "boundaries": ["Control allocation and browser objects are fixtures. Form input contains no credential.",
                           "The native password dialog, authenticator, full GUI, save transaction and reboot are outside this replay."]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", nargs="?", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--deps", type=Path, help="Directory containing an offline Unicorn Python installation")
    args = parser.parse_args()
    if args.deps:
        sys.path.insert(0, str(args.deps.resolve()))
    print(json.dumps(run(args.firmware), indent=2))

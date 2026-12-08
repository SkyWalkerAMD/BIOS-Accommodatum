"""Replay the A5710 0603 interactive ACTION dispatch between two unmodified factory PEs."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import struct
import sys
from uuid import UUID

from edk2basetools.AutoGen.StrGather import CreateCFileContent
from edk2basetools.AutoGen.UniClassObject import UniFileClassObject
from edk2basetools.Common.Misc import PathClass
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64
from unicorn import x86_const as x86

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "native"))
from verify_native import Image, METADATA, artifacts, digest, native_pages, package_at, require, security_questions, u16

CONFIG_ACCESS = UUID("330d4706-f2a0-4e4f-a369-b66fa8d54385")
SET, CONTROL = 0x70f2, 0x271e
SETUP, AMITSE, FIXTURE = 0x1000000, 0x2000000, 0x3000000
UNSUPPORTED = 0x8000000000000003


def string_packages(data, start):
    while start + 4 <= len(data) and data[start+3] == 4:
        length = int.from_bytes(data[start:start+3], "little")
        require(48 <= length <= len(data)-start, "Invalid HII string package length")
        package = data[start:start+length]
        language = package[46:package.index(0, 46)].decode("ascii")
        yield language, package
        start += length


def review_strings(setup, set_prompt, clear_prompt):
    languages = dict(string_packages(setup, METADATA["setup"]["english_package"]["pe_offset"]))
    require({"en-US", "zh-chs"} <= languages.keys(), "Factory language tags differ")
    source = UniFileClassObject([PathClass(str(HERE / "Strings.uni"))])
    tokens = [item.StringName for item in source.OrderedStringList["en-US"] if item.StringName.startswith("STR_W890_")]
    require(len(tokens) == 8, "Unexpected OEM string tokens")
    for token in tokens:
        source.SetStringReferenced(token)
    source.ReToken()
    binary = BytesIO()
    CreateCFileContent("Review", source, False, binary, [True, []])
    data = binary.getvalue()
    packages = dict(string_packages(data, 0))
    require(set(packages) == {"en-US", "zh-chs"} and sum(map(len, packages.values())) == len(data),
            "Unexpected compiled string packages")
    labels = {}
    for language, package in packages.items():
        cursor = int.from_bytes(package[8:12], "little")
        strings = [None]  # EFI_STRING_ID zero is reserved
        while cursor < len(package)-1:
            require(package[cursor] == 0x14, "Expected a concrete UCS-2 string for every token")
            start = cursor + 1
            end = start
            while end + 2 <= len(package) and package[end:end+2] != bytes(2):
                end += 2
            require(end+2 <= len(package), "Unterminated string")
            strings.append(package[start:end].decode("utf-16-le"))
            cursor = end+2
        require(cursor == len(package)-1 and package[cursor] == 0 and len(strings) == 10,
                "Incomplete string package readback")
        token_ids = {item.StringName: item.Token for item in source.OrderedStringList[language]}
        require((token_ids["STR_W890_SET"], token_ids["STR_W890_CLEAR"]) == (set_prompt, clear_prompt),
                "Compiled IFR references a different string ID")
        labels[language] = {name: strings[token_ids[name]] for name in tokens}
        require(all(labels[language].values()), "Empty dialog text")
    require(labels["zh-chs"]["STR_W890_SET"] == "设置或更改 Ai Tweaker 密码" and
            labels["en-US"]["STR_W890_SET"] == "Set or change Ai Tweaker password", "Incorrect Security menu text")
    return data, {"bytes": len(data), "sha256": digest(data), "set_prompt_token": set_prompt,
                  "strings_read_back": labels}


def build_review_list(destination, forms, strings):
    review_guid = UUID("4f33e7a5-2624-44a8-964f-c7968b450bcb")
    require(forms[4] == 0x0e and forms[6:22] == review_guid.bytes_le, "Unexpected review formset")
    end = bytes.fromhex("040000df")
    length = 20 + len(forms) + len(strings) + len(end)
    destination.write_bytes(review_guid.bytes_le + struct.pack("<I", length) + forms + strings + end)
    data = destination.read_bytes()
    require(data[:16] == review_guid.bytes_le and struct.unpack_from("<I", data, 16)[0] == len(data),
            "Invalid HII package list header")
    parts = []
    offset = 20
    while offset < len(data):
        size = int.from_bytes(data[offset:offset+3], "little")
        require(4 <= size <= len(data)-offset, "HII package extends past list boundary")
        parts.append(data[offset:offset+size])
        offset += size
    require([p[3] for p in parts] == [2, 4, 4, 0xdf] and parts[0] == forms and
            parts[1]+parts[2] == strings and parts[3] == end, "Review package readback mismatch")
    return parts[0], {"bytes": len(data), "sha256": digest(data), "package_types": ["FORMS", "STRINGS", "STRINGS", "END"],
                      "review_formset_guid": str(review_guid), "kind": "standalone HII package list for OEM review"}


def factory_owner(setup):
    pe = Image(setup)
    interface = pe.relative(0x1c6a, "488d0d")
    guid = pe.relative(0x1c76, "4c8d0d")
    driver_slot = pe.relative(0x1c84, "488d0d")
    pe.instruction(0x1c71, "48894c2420")
    pe.instruction(0x1c8b, "ff9048010000")  # InstallMultipleProtocolInterfaces
    hii_slot = pe.relative(0x1c9e, "4c8d0d")
    require(pe.relative(0x1ca5, "4c8b05") == driver_slot, "NewPackageList owner differs")
    pe.instruction(0x1cb3, "ff10")  # HII database publishes on this driver handle
    require(pe.read(guid, 16) == CONFIG_ACCESS.bytes_le, "Unexpected protocol")
    callback = struct.unpack("<3Q", pe.read(interface, 24))[2]
    require(callback == 0x2264, "Unexpected ConfigAccess.Callback")
    table = pe.relative(0x22e2, "4c8d35")
    questions = []
    for i in range(1024):
        _, qid, callback_rva = struct.unpack("<IH2xQ", pe.read(table + 16*i, 16))
        if not callback_rva:
            break
        questions.append(qid)
    require(len(questions) == 871 and SET not in questions and CONTROL in questions, "Stock question registry")
    # Three direct callers of the private per-question registration routine use
    # board-owned tables. Include conditional initializers without assuming they ran.
    require(all(pe.relative(site, "e8") == 0x7630 for site in (0xf684, 0x1cbf5, 0x1d07b)),
            "Unexpected registration target")
    ranges = pe.relative(0xf66a, "488d3d") - 2
    descriptors = pe.relative(0x1cbe2, "488d35")
    dynamic = {u16(pe.read(descriptors + i*29 + 11, 2), 0) for i in range(33)}
    for addr in [ranges + 40*i for i in range(7)] + [pe.relative(0x1d068, "0fb71d")]:
        first, last = struct.unpack("<2H", pe.read(addr, 4))
        require(first <= last, "Invalid board callback interval")
        dynamic.update(range(first, last+1))
    require(SET not in dynamic, "Requested ID is already registered by a factory initializer")
    return interface, callback, {"interface_rva": hex(interface), "callback_rva": hex(callback),
        "driver_handle_slot_rva": hex(driver_slot), "hii_handle_output_slot_rva": hex(hii_slot),
        "compiled_entries": len(questions), "set_id_in_compiled_registry": False,
        "distinct_ids_in_three_factory_registration_sites": len(dynamic), "set_id_in_those_sites": False}


def map_pe(machine, raw, base):
    pe = pefile.PE(data=raw)
    size = pe.OPTIONAL_HEADER.SizeOfImage
    machine.mem_map(base, (size + 4095) & ~4095)
    machine.mem_write(base, pe.get_memory_mapped_image(ImageBase=base))


def replay(setup, browser, interface, callback, question, ifr, native_control):
    machine = Uc(UC_ARCH_X86, UC_MODE_64)
    map_pe(machine, setup, SETUP)
    map_pe(machine, browser, AMITSE)
    machine.mem_map(FIXTURE, 0x20000)
    boot, database, system = FIXTURE, FIXTURE + 0x200, FIXTURE + 0x400
    hii, driver, control = FIXTURE + 0x600, FIXTURE + 0x608, FIXTURE + 0x800
    get_owner, handle_protocol, copy_mem = (FIXTURE + off for off in (0x1000, 0x1010, 0x1020))
    sp = FIXTURE + 0x1f000

    def put64(address, value):
        machine.mem_write(address, struct.pack("<Q", value))

    def get64(address):
        return int.from_bytes(machine.mem_read(address, 8), "little")

    def reg(name):
        return machine.reg_read(getattr(x86, "UC_X86_REG_" + name))

    # Only UEFI environment dependencies are modeled. Procedure pointers in
    # the two PEs retain their normal loader relocations. No OEM handler is added.
    bp, op = Image(browser), Image(setup)
    put64(AMITSE + bp.relative(0x3ea8b, "488b05"), database)
    put64(AMITSE + bp.relative(0x3ead6, "488b05"), boot)
    put64(AMITSE + bp.relative(0x3edd4, "488b15"), system)
    machine.mem_write(system + 8, struct.pack("<I", 0x20064))
    put64(database + 0x50, get_owner)
    put64(boot + 0x98, handle_protocol)
    put64(boot + 0x160, copy_mem)
    for stub in (get_owner, handle_protocol, copy_mem):
        machine.mem_write(stub, b"\xc3")
    # Execute the factory's own list-head initialization.
    machine.reg_write(x86.UC_X86_REG_RBP, sp)
    machine.emu_start(SETUP + 0x1f64, SETUP + 0x1f81, count=10)
    head = SETUP + op.relative(0x2345, "4c8d35")
    require(get64(head) == head and get64(head + 8) == head, "Runtime list not initialized")
    # HII handles and pointers normally resolved at boot live only in the guest.
    # The review ACTION has a separate descriptor and never enters the stock package.
    machine.mem_write(control, native_control)
    put64(control, hii)
    machine.mem_write(control + 0xc, struct.pack("<H", question))
    put64(control + 0x28, control + 0x100)
    machine.mem_write(control + 0x100, ifr)
    require(get64(SETUP + interface + 0x10) == SETUP + callback, "Relocated callback mismatch")
    machine.reg_write(x86.UC_X86_REG_RSP, sp)
    machine.reg_write(x86.UC_X86_REG_RDI, control)
    machine.reg_write(x86.UC_X86_REG_R15, 1)
    path = []
    request_pointer = None

    def trace(_, address, size, context):
        nonlocal request_pointer
        if address == get_owner:
            require((reg("RCX"), reg("RDX")) == (database, hii), "Wrong HII package handle")
            put64(reg("R8"), driver)
            path.append("HiiDatabase.GetPackageListHandle")
        elif address == handle_protocol:
            require(reg("RCX") == driver and machine.mem_read(reg("RDX"), 16) == CONFIG_ACCESS.bytes_le,
                    "Wrong driver handle or protocol")
            put64(reg("R8"), SETUP + interface)
            path.append("BootServices.HandleProtocol(ConfigAccess)")
        elif address == copy_mem:
            require(reg("R8") == 2, "Unexpected ACTION value size")
            machine.mem_write(reg("RCX"), bytes(machine.mem_read(reg("RDX"), 2)))
        elif address == SETUP + callback:
            require((reg("RCX"), reg("RDX"), reg("R8"), reg("R9") & 255) ==
                    (SETUP + interface, 0, question, 0x0a), "Wrong owner, browser phase, question or HII type")
            request_pointer = get64(reg("RSP") + 0x30)
            require(request_pointer != 0, "Missing browser action-request pointer")
            path.append("Setup.ConfigAccess.Callback(CHANGING)")
        elif address == SETUP + 0xcdb4:
            require(question == CONTROL and reg("R9") == CONTROL, "Unexpected stock handler")
            path.append("stock handler selected; stop at entry")
            machine.emu_stop()
        elif address == AMITSE + 0x3eb3c:
            require(question == SET and reg("RAX") == UNSUPPORTED and get64(request_pointer) == 0,
                    "Unexpected status or ActionRequest from unregistered ACTION")
            path.append("EFI_UNSUPPORTED, ActionRequest=NONE")
            machine.emu_stop()
        if address in (get_owner, handle_protocol, copy_mem):
            machine.reg_write(x86.UC_X86_REG_RAX, 0)

    for address in (get_owner, handle_protocol, copy_mem, SETUP + callback, SETUP + 0xcdb4, AMITSE + 0x3eb3c):
        machine.hook_add(UC_HOOK_CODE, trace, begin=address, end=address)
    # Resume the real type-27 input handler just after selection of an
    # interactive control. No renderer, keyboard selection or login is simulated.
    bp.instruction(0x6a8d9, "0fb7570c4d8bcf4533c0488bcf")
    require(bp.relative(0x6a8e6, "e8") == 0x3ed4c, "Unexpected native action dispatch")
    machine.emu_start(AMITSE + 0x6a8d9, AMITSE + 0x6a8eb, count=30000)
    require(len(path) == 4, "Incomplete native ACTION trace")
    return path


def run(stock, review, review_package):
    setup, spf, browser = artifacts(stock)
    interface, callback, owner = factory_owner(setup)
    forms = package_at(setup, "form_package", 2)
    stock_actions = security_questions(forms)
    rows = native_pages(spf)[4]
    require(rows["form"] == 0x271d and SET not in stock_actions and
            all(u16(spf, row + 12) != SET for row in rows["controls"]), "Unexpected stock Security inventory")
    row, = [i for i in rows["controls"] if u16(spf, i + 12) == CONTROL]
    require(u16(spf, row + 20) == 27 and stock_actions[CONTROL]["suppressed_by_true"], "Wrong control")
    review_forms = review.read_bytes()
    built = json.loads((HERE / "results/build.json").read_bytes())
    require(digest(review_forms) == built["menu"]["review_form_package_sha256"], "Unexpected review IFR")
    review_actions = security_questions(review_forms)
    string_data, strings = review_strings(setup, review_actions[SET]["prompt"], review_actions[0x70f3]["prompt"])
    review_forms, package_summary = build_review_list(review_package, review_forms, string_data)
    runs = {}
    for qid, package in ((CONTROL, forms), (SET, review_forms)):
        action = security_questions(package)[qid]
        require(action["opcode"] == 0x0c and action["flags"] == 4, "Expected an interactive ACTION")
        pos = action["ifr_offset"]
        ifr = package[pos:pos + (package[pos + 1] & 127)]
        runs[hex(qid)] = replay(setup, browser, interface, callback, qid, ifr, spf[row:row+64])
    return {"board": METADATA["model"], "project_id": "A5710", "version": "0603",
            "stock_cap_sha256": METADATA["firmware"]["cap_sha256"], "setup_pe_sha256": digest(setup),
            "amitse_pe_sha256": digest(browser), "review_ifr_sha256": digest(review_forms),
            "stock_security_form": "0x271d", "stock_contains_set_action": False,
            "receiver": owner, "native_action_replays": runs, "review_string_packages": strings,
            "review_package": package_summary,
            "scope": "Unmodified PE instructions after type-27 selection, with isolated UEFI handle lookup, memory services and an initially empty dynamic-handler list. The review ACTION is a separate input.",
            "keyboard_render_login_executed": False, "w890_policy_linked_in_stock_setup": False,
            "authenticated_asus_administrator_observed": False, "physical_board_tested": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("stock", "review-ifr", "review-package", "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = run(args.stock, args.review_ifr, args.review_package)
    args.report.write_bytes((json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode())
    print("Passed both stock AMITSE-to-Setup dispatch controls and compiled en-US/zh-chs menu readback")

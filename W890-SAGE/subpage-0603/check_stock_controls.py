"""Replay the two factory password controls and the factory F10 hotkey on A5710 0603."""
import argparse
import json
from pathlib import Path
import struct
import sys

from unicorn import UC_HOOK_CODE, x86_const as reg

from build_subpage import BOARD, DEFAULT_INPUT, LINK, PE, SECURITY, SPF

sys.path.insert(0, str(BOARD / "capsule-menu-0603"))
from check_callbacks import original_password_controls
from check_factory_session import AMITSE, FactorySession, hii_resource
from check_security_dispatch import string_packages
from check_selection import factory_owner
from verify_baseline import digest, require
from verify_native import artifacts, english_names, native_pages, u16, u32


def password_controls(image, spf):
    """Follow both actual directory offsets into this image's Setup IFR."""
    hii = hii_resource(image)[1]
    page, = [p for p in native_pages(spf) if p["owner"] == 1 and p["form"] == SECURITY]
    opcodes = {}
    for row in page["controls"]:
        question = u16(spf, row + 12)
        if question in (0x17, 0x18):
            offset = 20 + u32(spf, row + 40)
            opcode = hii[offset:offset + (hii[offset + 1] & 0x7f)]
            require(u16(spf, row + 20) == 13 and opcode[0] == 8 and u16(opcode, 6) == question
                    and question not in opcodes, "Original Security PASSWORD control changed or repeated")
            opcodes[question] = opcode
    require(set(opcodes) == {0x17, 0x18}, "Missing original Security password control")
    first_string_package = 20 + int.from_bytes(hii[20:23], "little")
    english = dict(string_packages(hii, first_string_package))["en-US"]
    labels = english_names(english, {u16(opcode, 2) for opcode in opcodes.values()})
    titles = {question: labels[u16(opcode, 2)] for question, opcode in opcodes.items()}
    return opcodes, titles, page


def f10(stock_setup, image, browser):
    """Let AMITSE initialize its nine hotkeys, select F10 and enter its stock save handler."""
    m = FactorySession(stock_setup, browser, menu_image=image)
    pe = m.bp
    app = m.alloc(0x100)
    # Firmware normally receives Boot Services from its system table. Supply
    # the table and application object for this bounded browser-method replay.
    m.put(AMITSE + pe.relative(0x5a30e, "488b05"), m.boot)
    m.put(AMITSE + pe.relative(0x27be6, "488b05"), m.boot)
    m.frame()
    m.uc.reg_write(reg.UC_X86_REG_RDI, app)
    m.start(AMITSE + 0x1dee9, AMITSE + 0x1df8a)
    count, array = m.get(app + 0x38), m.get(app + 0x40)
    require(count == 9, "AMITSE did not initialize its nine hotkeys")
    table = pe.relative(0x224cf, "4c8d35")
    matching = []
    for index in range(count):
        record = pe.read(table + 24 * index, 24)
        key, modifiers, handler, _, _ = struct.unpack("<IIQII", record)
        obj = m.get(array + 8 * index)
        require(bytes(m.uc.mem_read(obj + 0x20, 8)) == record[:8]
                and m.get(obj + 8) == AMITSE + handler and m.get(obj + 0x10) == app,
                "Hotkey binding does not match the shipped record")
        if (key, modifiers) == (0x14, 0):
            matching.append((index, handler))
    (index, handler), = matching
    dispatch = m.get(AMITSE + pe.relative(0x19f6f, "ff15")) - AMITSE
    key_method = m.get(AMITSE + pe.relative(0x1e058, "ff15")) - AMITSE
    wrapper = pe.relative(0x4b4e1, "e8")
    save = pe.relative(0x202db, "e8")
    require((dispatch, key_method, handler, wrapper, save) == (0x1e014, 0x27c1c, 0x4b4d8, 0x202d0, 0x20300),
            "Unexpected F10 dispatch")
    event = m.alloc(0x60)
    m.uc.mem_write(event + 8, struct.pack("<H", 1))
    m.uc.mem_write(event + 12, struct.pack("<HH", 0x14, 0))
    m.put(AMITSE + pe.relative(0x19f65, "488b0d"), app)
    m.frame()
    m.uc.reg_write(reg.UC_X86_REG_R14, event)
    hits = []
    def observe(_, addr, size, context):
        hits.append(addr - AMITSE)
    for site in (dispatch, key_method, handler, wrapper):
        m.uc.hook_add(UC_HOOK_CODE, observe, begin=AMITSE + site, end=AMITSE + site)
    m.start(AMITSE + 0x19f65, AMITSE + save)
    require(hits == [dispatch] + [key_method] * (index + 1) + [handler, wrapper]
            and m.get(m.reg("RSP")) == AMITSE + 0x202e0 and "unexpected_write" not in m.requests,
            "The actual F10 event did not use the original save path")
    return {"key_scan": "0x14", "modifiers": 0, "native_key_initialization_rva": "0x1dee9",
            "hotkeys_bound_by_amitse": count, "matched_table_index": index,
            "application_dispatch_rva": hex(dispatch), "key_match_method_rva": hex(key_method),
            "bound_callback_rva": hex(handler), "callback_entries": hits.count(handler),
            "save_wrapper_rva": hex(wrapper), "reached_save_handler_rva": hex(save),
            "return_address_in_wrapper_rva": "0x202e0", "host_selected_handler": False,
            "stopped_before_save_handler_body": True, "variable_writes": 0}


def verify(stock, image, spf, browser_input):
    stock_setup, stock_spf, stock_browser = artifacts(stock)
    browser = stock_browser if browser_input is None else browser_input
    require(browser == stock_browser, "Expected original A5710 0603 AMITSE")
    original, stock_titles, stock_page = password_controls(stock_setup, stock_spf)
    current, titles, page = password_controls(image, spf)
    links = [row for row in page["controls"] if u16(spf, row + 12) == LINK]
    require(original == current and titles == stock_titles == {0x17: "Administrator Password", 0x18: "User Password"}
            and len(page["controls"]) == len(stock_page["controls"]) + 1
            and len(links) == 1 and u16(spf, links[0] + 20) == 1,
            "Expected original password IFR and one new Security REF")
    interface, callback, _ = factory_owner(image)
    controls = original_password_controls(stock_setup, image, browser, spf, interface, callback)
    for item in controls:
        question = int(item["input_question"], 16)
        item["setup_menu_title"] = titles[question]
        item["password_ifr_sha256"] = digest(current[question])
    return {"board": "A5710", "version": "0603", "security_form": hex(SECURITY),
            "setup_sha256": digest(image), "AMITSESetupData_sha256": digest(spf),
            "AMITSE_sha256": digest(browser), "original_controls": controls, "f10": f10(stock_setup, image, browser),
            "scope": "Extracted x64 methods with synthetic UEFI services, keyboard events, an empty stock password cache and allocated UI objects. Screen layout, hardware input polling and full BIOS boot are outside this replay."}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--out", type=Path, help="Directory containing the rebuilt or re-extracted Setup PE and SPF")
    parser.add_argument("--image", type=Path, help="Override the Setup PE path")
    parser.add_argument("--spf", type=Path, help="Override the AMITSESetupData path")
    parser.add_argument("--browser", type=Path, help="Extracted AMITSE PE; defaults to the verified original")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if args.out is None and (args.image is None or args.spf is None):
        parser.error("Supply --out, or both --image and --spf")
    image_path = args.image or args.out / PE
    data_path = args.spf or args.out / SPF
    report = verify(args.stock, image_path.read_bytes(), data_path.read_bytes(),
                    None if args.browser is None else args.browser.read_bytes())
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_bytes((json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    print("A5710 0603 original Security passwords and F10 verified")

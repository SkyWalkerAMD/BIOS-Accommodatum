"""Replay the A5710 0603 interactive PASSWORD control with a read-only ConfigAccess fixture."""
import argparse
import json
from pathlib import Path
import struct
import sys
from uuid import UUID

from unicorn import UC_HOOK_CODE
from unicorn import x86_const as reg

BOARD = Path(__file__).resolve().parents[1]
for folder in ("native", "oem-integration", "capsule-menu-0603", "native-menu-0603"):
    sys.path.insert(0, str(BOARD / folder))
from build_review import CONTAINER, FV_BYTES, OUTER, guid_file, inventory
from check_factory_session import AMITSE, CONFIG_ACCESS, RETURN, FactorySession, hii_resource
from verify_baseline import digest, require, stock_cap
from verify_menu import language_table
from verify_native import DEFAULT_INPUT, artifacts, expand_guided, native_pages, u16, u24, u32
from verify_review import read_sections

OWNER_FILE = UUID("1b08a1db-f91a-4fa1-a911-255c417f1cf7")
FORMSET = UUID("01239999-fc0e-4b6e-9e79-d54d5db6cd20")
OWNER_SHA = "9e561f96a33a9750ae69c447737cf17dfb520d61a27a9aecc5bf51dcad1b6857"
QID = 0x1f5d
EFI_UNSUPPORTED = (1 << 63) | 3
EFI_NOT_READY = (1 << 63) | 6
EFI_WRITE_PROTECTED = (1 << 63) | 8
# These values only exist in the read-only replay. The report records labels, never input text.
SAMPLES = {"probe": "", "old": "Sample-A", "new": "Sample-B", "other": "Sample-C"}


def interactive_questions(stock, spf):
    cap = stock_cap(stock)
    outer = guid_file(inventory(cap[OUTER:OUTER + FV_BYTES]), CONTAINER)[1]
    volume = expand_guided(outer[24:])[16:]
    ffs = guid_file(inventory(volume), OWNER_FILE)[1]
    pe = read_sections(ffs, guided=ffs[27] == 2)[0x10]
    require(digest(pe) == OWNER_SHA, "Interactive form owner PE changed")
    data = hii_resource(pe)[1]
    packages = []
    at = 20
    while at < len(data):
        size = u24(data, at)
        require(4 <= size <= len(data) - at, "Invalid HII package extent")
        packages.append(data[at:at+size])
        at += size
    forms, = [p for p in packages if p[3] == 2 and p[6:22] == FORMSET.bytes_le]
    english = dict(language_table(p) for p in packages if p[3] == 4)["en-US"]
    rows = []
    password_count = 0
    security_passwords = {}
    owners = u32(spf, 0x40)
    for pg in native_pages(spf):
        owner = owners + u32(spf, owners + 4 + 4*pg["owner"])
        for row in pg["controls"]:
            if u16(spf, row+20) != 13:
                continue
            password_count += 1
            if pg["owner"] == 1 and pg["form"] == 0x271d:
                security_passwords[u16(spf, row+12)] = u32(spf, row+28)
            if u32(spf, row+28) & 0x20:
                require(spf[owner:owner+16] == FORMSET.bytes_le, "Unexpected interactive PASSWORD owner")
                qid, flags, off = u16(spf, row+12), u32(spf, row+28), u32(spf, row+40)
                require(forms[off] == 8 and u16(forms, off+6) == qid and forms[off+12] == 4 and flags == 0x21,
                        "The paired IFR and SPF PASSWORD disagree")
                rows.append((pg["form"], qid, row, english[u16(forms, off+2)]))
    require([(form, qid) for form, qid, _, _ in rows] == [(0x1f6f, QID), (0x1f71, 0x1f68)],
            "Unexpected set of stock interactive PASSWORD controls")
    require(password_count == 8 and security_passwords == {0x17: 1, 0x18: 1},
            "Factory PASSWORD inventory or original Administrator/User dispatch changed")
    return forms, rows


class PasswordReplay(FactorySession):
    def __init__(self, setup, browser, spf, forms, row, installed, deny_new=False):
        super().__init__(setup, browser)
        self.installed, self.deny_new = installed, deny_new
        self.calls, self.prompts, self.alerts = [], [], []
        self.tokens, self.markers = {}, {}
        self.owner_hii, self.owner_driver, self.config = (self.alloc(n) for n in (16, 16, 24))
        # The test owner supplies the storage-state response only. It has no variable write implementation.
        self.packages[self.owner_hii] = self.owner_driver
        self.protocols[self.owner_driver, CONFIG_ACCESS] = self.config
        self.bind(self.config+16, self.owner_callback)
        self.bind(self.string, self.new_string)
        self.bind(self.boot+0x80, self.install_marker)
        self.bind(self.boot+0x90, self.uninstall_marker)

        self.obj, self.app, self.enter, _ = self.factory_control(spf, row)
        forms_mem = self.alloc(len(forms))
        self.uc.mem_write(forms_mem, forms)
        self.put(self.obj+32, self.owner_hii)
        self.put(self.obj+72, forms_mem+u32(spf, row+40))
        directory = self.alloc(len(spf))
        self.uc.mem_write(directory, spf)
        variables = spf[u32(spf, 0x34):]
        variable_cache = self.alloc(u32(variables, 0)*16)
        slot = variable_cache + 16*u32(spf, row+8)
        self.put(slot, self.alloc(0x1000))
        self.put(slot+8, 0x1000)
        language, lang = self.alloc(32), self.alloc(12)
        self.uc.mem_write(lang, "en-US\0".encode("utf-16-le"))
        self.put(language+8, lang)
        # These are existing browser services, the parsed page directory, package count and language cache.
        for ref, ins, value in (
            (0x4a3b4, "488b05", directory+u32(spf, 0x2c)), (0x4a3c1, "48031d", directory),
            (0x4a3e1, "48033d", directory+u32(spf, 0x30)), (0x1d453, "488b15", directory+u32(spf, 0x34)),
            (0x1d2b9, "488b15", variable_cache), (0x43a26, "4c8905", len(self.packages)),
            (0x18cc8, "4c8b05", language), (0x4d92e, "488b05", self.string),
            (0x7d33, "488b05", self.rt), (0x7099, "488b05", self.rt), (0x5e582, "488b05", self.boot)):
            self.put(AMITSE+self.bp.relative(ref, ins), value)
        self.event_buffer = self.alloc(0x60)
        self.uc.mem_write(self.event_buffer+8, struct.pack("<4H", 1, 0, 0, 13))
        require(self.enter == AMITSE+0x78d64, "Original type-13 input method changed")

    def new_string(self, this, owner, out, language):
        require(this == self.string and owner == self.owner_hii, "Wrong temporary string owner")
        token = 0x7000+len(self.tokens)
        self.tokens[token] = self.wide(self.stack_arg(5))
        self.stock_titles[token] = self.tokens[token]
        self.uc.mem_write(out, struct.pack("<H", token))
        return 0

    def owner_callback(self, this, phase, qid, typ):
        require(this == self.config and qid & 0xffff == QID and typ & 255 == 7 and phase in (0, 1),
                "Wrong ConfigAccess owner, question, value type or phase")
        token = u16(self.uc.mem_read(self.stack_arg(4), 2), 0)
        require(token != 0 and token in self.tokens, "Password value lacks an HII string token")
        label, = [name for name, sample in SAMPLES.items() if sample == self.tokens[token]]
        status = 0
        if phase == 0 and ((self.installed and label == "probe") or label == "other"):
            status = EFI_NOT_READY
        if self.deny_new and label == "new" and phase == 0:
            status = EFI_WRITE_PROTECTED
        require(self.requests[-3:] == ["package_owner", "handle_protocol", "owner_callback"],
                "Original AMITSE did not resolve the HII package owner and ConfigAccess")
        self.calls.append((phase, label, status))
        return status

    def install_marker(self, out, guid, kind, interface):
        require(kind == 0 and interface == 0, "Unexpected marker protocol")
        marker = self.alloc(8)
        self.put(out, marker)
        self.markers[marker] = self.guid(guid)
        return 0

    def uninstall_marker(self, marker, guid, interface, unused):
        require(self.markers.pop(marker) == self.guid(guid) and interface == 0, "Marker protocol mismatch")
        return 0

    def return_to_control(self, status):
        sp = self.reg("RSP")
        self.uc.reg_write(reg.UC_X86_REG_RIP, self.get(sp))
        self.uc.reg_write(reg.UC_X86_REG_RSP, sp+8)
        self.uc.reg_write(reg.UC_X86_REG_RAX, status)

    def run_inputs(self, entries):
        def masked_dialog(machine, address, length, context):
            prompt = self.reg("RDX") & 0xffff
            require(len(self.prompts) < len(entries), "Unexpected additional password prompt")
            label = entries[len(self.prompts)]
            self.prompts.append(prompt)
            out = self.reg("R8")
            if label == "esc":
                self.put(out, 0)
                self.return_to_control(EFI_UNSUPPORTED)
            else:
                value = (SAMPLES[label] + "\0").encode("utf-16-le")
                addr = self.alloc(len(value))
                self.uc.mem_write(addr, value)
                self.put(out, addr)
                self.return_to_control(0)

        def acknowledge(machine, address, length, context):
            self.alerts.append(self.reg("RCX")-AMITSE)
            self.return_to_control(0)

        self.uc.hook_add(UC_HOOK_CODE, masked_dialog, begin=AMITSE+0x78ee0, end=AMITSE+0x78ee0)
        self.uc.hook_add(UC_HOOK_CODE, acknowledge, begin=AMITSE+0x2b490, end=AMITSE+0x2b490)
        self.frame(self.obj, self.event_buffer)
        self.start(self.enter, RETURN)
        require(self.reg("RAX") == 0 and not self.markers and len(self.prompts) == len(entries),
                "The original Enter method did not complete normally")

    def real_escape(self):
        # Execute the real modal allocation, mask selection, Esc handler and cleanup. Elide glyph layout and input poll.
        def record_prompt(machine, address, length, context):
            self.prompts.append(self.reg("RDX") & 0xffff)

        self.uc.hook_add(UC_HOOK_CODE, record_prompt, begin=AMITSE+0x78ee0, end=AMITSE+0x78ee0)
        self.frame(self.obj, self.event_buffer)
        self.start(self.enter, AMITSE+0x78f91)
        modal = self.get(self.reg("RBP")+0x38)
        require(self.uc.mem_read(modal+0xa0, 1) == b"\x01" and u16(self.uc.mem_read(modal+0xc8, 2), 0) == 42,
                "Original interactive password dialog did not mask input")
        self.put(AMITSE+self.bp.relative(0x78fab, "488b0d"), self.app)
        self.put(self.app+0x20, self.event_buffer)
        self.start(AMITSE+0x78fab, AMITSE+0x78fd3)
        self.start(AMITSE+0x78fe5, AMITSE+0x78fec)
        self.uc.mem_write(self.event_buffer+12, struct.pack("<HH", 0x17, 0))
        self.start(AMITSE+0x79018, AMITSE+0x7b65d)
        self.bp.instruction(0x7b65d, "ff15a5c50200")
        self.start(AMITSE+0x7b663, AMITSE+0x7910a)
        require(self.reg("RAX") == EFI_UNSUPPORTED, "Unexpected native modal cancellation result")
        self.start(AMITSE+0x7910a, RETURN)
        require(self.reg("RAX") == 0 and self.prompts == [0x43] and self.calls == [(0, "probe", EFI_NOT_READY)],
                "Unexpected post-Esc dispatch")


def run(stock):
    setup, spf, browser = artifacts(stock)
    forms, rows = interactive_questions(stock, spf)
    _, _, row, _ = rows[0]
    display = PasswordReplay(setup, browser, spf, forms, row, True)
    display.real_escape()
    require(display.browser_prompts == {0x43: "Enter Current Password", 0x44: "Create New Password",
                                       0x45: "Confirm New Password"}, "Wrong browser language tokens")
    # On success the browser echoes the same value to CHANGED. '+' below means that pair, '-' only CHANGING.
    probed, absent, checked, submitted = "probe-", "probe+", "old+", "new+"
    current, new, confirm = 0x43, 0x44, 0x45
    scenarios = (
        ("first_set", False, ("new","new"), (new,confirm), (absent,submitted), False),
        ("first_cancel", False, ("esc",), (new,), (absent,absent), False),
        ("first_mismatch", False, ("new","other"), (new,confirm), (absent,absent), True),
        ("change", True, ("old","new","new"), (current,new,confirm), (probed,checked,submitted), False),
        ("wrong_current", True, ("other",), (current,), (probed,"other-"), True),
        ("cancel_current", True, ("esc",), (current,), (probed,), False),
        ("cancel_new", True, ("old","esc"), (current,new), (probed,checked,checked), False),
        ("cancel_confirm", True, ("old","new","esc"), (current,new,confirm), (probed,checked,checked), False),
        ("change_mismatch", True, ("old","new","other"), (current,new,confirm), (probed,checked,checked), True),
        ("same_password", True, ("old","old","old"), (current,new,confirm), (probed,checked,checked), False),
        ("reject_new", True, ("old","new","new"), (current,new,confirm), (probed,checked,"new-"), False),
    )
    records = {}
    for name, installed, entries, expected_prompts, pairs, alert in scenarios:
        m = PasswordReplay(setup, browser, spf, forms, row, installed, deny_new=(name == "reject_new"))
        m.run_inputs(entries)
        expected = []
        for pair in pairs:
            label = pair[:-1]
            status = 0
            if pair[-1] == "-":
                status = EFI_WRITE_PROTECTED if label == "new" else EFI_NOT_READY
            expected.append((0, label, status))
            if pair[-1] == "+":
                expected.append((1, label, 0))
        require(tuple(m.prompts) == expected_prompts and m.calls == expected and
                m.alerts == ([0x96998] if alert else []), f"Unexpected password flow in {name}")
        records[name] = {"native_prompt_tokens": [hex(p) for p in m.prompts],
                         "owner_calls": [[("CHANGING","CHANGED")[phase], label, hex(status)]
                                         for phase,label,status in m.calls],
                         "native_error_notification": bool(m.alerts)}
    return {"board":"A5710", "version":"0603", "stock_cap_sha256":digest(stock_cap(stock)),
            "browser_pe_sha256":digest(browser), "directory_sha256":digest(spf),
            "password_formset":str(FORMSET), "owner_ffs":str(OWNER_FILE), "owner_pe_sha256":OWNER_SHA,
            "interactive_questions":[{"form":hex(f),"question":hex(q),"title":t} for f,q,_,t in rows],
            "observed_menu_question":hex(QID), "value_type":"EFI_IFR_TYPE_STRING",
            "browser_strings":{hex(k):v for k,v in display.browser_prompts.items()},
            "interactive_native_modal":{"prompt_token":"0x43", "mask":"*", "escape_scancode":"0x17", "cancel_result":hex(EFI_UNSUPPORTED),
                                        "enter_result":"0x0", "owner_calls":["empty probe CHANGING"]},
            "scenarios":records, "owner_and_storage":"read-only test ConfigAccess, no persistent writes",
            "environment":"offline partial-browser replay with the stock PASSWORD control; no authenticated session",
            "input_boundary":"synthetic strings/cancel and error-box acknowledgement for scenarios; actual modal in interactive_native_modal",
            "child_dxe_executed":False, "screen_rendered":False, "hardware_tested":False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--report", type=Path, required=True, help="Output JSON report path")
    args = parser.parse_args()
    result = run(args.stock)
    args.report.write_bytes((json.dumps(result, ensure_ascii=False, indent=2)+"\n").encode())
    print(f"Verified the A5710 masked Esc path and {len(result['scenarios'])} stock interactive PASSWORD flows")

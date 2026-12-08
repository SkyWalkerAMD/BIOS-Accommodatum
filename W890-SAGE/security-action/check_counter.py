"""Exercise one A5710 ACTION control in RAM using the pinned factory Setup and AMITSE."""
import argparse
import json
from pathlib import Path
import struct
import sys
from uuid import UUID

from unicorn import UC_HOOK_CODE

BOARD = Path(__file__).resolve().parents[1]
OEM = BOARD / "oem-integration"
sys.path.insert(0, str(OEM))
from check_factory_session import AMITSE, CONFIG_ACCESS, EFI_GLOBAL, FIXTURE, FORMSET, METADATA, SET, SETUP
from check_factory_session import FactorySession, VAR_NAME, artifacts, digest, factory_owner, native_pages
from check_factory_session import UNSUPPORTED, require, security_questions, u16, u32
from check_security_dispatch import review_strings


PHASES = {0: "CHANGING", 1: "CHANGED"}
REVIEW_SHA = "3743623ea7cd4c9b7e5672af397451547d6dacdcb06b5eff1851187bdf32d1d6"


def read_review(setup, path):
    data = path.read_bytes()
    require(digest(data) == REVIEW_SHA and u32(data, 16) == len(data), "Wrong review package")
    forms = data[20:20 + int.from_bytes(data[20:23], "little")]
    formset = UUID(bytes_le=forms[6:22])
    require(formset != FORMSET and forms[3] == 2, "Expected the separate review FormSet")
    questions = security_questions(forms)
    q = questions[SET]
    require(q["opcode"] == 0x0c and q["flags"] == 4 and not q["suppressed_by_true"], "Wrong review ACTION")
    strings, labels = review_strings(setup, q["prompt"], questions[0x70f3]["prompt"])
    require(data[20 + len(forms):] == strings + bytes.fromhex("040000df"), "Review string bytes differ")
    pos = q["ifr_offset"]
    return forms[pos:pos + (forms[pos + 1] & 127)], labels["strings_read_back"]["zh-chs"]["STR_W890_SET"], str(formset)


class CounterReplay(FactorySession):
    """UEFI language and glyph metrics, a RAM text surface, and a host-only phase counter."""

    def get_variable(self, name, guid, attrs, size):
        if self.wide(name) == "PlatformLang" and self.guid(guid) == EFI_GLOBAL:
            self.variable_reads.append("PlatformLang")
            return self.sized(b"zh-chs\0", size, self.stack_arg(4))
        return super().get_variable(name, guid, attrs, size)

    def languages(self, this, hii, output, size):
        require(this == self.string and hii == self.hii, "Wrong HII language lookup")
        return self.sized(b"en-US;zh-chs\0", size, output)

    def get_string(self, this, language, hii, token):
        require(bytes(self.uc.mem_read(language, 7)).split(b"\0")[0] == b"zh-chs" and token == self.token,
                "Draw did not request the review title in Chinese")
        return super().get_string(this, language, hii, token)

    def glyph(self, this, char, font_info, output):
        require(this == self.font and font_info == 0, "Unexpected font request")
        glyph = self.alloc(16)
        self.uc.mem_write(glyph, struct.pack("<HH", 8 if char < 128 else 16, 16))
        self.put(output, glyph)
        return 0

    def prepare_control(self, spf, security, kind, ifr, title):
        # This one control lives outside the published 15-row Security page.
        row = bytearray(64)
        struct.pack_into("<H", row, 12, SET)
        struct.pack_into("<HHH", row, 20, kind, security["index"], 0xffff)
        struct.pack_into("<I", row, 28, 0x20)  # interactive, no condition expression
        self.obj, _, self.key_method, _ = self.factory_control(bytes(row), 0)
        address = self.alloc(len(ifr))
        self.uc.mem_write(address, ifr)
        self.put(self.obj + 32 + 40, address)
        self.mount_directory(spf)
        self.prepare_drawing(ifr, title)

    def mount_directory(self, spf):
        self.directory = self.alloc(len(spf))
        self.uc.mem_write(self.directory, spf)
        for site, opcode, value in (
                (0x4a3b4, "488b05", self.directory + u32(spf, 0x2c)), (0x4a3c1, "48031d", self.directory),
                (0x4a3e1, "48033d", self.directory + u32(spf, 0x30))):
            self.put(AMITSE + self.bp.relative(site, opcode), value)

    def prepare_drawing(self, ifr, title):
        self.uc.mem_write(self.obj + 0x60, struct.pack("<4H", 3, 2, 47, 1))
        self.draw_method = self.get(self.get(self.obj) + 24)
        self.event_buffer = self.alloc(64)
        self.uc.mem_write(self.event_buffer + 8, struct.pack("<H", 1))
        self.uc.mem_write(self.event_buffer + 12, struct.pack("<HH", 0, 13))
        self.token, self.title = u16(ifr, 2), title
        self.stock_titles[self.token] = title  # HII String service in the replay
        self.font = self.alloc(0x38)
        self.bind(self.font + 16, self.glyph)
        screen = FIXTURE + 0x400000
        self.uc.mem_map(screen, 0x400000)
        self.characters = screen + 0x3d0904
        # Supply the services a control normally obtains from its rendering environment.
        for site, opcode, value in (
                (0x7d33, "488b05", self.rt),
                (0x5e582, "488b05", self.boot), (0x7099, "488b05", self.rt),
                (0x4c707, "488b05", self.font), (0x6a728, "488b05", screen)):
            self.put(AMITSE + self.bp.relative(site, opcode), value)

    def observe_owner(self, callback):
        self.owner_phases, self.owner_returns, self.handler_phases = [], [], []
        self.count_at_return = []
        self.count = 0

        def on_callback(uc, address, size, context):
            require(self.reg("RCX") == self.protocols[self.driver, CONFIG_ACCESS] and
                    (self.reg("R8") & 0xffff) == SET and (self.reg("R9") & 0xff) == 0x0a, "Wrong callback owner or ACTION")
            self.owner_phases.append(PHASES[self.reg("RDX")])
            self.request_pointer = self.stack_arg(5)

        def on_return(uc, address, size, context):
            require(self.request_pointer and self.get(self.request_pointer) == 0, "Unexpected browser ActionRequest")
            self.owner_returns.append(hex(self.reg("RAX")))
            self.count_at_return.append(self.count)

        self.uc.hook_add(UC_HOOK_CODE, on_callback, begin=SETUP + callback, end=SETUP + callback)
        self.bp.instruction(0x3eb39, "ff5010")
        self.uc.hook_add(UC_HOOK_CODE, on_return, begin=AMITSE + 0x3eb3c, end=AMITSE + 0x3eb3c)

    def counter_callback(self, context, *_):
        data = bytes(self.uc.mem_read(context, 48))
        phase = self.get(context + 8)
        require(self.get(context) == self.protocols[self.driver, CONFIG_ACCESS] and u16(data, 16) == SET
                and data[18] == 0x0a and self.get(context + 40) == self.hii, "Wrong handler context")
        self.handler_phases.append(PHASES[phase])
        if phase == 0:
            self.count += 1
        return 0

    def register_fixture(self):
        before = self.nodes()
        require(SET not in before, "Question present before the test request")
        slot = self.alloc(8)
        self.bind(slot, self.counter_callback)
        # The replay calls the same image-local function confirmed by factory_owner.
        # Only the factory registrar writes registry nodes. Its caller for SET is the test.
        registrar = self.op.relative(0xf684, "e8")
        require(self.call(SETUP + registrar, SET, self.get(slot)) == 0 and
                self.nodes() == {**before, SET: self.get(slot)}, "Registration changed unrelated bindings")

    def draw(self):
        self.uc.mem_write(self.characters, bytes(4096))
        require(self.call(self.draw_method, self.obj) == 0, "Native ACTION draw failed")
        cells = "".join(ch if ord(ch) < 128 else ch + "\0" for ch in self.title).encode("utf-16-le")
        require(bytes(self.uc.mem_read(self.characters, 4096)).count(cells) == 1, "Chinese title missing after draw")

    def enter(self):
        require(self.call(self.key_method, self.obj, self.event_buffer) == 0, "Native Enter handling failed")

    def sample(self, name, operation):
        owner, handler, count = len(self.owner_phases), len(self.handler_phases), self.count
        operation()
        require(len(self.owner_phases) == len(self.owner_returns), "Missing ConfigAccess callback return")
        return {"event": name, "setup_phases": self.owner_phases[owner:], "setup_returns": self.owner_returns[owner:],
                "registered_phases": self.handler_phases[handler:],
                "counter_at_phase_return": self.count_at_return[owner:],
                "counter_before": count, "counter_after": self.count}


def run(stock, review):
    setup, spf, browser = artifacts(stock)
    ifr, title, review_owner = read_review(setup, review)
    interface, callback, owner = factory_owner(setup)
    m = CounterReplay(setup, browser)
    m.publish(interface, callback)
    counts = m.populate()
    security, = [page for page in native_pages(spf) if page["form"] == 0x271d]
    rows = {u16(spf, pos + 12): pos for pos in security["controls"] if u16(spf, pos + 12)}
    require(SET not in security_questions(m.stock_forms) and len(security["controls"]) == 15 and
            set(rows) == {0x17, 0x18, 0x271e, 0x271f}, "Unexpected stock Security inventory")
    kind = u16(spf, rows[0x271e] + 20)
    require(kind == 27, "Wrong stock ACTION control type")
    m.prepare_control(spf, security, kind, ifr, title)
    m.observe_owner(callback)
    events = [m.sample("Enter before test registration", m.enter)]
    m.register_fixture()
    events.extend([m.sample("initial draw", m.draw), m.sample("one Enter", m.enter),
                   m.sample("ordinary redraw", m.draw), m.sample("second ordinary redraw", m.draw)])
    initial, first_draw, press, redraw, repeat = events
    require(initial["setup_phases"] == ["CHANGING", "CHANGED"] and initial["setup_returns"] == [hex(UNSUPPORTED)] * 2
            and not initial["registered_phases"] and initial["counter_at_phase_return"] == [0, 0],
            "An unregistered selection reached the counter")
    require(press["setup_phases"] == press["registered_phases"] == ["CHANGING", "CHANGED"] and
            press["setup_returns"] == ["0x0", "0x0"] and press["counter_before"] == 0 and
            press["counter_at_phase_return"] == [1, 1] and press["counter_after"] == 1,
            "One Enter did not act exactly once")
    for event, expected in ((first_draw, 0), (redraw, 1), (repeat, 1)):
        require(not event["setup_phases"] and not event["registered_phases"] and
                event["counter_before"] == event["counter_after"] == expected, "A draw dispatched the ACTION")
    require(VAR_NAME not in m.variable_reads and "unexpected_write" not in m.requests, "Credential service called")
    require(bytes(m.uc.mem_read(m.package_address, len(m.package_bytes))) == m.package_bytes and
            bytes(m.uc.mem_read(m.directory, len(spf))) == spf, "Published HII or the stock page directory changed")
    return {"board": "ASUS Pro WS W890-SAGE", "project": "A5710", "version": "0603",
            "stock_cap_sha256": METADATA["firmware"]["cap_sha256"], "compiled_question_rows": owner["compiled_entries"],
            "setup_sha256": digest(setup), "amitse_sha256": digest(browser), "amitse_setup_data_sha256": digest(spf),
            "stock_formset": str(FORMSET), "stock_security": "0x271d", "stock_security_controls": len(security["controls"]),
            "question": hex(SET), "question_in_stock_menu": False, "startup_registry_counts": counts,
            "new_question_registered_at_stock_startup": False, "registration_initiator": "host test",
            "registry_after_test_request": len(m.nodes()), "registrar_and_dispatcher": "original A5710 Setup",
            "selection": "one fixture Enter delivered to the original AMITSE ACTION key method per selection",
            "review_formset": review_owner, "review_package_sha256": REVIEW_SHA, "chinese_title_read_from_draw_buffer": title,
            "draw": "original AMITSE method for a standalone test control, review strings and RAM text cells",
            "events": events, "credential_reads": 0, "set_variable_calls": 0, "authenticated_asus_session": False,
            "whole_native_page_rendered": False, "board_integration_built": False, "flashback_candidate": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, required=True)
    parser.add_argument("--review-package", type=Path, default=OEM / "W890-SAGE-0603-Security-review.hii")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.stock, args.review_package)
    args.report.write_bytes((json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode())
    print("A5710 factory ACTION: one Enter counted once, two redraws retained one; registration initiated by test.")

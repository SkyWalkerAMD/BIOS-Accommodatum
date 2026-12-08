"""Exercise native publication, lookup, frame focus and Enter using the rebuilt menu pair."""
import argparse
import json
from pathlib import Path
import struct
import sys

from unicorn import UC_HOOK_CODE

from verify_menu import directory, language_table, packages, verify

BOARD = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BOARD / "security-action"))
from check_counter import AMITSE, SET, UNSUPPORTED, VAR_NAME, CounterReplay, artifacts, digest, factory_owner, require
from check_factory_session import PACKAGE_LIST


class PageReplay(CounterReplay):
    def focus_question(self, spf):
        self.mount_directory(spf)
        _, pages = directory(spf)
        index, = [i for i, p in enumerate(pages) if p[:2] == (1, 0x271d)]
        _, _, page, rows = pages[index]
        self.put(self.directory + page, self.hii)
        form_base = self.package_address + 20
        # Provide loader-resolved handles and pointers in the RAM directory.
        # Both indices and all descriptors come from the read-back SPF.
        for row in rows:
            at, delta = struct.unpack_from("<Qq", spf, row+40)
            dest = self.directory + row
            self.put(dest, self.hii)
            self.put(dest+40, form_base + at)
            self.put(dest+48, form_base + at + delta if delta else 0)
        visited = []
        self.bp.instruction(0x34f32, "664183781409")
        def on_row(*_):
            visited.append(self.reg("R8") - self.directory)

        hook = self.uc.hook_add(UC_HOOK_CODE, on_row, begin=AMITSE+0x34f32, end=AMITSE+0x34f32)
        slot = self.alloc(8)
        self.put(slot, 0xffffffff)
        require(self.call(AMITSE+0x34ed4, index, SET, slot) == 0, "AMITSE could not locate the menu question")
        self.uc.hook_del(hook)
        ordinal = self.get(slot)
        require(visited == rows and ordinal == len(rows)-1, "AMITSE lookup did not consume the published row list")
        array = self.alloc(8 * len(rows))
        self.frame_object = self.alloc(0x100)
        self.uc.mem_write(self.frame_object+0x3c, struct.pack("<IIIQ", len(rows), 0, 0xffffffff, array))
        for i, row in enumerate(rows):
            obj, _, key, _ = self.factory_control(spf, row)
            raw = bytes(self.uc.mem_read(self.directory+row, 64))
            self.uc.mem_write(obj+32, raw)
            self.put(array+8*i, obj)
            if i == ordinal:
                self.obj, self.key_method = obj, key
        require(self.get(self.obj+32+40) == form_base + int.from_bytes(spf[rows[ordinal]+40:rows[ordinal]+48], "little"),
                "Selected frame control references the wrong IFR")
        ifr = bytes(self.uc.mem_read(self.get(self.obj+32+40), 15))
        tables = dict(language_table(pkg) for pkg in packages(self.package_bytes)[1:-1])
        title = tables["zh-chs"][struct.unpack_from("<H", ifr, 2)[0]]
        self.prepare_drawing(ifr, title)
        # The frame validates the target, invokes its focus method, clears focus
        # from the other 15 controls and writes its own selected index.
        require(self.call(AMITSE+0x233a0, self.frame_object, ordinal) & 255 == 1 and
                self.get(self.frame_object+0x44) & 0xffffffff == ordinal and self.uc.mem_read(self.obj+0x6a, 1)[0] == 1,
                "Native frame refused the new control")
        self.frame_key = self.get(AMITSE+0x96468)
        require(self.frame_key == AMITSE+0x22540 and self.key_method == AMITSE+0x6a7fc, "Unexpected key handler")
        self.key_calls = 0
        def on_key(*_):
            require(self.reg("RCX") == self.obj and self.reg("RDX") == self.event_buffer,
                    "Frame delivered the key to the wrong control")
            self.key_calls += 1
        self.uc.hook_add(UC_HOOK_CODE, on_key, begin=self.key_method, end=self.key_method)
        return {"page": index, "directory_rows_visited": len(visited), "focused_zero_based_index": ordinal,
                "control_type": 27, "native_focus_succeeded": True, "chinese_title_from_pe": title}

    def press_enter(self):
        before = self.key_calls
        require(self.call(self.frame_key, self.frame_object, self.event_buffer) == 0 and self.key_calls == before + 1,
                "One frame Enter did not reach the focused control exactly once")


def run(stock, hii, spf, image):
    evidence = verify(stock, hii, spf, image)
    setup, _, browser = artifacts(stock)
    interface, callback, registry = factory_owner(image)
    m = PageReplay(setup, browser, menu_image=image)
    require(m.package_bytes == hii and m.protocols[m.image, PACKAGE_LIST] == m.package_address,
            "Loaded image does not expose the built resource")
    m.publish(interface, callback)
    require(m.requests.count("new_package") == 1 and bytes(m.uc.mem_read(m.package_address, len(hii))) == hii,
            "Setup did not publish the built package once")
    counts = m.populate()
    m.observe_owner(callback)
    focus = m.focus_question(spf)
    cold_draw = m.sample("initial draw after factory initialization", m.draw)
    unregistered = m.sample("Enter after factory initialization", m.press_enter)
    require(not cold_draw["setup_phases"] and cold_draw["counter_after"] == 0 and
            unregistered["setup_phases"] == ["CHANGING", "CHANGED"] and
            unregistered["setup_returns"] == [hex(UNSUPPORTED)]*2 and not unregistered["registered_phases"],
            "Unexpected result from the factory registry")
    m.register_fixture()
    comparison = [m.sample("initial draw after test registration", m.draw),
                  m.sample("one Enter", m.press_enter), m.sample("ordinary redraw", m.draw),
                  m.sample("second ordinary redraw", m.draw)]
    pressed = comparison[1]
    require(pressed["registered_phases"] == pressed["setup_phases"] == ["CHANGING", "CHANGED"] and
            pressed["counter_at_phase_return"] == [1, 1] and pressed["setup_returns"] == ["0x0", "0x0"],
            "Each Enter must be counted only during CHANGING")
    require([e["counter_after"] for e in comparison] == [0, 1, 1, 1] and
            all(not comparison[i]["setup_phases"] for i in (0, 2, 3)) and m.key_calls == 2 and
            VAR_NAME not in m.variable_reads and "unexpected_write" not in m.requests, "Unexpected redraw or write")
    return {"project": "A5710", "bios": "0603", "outputs": evidence["outputs"],
            "publisher": "resource-only A5710 Setup PE, InstallMultipleProtocolInterfaces and NewPackageList",
            "published_resource_sha256": digest(m.package_bytes), "config_access_and_hii_have_same_driver": True,
            "selection": focus, "input": "synthetic Enter to original AMITSE frame; original frame routes to focused ACTION",
            "setup_callback_rva": hex(callback), "compiled_registry_entries": registry["compiled_entries"],
            "post_publication_registrar_counts": counts, "startup_registered_0x70f2": False,
            "factory_registration_only": [cold_draw, unregistered],
            "counter_registration_initiator": "host test after factory registration",
            "after_explicit_test_registration": comparison, "credential_reads": 0, "credential_writes": 0,
            "test_services": ["EFI protocols, loader handle and pointer resolution", "preallocated controls and frame",
                              "RAM glyph/screen and keyboard event", "test registration and counter in positive control"],
            "asus_login_session_executed": False, "complete_browser_booted": False, "flashback_candidate": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("stock", "hii", "spf", "image", "report"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    report = run(args.stock, args.hii.read_bytes(), args.spf.read_bytes(), args.image.read_bytes())
    args.report.write_bytes((json.dumps(report, indent=2, ensure_ascii=False) + "\n").encode())
    print("A5710 Setup published HII. AMITSE located, focused and selected its new row. Startup handler absent.")

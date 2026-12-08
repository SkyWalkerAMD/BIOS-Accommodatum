"""Run the A5710 ASUS page layout, stock REF, left/right scan codes and page-change callbacks."""
import argparse
import json
from pathlib import Path
import struct

from unicorn import UC_HOOK_CODE

from replay_subpage import AMITSE, DEFAULT_INPUT, Navigation, VAR_NAME, artifacts, u16
from verify_baseline import digest, require, stock_cap


class StockNavigation(Navigation):
    def install_interface(self, slot, protocol, kind, interface):
        require(kind == 0, "Unsupported EFI interface type")
        if not self.get(slot):
            self.put(slot, self.alloc(8))
        key = self.get(slot), self.guid(protocol)
        require(key not in self.protocols, "EFI protocol already installed")
        self.protocols[key] = interface
        return 0

    def uninstall_interface(self, handle, protocol, interface, unused):
        key = handle, self.guid(protocol)
        require(self.protocols.pop(key) == interface, "Unexpected EFI protocol removal")
        return 0

    def prepare_layout(self):
        self.load_pages()
        self.bind(self.boot + 0x80, self.install_interface)
        self.bind(self.boot + 0x90, self.uninstall_interface)
        self.put(AMITSE + self.bp.relative(0x7d33, "488b05"), self.rt)
        registered = struct.unpack("<5Q", self.bp.read(0xac280, 40))
        require(registered == (0xffff0022, 0x10a0c, 0x4fc8c, 0x86b5c, 0x867a8),
                "Unexpected ASUS page layout registration")
        self.layout_calls = []
        for rva in registered[1:]:
            self.uc.hook_add(UC_HOOK_CODE,
                             lambda uc, addr, size, user: self.layout_calls.append(hex(addr - AMITSE)),
                             begin=AMITSE+rva, end=AMITSE+rva)
        before = len(self.variable_reads)
        self.call(AMITSE + registered[1])
        require(self.layout_calls == list(map(hex, registered[1:]))
                and self.variable_reads[before:] == ["BootFlow"], "Original layout initialization did not complete")
        # The page objects in the fixture receive the descriptors as prepared by the original layout callback.
        for index, (_, _, page, _) in enumerate(self.pages):
            view = self.get(self.views + 8*index)
            if view:
                self.uc.mem_write(view + 32, bytes(self.uc.mem_read(self.directory + page, 28)))
        self.tab_lists = {}
        self.page_trace = []
        self.track_calls()

    def track_calls(self):
        def observe(uc, addr, size, user):
            rva = addr - AMITSE
            item = {"rva": hex(rva)}
            if rva == 0x6c78e:
                item["decoded_key"] = self.reg("RAX")
            elif rva == 0x6c6d4:
                item["tab_ordinal"] = self.reg("RDX") & 0xffff
            elif rva == 0x10b40:
                item.update(source_formset=str(self.guid(self.reg("RCX"))),
                            source_form=hex(self.word(self.reg("RDX"))),
                            target_formset=str(self.guid(self.reg("R8"))),
                            target_form=hex(self.word(self.reg("R9"))))
            elif rva == 0x240a6:
                item["status"] = hex(self.reg("RAX"))
            self.page_trace.append(item)
        for rva in (0x23f08, 0x22d2c, 0x6c718, 0x6c78e, 0x6c6d4, 0x22e64,
                    0x10b40, 0x1de60, 0x240a6, 0x240c0):
            self.uc.hook_add(UC_HOOK_CODE, observe, begin=AMITSE+rva, end=AMITSE+rva)

    def word(self, address):
        return u16(bytes(self.uc.mem_read(address, 2)), 0)

    def mount_tab_frame(self):
        index = self.selected()["index"]
        if index in self.tab_lists:
            return
        _, _, page, rows = self.pages[index]
        # The outer GUI is not running. Supply only its generic frame and current-page descriptor.
        # FrameAddControl owns allocation, registration, initialization and selection of its tab options.
        descriptor, frame = self.alloc(64), self.alloc(0x100)
        self.put(descriptor, self.get(self.directory + page))
        self.uc.mem_write(descriptor + 20, struct.pack("<HH", 14, index))
        self.uc.mem_write(descriptor + 28, struct.pack("<I", 1))
        self.put(descriptor + 40, self.get(self.directory + rows[0] + 40))
        template = self.get(AMITSE + self.bp.relative(0x240cf, "488b0d"))
        tab_slot, = [i for i in range(6) if self.dword(template + i*24) == 1]
        self.uc.mem_write(frame + 32, bytes(self.uc.mem_read(template + tab_slot*24, 24)))
        self.uc.mem_write(frame + 0x44, struct.pack("<I", 0xffffffff))
        require(self.call(AMITSE + 0x227c4, frame, descriptor) == 0 and
                self.dword(frame + 0x3c) == 1, "Original frame failed to add its menu")
        obj = self.get(self.get(frame + 0x48))
        require(self.get(obj+8) == AMITSE + 0x22e64 and self.get(obj+16) == frame and
                self.get(self.get(obj) + 32) == AMITSE + 0x6c718, "Unexpected menu registration or owner")
        require((self.call(AMITSE + 0x233a0, frame, 0) & 255) == 1 and self.dword(frame + 0x44) == 0,
                "Original frame failed to focus the menu")
        n, ordinal, disabled = struct.unpack("<HHB", self.uc.mem_read(obj + 0x72, 5))
        entries = self.get(obj + 0x80)
        page_ids = [self.word(entries + 16*i + 8) for i in range(n)]
        require(not disabled and n == 7 and page_ids[ordinal] == index and
                all(self.get(entries + 16*i) == self.hii for i in range(n)), "Incorrect native tab layout")
        self.tab_lists[index] = [hex(self.pages[j][1]) for j in page_ids]
        view = self.get(self.views + 8*index)
        self.put(self.get(view+0x50) + 8*tab_slot, frame)
        self.uc.mem_write(view+0x4c, struct.pack("<I", 2))

    def transition(self, key, target, *, question=None, scan=0, tab=False):
        source = self.selected()
        if tab:
            self.mount_tab_frame()
        if question is not None:
            self.focus(question)
        self.page_trace.clear()
        first = len(self.variable_reads)
        require(self.key(scan, 13 if question is not None else 0) == 0, f"Unconsumed {key}")
        selected = self.selected()
        require(selected["form"] == hex(target) and source["index"] != selected["index"],
                f"Unexpected page after {key}")
        rvas = [e["rva"] for e in self.page_trace]
        expected = [0x23f08]
        if tab:
            expected += [0x6c718, 0x6c78e, 0x6c6d4, 0x22e64]
        elif question is not None:
            expected.append(0x22d2c)
        expected += [0x10b40, 0x1de60, 0x240a6]
        require(rvas == list(map(hex, expected)), f"Unexpected native trace after {key}: {rvas}")
        guard = next(e for e in self.page_trace if e["rva"] == "0x10b40")
        require(guard["source_form"] == source["form"] and guard["target_form"] == selected["form"]
                and guard["source_formset"] == source["formset"] and guard["target_formset"] == selected["formset"]
                and self.page_trace[-1]["status"] == "0x0", "Unexpected stock page-change decision")
        reads = self.variable_reads[first:]
        require(VAR_NAME not in reads, "Stock browser read the independent credential")
        return {"key": key, "scan": hex(scan), "source": source["form"], "destination": selected["form"],
                "selected_page_index": selected["index"], "hii": selected["hii"],
                "runtime_variable_reads": reads, "native_calls": list(self.page_trace)}


def replay(m):
    m.prepare_layout()
    ordinary = m.transition("Enter on root question 0x0003", 0x2713, question=3)
    back = m.transition("Esc", 0x2710, scan=0x17)
    main = m.transition("Enter on root question 0x0002", 0x2712, question=2)
    direction_keys = (("Right", 3, 0x2713), ("Right", 3, 0x2714), ("Left", 4, 0x2713),
                      ("Left", 4, 0x2712), ("Right", 3, 0x2713))
    arrows = [m.transition(key, target, scan=scan, tab=True) for key, scan, target in direction_keys]
    tab_forms = next(iter(m.tab_lists.values()))
    require(tab_forms[:3] == ["0x2712", "0x2713", "0x2714"] and
            all(v == tab_forms for v in m.tab_lists.values()), "Different per-page top-level tabs")
    return {"original_layout": {"selector": "0xffff0022", "executed": m.layout_calls,
                                "input": "BootFlow absent", "menu_initializer": "0x6aac8",
                                "frame_add_control": "0x227c4", "tab_forms": tab_forms},
            "ordinary": [ordinary, back, main], "arrows": arrows,
            "firmware_credential_reads_during_navigation": 0, "host_target_assignments_for_keys": 0,
            "host_authorization_decisions": 0,
            "execution_scope": "Original A5710 ASUS Setup package publisher, AMITSE layout phase, tab factory, "
                               "keyboard decoder, selection, veto dispatcher, selected page and page history.",
            "fixture": "Standard EFI services, absence of BootFlow, live SPF bindings, page/frame allocations, "
                       "root history, current-page metadata and first-control IFR as the tab frame descriptor's "
                       "non-null IFR input. Host supplies EFI scan codes. The stock layout and menu build all tab destinations.",
            "coverage": "Stock grants every observed transition, including leaving and re-entering. "
                        "No independent password check or re-lock has been integrated in the browser.",
            "physical_board": False}


def run(stock, review=None, zig=None, work=None):
    require((zig is not None) == (work is not None) and (zig is None or review is not None),
            "The enrolled-record control requires --review, --legacy-zig and --work")
    original = stock_cap(stock)
    setup, spf, browser = artifacts(stock)
    result = replay(StockNavigation(setup, browser, spf))
    result.update(board="ASUS Pro WS W890-SAGE (A5710)", version="0603", stock_cap_sha256=digest(original),
                  components_sha256={"Setup": digest(setup), "AMITSE": digest(browser), "AMITSESetupData": digest(spf)})
    if review is not None:
        from read_capsule import AMITSE as BROWSER_FFS
        from read_capsule import CONTAINER, DRIVER, OUTER, PAGES, SETUP, VOLUME_END, expand_guided, one, read_sections, walk
        final = review.read_bytes()
        require(len(final) == len(original) and final[:OUTER] == original[:OUTER]
                and final[VOLUME_END:] == original[VOLUME_END:], "Unexpected physical A5710 0603 capsule")
        outer_files, _ = walk(final[OUTER:VOLUME_END])
        inner_files, _ = walk(expand_guided(one(outer_files, CONTAINER).data[24:])[16:])
        final_setup = read_sections(one(inner_files, SETUP).data, False)[0x10]
        page_section = read_sections(one(inner_files, PAGES).data, True)[0x18]
        final_browser = read_sections(one(inner_files, BROWSER_FFS).data, True)[0x10]
        child = read_sections(one(outer_files, DRIVER).data, False)[0x10]
        require(page_section[:16] == PAGES.bytes_le and browser == final_browser,
                "Unexpected final AMITSE or page directory owner")
        machine = StockNavigation(setup, final_browser, page_section[16:], image=final_setup)
        machine.publish_child(child)
        reread = replay(machine)
        for name in ("original_layout", "ordinary", "arrows"):
            require(reread[name] == result[name], f"Final capsule differs on {name}")
        result["review_readback"] = {
            "file": review.name, "sha256": digest(final), "Setup": digest(final_setup),
            "AMITSESetupData": digest(page_section[16:]), "AMITSE": digest(final_browser),
            "child_dxe": digest(child), "child_initialized_before_keys": True,
            "all_navigation_traces_equal_stock": True, "credential_reads_during_navigation": 0}
        if zig is not None:
            from check_status import CAPTIONS, FORMSET, OLD_LIB, PARENT_TOKEN, StatusReplay, legacy_records
            work.mkdir(parents=True, exist_ok=True)
            enabled, _ = legacy_records(zig.resolve(), work.resolve())
            enrolled = StockNavigation(setup, final_browser, page_section[16:], image=final_setup)
            enrolled.storage = enabled
            enrolled.publish_child(child)
            initial_reads = enrolled.variable_reads.count(VAR_NAME)
            labels = StatusReplay.query(enrolled, FORMSET, PARENT_TOKEN)
            require(initial_reads > 0 and tuple(labels.values()) == CAPTIONS["set"],
                    "The released DXE did not recognize the earlier credential")
            with_password = replay(enrolled)
            for name in ("original_layout", "ordinary", "arrows"):
                require(with_password[name] == result[name], f"Enrolled fixture differs on {name}")
            require(enrolled.storage == enabled and len(enabled) == 128, "Traversal modified the enrolled record")
            result["review_readback"]["existing_password"] = {
                "record_source": "Earlier A5710 OEM library, new random test password; generation 1",
                "legacy_library_sha256": OLD_LIB, "record_bytes": len(enabled),
                "dxe_credential_reads_during_initialization": initial_reads, "original_security_captions": labels,
                "all_navigation_traces_equal_empty_stock": True, "credential_reads_during_navigation": 0,
                "record_unchanged": True}
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--review", type=Path, help="Also extract and execute the complete A5710 subpage review CAP")
    parser.add_argument("--legacy-zig", type=Path, help="Use Zig to link the earlier library and enroll a test password")
    parser.add_argument("--work", type=Path, help="Private build scratch for the earlier library")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    result = run(args.stock, args.review, args.legacy_zig, args.work)
    args.report.write_bytes((json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode())
    print("A5710 stock REF, both raw arrow keys, exit and re-entry replayed")

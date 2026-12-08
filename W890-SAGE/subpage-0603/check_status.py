"""Read Security and child status strings after executing the A5710 diagnostic DXE."""
import argparse
import json
from pathlib import Path
import secrets
import sys
from uuid import UUID

from build_subpage import BOARD, CHILD, DEFAULT_INPUT, DRIVER, EFI, FORM, LINK, PE, PROBE, SECURITY, SPF
from build_subpage import artifacts, compiler_environment, tool, u16
from replay_subpage import CHILD_BASE, CONFIG_ACCESS, DEVICE_PATH, FORMSET, SETUP, VAR_NAME, Navigation, parts
from check_factory_session import LOADED_DEVICE_PATH
from verify_baseline import digest, require, stock_cap
from verify_menu import directory

sys.path.insert(0, str(BOARD / "password"))
from test_core import DEVICE_ERROR, MISSING, OK, Session, VariableService, check_record, load


PARENT_TOKEN = 0x13a8
CHILD_TOKEN = 2
OLD_LIB = "9ebb29366ffc863ffb90332206f9222469d3555cc905bdfe8c157fa410f87204"
LANGUAGES = ("en-US", "zh-chs")
PARENT_LANGUAGES = ("en-US", "fr-FR", "zh-cht", "zh-chs", "ja-JP", "de-DE", "es-ES", "ru-RU", "ko-KR")
END_NODE = bytes.fromhex("7fff0400")
# Synthetic loaded image FV plus the actual public Setup FFS name.
PREFIX = (bytes.fromhex("04071400") + UUID("3e460244-a9e9-4aaf-bcee-b60799b7c30a").bytes_le
          + bytes.fromhex("04061400") + UUID("899407d7-99fe-43d8-9a21-79ec328cac21").bytes_le)
SETUP_NODE = bytes.fromhex("04031400") + FORMSET.bytes_le
CAPTIONS = {
    "unset": ("Ai Tweaker password [Not set]", "Ai Tweaker 密码 [未设置]"),
    "set": ("Ai Tweaker password [Set]", "Ai Tweaker 密码 [已设置]"),
    "unavailable": ("Ai Tweaker password [Status unavailable]", "Ai Tweaker 密码 [状态不可用]"),
}


def legacy_records(zig, work):
    library = BOARD / "oem-integration" / "W890-SAGE-0603-AiTweaker-OEM.lib"
    require(digest(library.read_bytes()) == OLD_LIB, "Wrong pre-upgrade credential library")
    env = compiler_environment(zig, work)
    exports = ("w890_store_init", "ap_session_begin", "ap_session_end", "ap_can_enter",
               "ap_unlock", "ap_set_password", "ap_clear_password")
    dll = work / "legacy-status-fixtures.dll"
    tool(zig, "lld-link", ["/dll", "/noentry", "/nodefaultlib", "/machine:x64", "/timestamp:0",
                           "/out:" + str(dll), *("/export:" + name for name in exports), library], work, env)
    lib = load(dll)
    service = VariableService()
    secret = secrets.token_hex(8).encode("ascii")
    previous = Session(lib, service, MISSING)
    require(previous.set(b"", secret) == OK, "Legacy enrollment failed")
    previous.end()
    enabled = service.record
    check_record(enabled, secret, 1)
    reopened = Session(lib, service, OK)
    require(reopened.clear(secret) == OK, "Legacy authenticated clear failed")
    reopened.end()
    check_record(service.record, None, 2)
    return enabled, service.record


class StatusReplay(Navigation):
    def __init__(self, setup, browser, spf, menu, late=False, prefix=b""):
        self.delay_publication = late
        self.prefix = prefix
        self.deferred = None
        self.event_details = {}
        self.pending_event = None
        self.signals = []
        self.writes = []
        self.notices = {}
        self.language_requests = set()
        super().__init__(setup, browser, spf, menu)

    def publish(self, interface, callback):
        if self.delay_publication:
            self.deferred = (interface, callback)
        else:
            self.setup_access = SETUP + interface
            if self.prefix:
                path = self.alloc(len(self.prefix) + 4)
                self.uc.mem_write(path, self.prefix + END_NODE)
                self.protocols[self.image, LOADED_DEVICE_PATH] = path
            super().publish(interface, callback)
            produced = self.protocols[self.driver, DEVICE_PATH]
            expected = self.prefix + SETUP_NODE + END_NODE
            require(bytes(self.uc.mem_read(produced, len(expected))) == expected,
                    "Original Setup did not append its media vendor node to the loaded image path")

    def install(self, output, first, path, second):
        if self.prefix and self.stack_arg(4) == getattr(self, "setup_access", None):
            require(self.get(output) == 0 and self.guid(first) == DEVICE_PATH and self.guid(second) == CONFIG_ACCESS
                    and self.stack_arg(5) == 0, "Unexpected Setup protocol installation")
            self.put(output, self.driver)
            self.protocols[self.driver, DEVICE_PATH] = path
            self.protocols[self.driver, CONFIG_ACCESS] = self.stack_arg(4)
            return 0
        return super().install(output, first, path, second)

    def languages(self, this, handle, output, size):
        require(this == self.string and handle in self.packages, "GetLanguages on missing handle")
        record, = (record for record in self.records.values() if record[0] == handle)
        languages = [p[46:p.index(0, 46)].decode("ascii") for _, p in parts(record[3]) if p[3] == 4]
        expected = (*PARENT_LANGUAGES, "x-UEFI-AMI") if record[4] == "Setup" else LANGUAGES
        require(tuple(languages) == expected, "Language inventory differs from the published package")
        self.language_requests.add(handle)
        return self.sized((";".join(languages) + "\0").encode("ascii"), size, output)

    def subscribe(self, this, kind, guid, callback):
        cause = self.stack_arg(4)
        require(this == self.db and kind & 255 == 2 and not guid and cause in (1, 8)
                and cause not in self.notices, "Expected separate NEW_PACK and ADD_PACK registrations")
        self.notices[cause] = callback
        self.put(self.stack_arg(5), self.alloc(8))
        return 0

    def event(self, kind, tpl, callback, ctx):
        result = super().event(kind, tpl, callback, ctx)
        self.event_details[self.get(self.stack_arg(4))] = (kind, tpl)
        return result

    def signal(self, event, *args):
        self.signals.append(event)
        return super().signal(event, *args)

    def set_string(self, this, hii, token, language):
        result = super().set_string(this, hii, token, language)
        lang = bytes(self.uc.mem_read(language, 12)).split(b"\0", 1)[0].decode()
        self.writes.append((hii, lang, token & 0xffff))
        return result

    def query(self, formset, token, languages=LANGUAGES):
        handle = self.records[formset][0]
        lang, output, size = self.alloc(16), self.alloc(192), self.alloc(8)
        result = {}
        for language in languages:
            self.uc.mem_write(lang, language.encode("ascii") + b"\0")
            self.put(size, 192)
            require(self.call(self.get(self.string + 8), self.string, lang, handle, token, output, size, 0) == 0,
                    "HII GetString failed for a published caption")
            result[language] = self.wide(output)
        return result

    def check_refresh(self, state, owners, since=0):
        labels = {}
        writes = []
        for owner, token, title in owners:
            languages = PARENT_LANGUAGES if owner == FORMSET else LANGUAGES
            actual = self.query(owner, token, languages)
            expected = {lang: CAPTIONS[state][1 if lang == "zh-chs" else 0] for lang in languages}
            require(actual == expected, f"{title} captions {actual!r}, expected {expected!r}")
            labels[title] = {lang: actual[lang] for lang in LANGUAGES}
            writes.extend((self.records[owner][0], lang, token) for lang in languages)
        require(sorted(self.writes[since:]) == sorted(writes), "Unexpected HII SetString calls")
        return labels

    def deliver_package_notice(self, formset, cause):
        handle, _, forms_address, _, _ = self.records[formset]
        callback = self.notices[cause]
        require(self.call(callback, 2, 0, forms_address, handle, cause) == 0, "Forms package notify failed")


OWNERS = ((FORMSET, PARENT_TOKEN, "Security"), (CHILD, CHILD_TOKEN, "child"))


def check_menu_bindings(machine, spf):
    _, pages = directory(spf)
    _, _, _, rows = next(page for page in pages if page[:2] == (1, SECURITY))
    refs = [row for row in rows if u16(spf, row + 12) == LINK]
    require(len(refs) == 1 and u16(spf, refs[0] + 60) == PARENT_TOKEN, "Wrong Security directory prompt")
    for formset, wanted, token in ((FORMSET, SECURITY, PARENT_TOKEN), (CHILD, FORM, CHILD_TOKEN)):
        _, _, _, package, _ = machine.records[formset]
        forms, = [body for _, body in parts(package) if body[3] == 2]
        form = None
        indices = []
        pos = 4
        while pos < len(forms):
            opcode, size = forms[pos], forms[pos + 1] & 127
            require(2 <= size <= len(forms) - pos, "Bad published IFR opcode extent")
            if opcode == 1:
                form = u16(forms, pos + 2)
                if formset == CHILD and form == wanted:
                    indices.append(u16(forms, pos + 4))
            if (formset == FORMSET and form == wanted and opcode == 0x0f and size == 33
                    and u16(forms, pos + 6) == LINK and u16(forms, pos + 13) == FORM
                    and forms[pos + 17:pos + 33] == CHILD.bytes_le):
                indices.append(u16(forms, pos + 2))
            pos += size
        require(indices == [token], "IFR title does not reference the expected string")


def exercise(setup, browser, menu, spf, image, enabled, cleared, initial_reads):
    damaged = enabled[:-1] + bytes([enabled[-1] ^ 1])
    cases = (
        ("missing_variable", None, "unset"), ("legacy_enrolled", enabled, "set"),
        ("authenticated_clear_record", cleared, "unset"), ("variable_device_error", DEVICE_ERROR, "unavailable"),
        ("truncated_record", enabled[:-1], "unavailable"), ("damaged_integrity_digest", damaged, "unavailable"),
    )
    results = {}
    for case, value, state in cases:
        machine = StatusReplay(setup, browser, spf, menu)
        machine.storage = value
        machine.publish_child(image)
        require(machine.records[CHILD][4] == str(DRIVER) and machine.records[FORMSET][4] == "Setup",
                "Unexpected publisher")
        require(machine.variable_reads.count(VAR_NAME) == initial_reads and machine.storage == value,
                "Unexpected variable access during initialization")
        labels = machine.check_refresh(state, OWNERS)
        require(machine.records[FORMSET][0] in machine.language_requests, "DXE did not enumerate Setup languages")
        results[case] = {"state": state, "labels_read_back": labels, "credential_reads": initial_reads,
                         "credential_writes": 0}
        if case == "legacy_enrolled":
            require(len(machine.storage) == 128 and machine.storage == enabled, "Legacy record changed")
            results[case]["same_128_bytes_after_refresh"] = True
        if case == "missing_variable":
            check_menu_bindings(machine, spf)

    machine = StatusReplay(setup, browser, spf, menu, late=True, prefix=PREFIX)
    machine.storage = enabled
    machine.publish_child(image)
    require(FORMSET not in machine.records, "Setup was published before the late test")
    machine.check_refresh("set", OWNERS[1:])
    require(set(machine.notices) == {1, 8}, "Expected both forms package notifications")
    machine.deliver_package_notice(CHILD, 1)
    machine.deliver_package_notice(CHILD, 8)
    require(not machine.signals, "Child notification signalled a Setup refresh")
    machine.delay_publication = False
    machine.publish(*machine.deferred)
    require(machine.query(FORMSET, PARENT_TOKEN) == dict(zip(LANGUAGES, ("Ai Tweaker password", "Ai Tweaker 密码"))),
            "Late Setup did not supply its initially unmodified title")
    before = len(machine.writes)
    machine.deliver_package_notice(FORMSET, 1)
    event = machine.pending_event
    require(machine.signals == [event] and machine.event_details[event] == (0x200, 8) and
            before == len(machine.writes), "Setup notification did not defer its update to TPL_CALLBACK")
    function, context = machine.events[event]
    # Dispatch the EFI event at the service boundary after the published package is visible.
    machine.call(function, event, context)
    late_labels = machine.check_refresh("set", OWNERS, since=before)
    require(machine.variable_reads.count(VAR_NAME) == initial_reads + 1 and machine.storage == enabled,
            "Late notification storage")
    machine.storage = cleared
    before = len(machine.writes)
    machine.pending_event = None
    machine.deliver_package_notice(FORMSET, 8)
    require(machine.signals == [event, event] and machine.pending_event == event and before == len(machine.writes),
            "ADD_PACK did not schedule its update")
    machine.call(function, event, context)
    updated = machine.check_refresh("unset", OWNERS, since=before)
    require(machine.variable_reads.count(VAR_NAME) == initial_reads + 2 and machine.storage == cleared,
            "ADD_PACK notification storage")
    return {"pe_sha256": digest(image), "states": results,
            "late_setup": {"forms_notify_rvas": {hex(n): hex(cb - CHILD_BASE) for n, cb in machine.notices.items()},
                           "event_callback_rva": hex(function - CHILD_BASE), "event_type": "EVT_NOTIFY_SIGNAL",
                           "event_tpl": "TPL_CALLBACK (8)", "foreign_formset_signals": 0,
                           "setup_formset_signals": {"NEW_PACK": 1, "ADD_PACK": 1},
                           "credential_reads_including_initialization": initial_reads + 2, "credential_writes": 0,
                           "labels_after_new_pack": late_labels, "labels_after_add_pack": updated}}


def run(stock, out, probe_dir, zig, work, cap_report):
    setup, _, browser = artifacts(stock)
    menu, spf, driver = ((out / name).read_bytes() for name in (PE, SPF, EFI))
    probe = (probe_dir / PROBE).read_bytes()
    enabled, cleared = legacy_records(zig, work)
    result = {"board": "A5710", "version": "0603", "stock_cap_sha256": digest(stock_cap(stock)),
            "menu_pe_sha256": digest(menu), "directory_sha256": digest(spf),
            "legacy_library_sha256": OLD_LIB,
            "readback": {"Security": {"form": hex(SECURITY), "reference": hex(LINK), "prompt": hex(PARENT_TOKEN)},
                         "child": {"formset": str(CHILD), "form": hex(FORM), "title": hex(CHILD_TOKEN)}},
            "verified_languages": {"Security": PARENT_LANGUAGES, "child": LANGUAGES,
                                   "english_fallback": [lang for lang in PARENT_LANGUAGES if lang not in LANGUAGES]},
            "setup_device_paths": {"early": "Media Vendor / End",
                                   "late": "synthetic loaded image FV / Setup FVFile + stock Setup Media Vendor / End"},
            "scope": "The actual x64 publication and callbacks ran against EFI handle, variable, HII string, "
                     "HII database and event service fixtures. The fixture dispatches the registered callback "
                     "for the matching NEW_PACK or ADD_PACK notification and delivers its signalled event. "
                     "Both labels were queried via HII GetString. No physical screen, full boot, or flash test."}
    if cap_report:
        capsule = json.loads(cap_report.read_text(encoding="utf-8"))
        browser_name = "A5710-0603-AMITSE.pe"
        final_browser = (out / browser_name).read_bytes()
        require(capsule["project"] == "A5710" and capsule["bios"] == "0603"
                and final_browser == browser
                and all(capsule["extracted"][name]["sha256"] == digest(data)
                        for name, data in ((PE, menu), (SPF, spf), (EFI, driver), (browser_name, final_browser))),
                "Input components differ from the independent final CAP readback")
        browser = final_browser
        result["review_cap_sha256"] = capsule["review_cap"]["sha256"]
        result["factory_browser_sha256"] = digest(browser)
    result["firmware_driver"] = exercise(setup, browser, menu, spf, driver, enabled, cleared, 2)
    result["diagnostic_counter"] = exercise(setup, browser, menu, spf, probe, enabled, cleared, 1)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=DEFAULT_INPUT)
    for arg in ("out", "probe-dir", "zig", "work", "report"):
        parser.add_argument("--" + arg, type=Path, required=True)
    parser.add_argument("--cap-report", type=Path)
    args = parser.parse_args()
    result = run(args.stock.resolve(), args.out.resolve(), args.probe_dir.resolve(), args.zig.resolve(),
                 args.work.resolve(), args.cap_report)
    args.report.write_bytes((json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))

"""Read W890-SAGE 0603 menu, control factory and F10 evidence from the stock CAP."""

import argparse
import json
import lzma
from pathlib import Path
import struct
import sys
from uuid import UUID


TRACK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TRACK))
from board_profile import profile_from_setup
from verify_baseline import METADATA, digest, english_names, package_at, require, stock_cap, unpack_setup


BROWSER = "b1da0adf-4f77-4070-a88e-bffe1c60529a"
PAGE_DATA = "fe612b72-203c-47b1-8560-a66d946eb371"
BROWSER_SHA = "ef8e27f2a8d25e0844607fa01c589faabc7dc63b791c68cdaa6765fe561435f7"
PAGE_DATA_SHA = "b16cf45d90a4faa6d63cb9c4442654cc1e62c4681c669a2ccce0d8990da9d2bb"
DEFAULT_INPUT = TRACK / "baseline" / METADATA["firmware"]["zip_name"]


def u16(buf, off):
    return struct.unpack_from("<H", buf, off)[0]


def u32(buf, off):
    return struct.unpack_from("<I", buf, off)[0]


def u64(buf, off):
    return struct.unpack_from("<Q", buf, off)[0]


def u24(buf, off):
    return int.from_bytes(buf[off:off + 3], "little")


def expand_guided(buf):
    require(buf[3] == 2 and u16(buf, 20) == 24, "Unexpected guided section")
    require(buf[4:20] == UUID(METADATA["setup"]["compression_guid"]).bytes_le, "Unexpected compression GUID")
    require(len(buf) == u24(buf, 0), "Invalid guided section length")
    return lzma.decompress(buf[24:], format=lzma.FORMAT_ALONE)


def read_driver(volume, guid, file_type, section_type, ui_name):
    guid_bytes = UUID(guid).bytes_le
    matches = []
    offset = volume.find(guid_bytes)
    while offset >= 0:
        hdr = volume[offset:offset + 24]
        if len(hdr) == 24 and hdr[18] == file_type and hdr[23] == 0xf8:
            size = u24(hdr, 20)
            require((sum(hdr) - hdr[17] - hdr[23]) % 256 == 0, "Invalid FFS header checksum")
            require(offset + size <= len(volume), "Truncated FFS")
            matches.append(expand_guided(volume[offset + 24:offset + size]))
        offset = volume.find(guid_bytes, offset + 1)
    require(len(matches) == 1, "Expected one FFS for " + ui_name)
    data = matches[0]
    pos = 0
    sections = {}
    while pos < len(data):
        size = u24(data, pos)
        require(4 <= size <= len(data) - pos, "Invalid section extent")
        kind = data[pos + 3]
        require(kind not in sections, "Duplicate section")
        sections[kind] = data[pos + 4:pos + size]
        pos = (pos + size + 3) & ~3
    require(sections[0x15].decode("utf-16-le").rstrip("\0") == ui_name, "Unexpected FFS UI name")
    payload = sections[section_type]
    if section_type == 0x18:
        require(payload[:16] == guid_bytes, "Unexpected freeform subtype GUID")
        return payload[16:]
    return payload


def artifacts(path):
    cap = stock_cap(path)
    setup = unpack_setup(cap)
    meta = METADATA["setup"]
    start = meta["guided_section_cap_offset"]
    volume = expand_guided(cap[start:start + meta["guided_section_bytes"]])
    pages = read_driver(volume, PAGE_DATA, 2, 0x18, "AMITSESetupData")
    browser = read_driver(volume, BROWSER, 7, 0x10, "AMITSE")
    require(digest(pages) == PAGE_DATA_SHA and digest(browser) == BROWSER_SHA, "Unexpected AMITSE component")
    return setup, pages, browser


class Image:
    def __init__(self, raw):
        self.raw = raw
        pos = u32(raw, 0x3c)
        require(raw[pos:pos + 4] == b"PE\0\0" and u16(raw, pos + 4) == 0x8664, "Expected x64 PE")
        optional = pos + 24
        require(u16(raw, optional) == 0x20b and u64(raw, optional + 24) == 0, "Unexpected image base or ABI")
        table = optional + u16(raw, pos + 20)
        self.sections = []
        for index in range(u16(raw, pos + 6)):
            entry = table + 40 * index
            virtual_size, rva, size, offset = struct.unpack_from("<4I", raw, entry + 8)
            require(offset + size <= len(raw), "Truncated PE section")
            self.sections.append((rva, offset, size, virtual_size))

    def read(self, rva, size):
        for base, start, length, _ in self.sections:
            if base <= rva and rva + size <= base + length:
                offset = start + rva - base
                return self.raw[offset:offset + size]
        raise ValueError("Unmapped PE RVA " + hex(rva))

    def instruction(self, rva, machine_bytes):
        expected = bytes.fromhex(machine_bytes)
        require(self.read(rva, len(expected)) == expected, "Unexpected native instruction at " + hex(rva))

    def relative(self, rva, prefix):
        opcode = bytes.fromhex(prefix)
        self.instruction(rva, prefix)
        return rva + len(opcode) + 4 + struct.unpack("<i", self.read(rva + len(opcode), 4))[0]


def native_pages(data):
    require(data[:4] == b"$SPF" and u32(data, 0x44) == len(data), "Invalid AMITSE page data header")
    table, controls, variables = struct.unpack_from("<3I", data, 0x2c)
    count = u32(data, table)
    pages = []
    for number in range(count):
        # This table uses offsets from the SPF header. Its control offsets
        # are instead relative to the start of the control section.
        off = u32(data, table + 4 + 4 * number)
        n = u32(data, off + 28)
        require(table + 4 + 4 * count <= off and off + 32 + n * 4 <= controls, "Invalid page extent")
        require(u16(data, off + 16) == number, "Unexpected native page index")
        rows = [controls + u32(data, off + 32 + 4 * i) for i in range(n)]
        require(all(controls <= row <= variables - 64 for row in rows), "Invalid control record extent")
        pages.append({"index": number, "owner": u16(data, off + 8), "form": u16(data, off + 10),
                      "title": u16(data, off + 14), "parent": u16(data, off + 18), "controls": rows})
    return pages


def security_questions(forms):
    result = {}
    scopes = []
    pos = 4
    while pos < len(forms):
        op, byte = forms[pos:pos + 2]
        size = byte & 0x7f
        require(2 <= size <= len(forms) - pos, "Invalid IFR extent")
        if op == 0x29:
            require(bool(scopes), "Unbalanced IFR END")
            scopes.pop()
        elif op in (0x08, 0x0c) and any(tag == 1 and value == 0x271d for tag, value in scopes):
            qid = u16(forms, pos + 6)
            result[qid] = {"opcode": op, "ifr_offset": pos, "prompt": u16(forms, pos + 2),
                           "flags": forms[pos + 12], "varstore": u16(forms, pos + 8),
                           "suppressed_by_true": (0x0a, True) in scopes}
        if byte & 0x80:
            value = None
            if op == 1:
                value = u16(forms, pos + 2)
            elif op == 0x0a:
                # Here TRUE has no scope, and the next opcode opens a statement
                # scope. No continuation of the condition expression follows.
                value = forms[pos + size:pos + size + 4] == bytes.fromhex("46020a82")
            scopes.append((op, value))
        pos += size
    require(not scopes, "Unclosed IFR scope")
    return result


def inspect_static(setup, spf, browser):
    board = profile_from_setup(setup)
    forms = package_at(setup, "form_package", 2)
    pages = native_pages(spf)
    require(len(pages) == 383, "Unexpected native page count")
    owners = u32(spf, 0x40)
    owner_index = pages[6]["owner"]
    owner_off = owners + u32(spf, owners + 4 + 4 * owner_index)
    require(UUID(bytes_le=spf[owner_off:owner_off + 16]) == UUID(board["formset_guid"]), "Unexpected formset owner")
    require(pages[6]["form"] == board["tweaker"] and pages[4]["form"] == board["security"], "Wrong native pages")
    protected = {6}
    while children := {p["index"] for p in pages if p["parent"] in protected} - protected:
        protected.update(children)
    require(all(pages[i]["owner"] == owner_index for i in protected), "Unexpected subtree owner")
    require({pages[i]["form"] for i in protected} == {f["id"] for f in board["protected_forms"]},
            "IFR reachability and the independent AMITSE page tree disagree")
    inbound = [(p["index"], row) for p in pages if p["index"] not in protected for row in p["controls"]
               if u16(spf, row + 24) in protected]
    require(len(inbound) == 1 and inbound[0][0] == 1, "Additional native incoming link")
    ref = inbound[0][1]
    pos = u32(spf, ref + 40)
    require((u16(spf, ref + 20), u16(spf, ref + 12), u16(spf, ref + 24)) == (1, 3, 6), "Unexpected Ai Tweaker control")
    require(forms[pos:pos + 2] == bytes.fromhex("0f0f") and u16(forms, pos + 6) == 3
            and forms[pos + 12] == 0 and u16(forms, pos + 13) == board["tweaker"], "IFR and native REF disagree")

    details = security_questions(forms)
    names = english_names(package_at(setup, "english_package", 4), {q["prompt"] for q in details.values()})
    security = []
    for qid in (0x17, 0x18, 0x271e, 0x271f):
        q = details[qid]
        hidden = qid >= 0x271e
        rows = [r for r in pages[4]["controls"] if u16(spf, r + 12) == qid]
        require(len(rows) == 1, "Missing native Security control")
        row = rows[0]
        entry = (q["opcode"], q["flags"], q["suppressed_by_true"], q["varstore"], u16(spf, row + 20))
        require(entry == ((12, 4, True, 0, 27) if hidden else (8, 0, False, 0xf013, 13)),
                "Unexpected password question flags, owner or suppression")
        require(u32(spf, row + 40) == q["ifr_offset"] and u16(spf, row + 60) == q["prompt"],
                "IFR and AMITSE password control disagree")
        require(u32(spf, row + 8) == (0 if hidden else 5), "Unexpected native variable index")
        security.append({"question": hex(qid), "label": names[q["prompt"]], "opcode": "ACTION" if hidden else "PASSWORD",
                         "hii_callback": bool(q["flags"] & 4), "inside_suppress_if_true": q["suppressed_by_true"],
                         "native_type": entry[-1], "spf_record": hex(row)})
    variable_table = u32(spf, 0x34)
    variable = variable_table + u32(spf, variable_table + 4 + 5 * 4)
    var_name = spf[variable + 16:variable + 96].decode("utf-16-le").rstrip("\0")
    guid = UUID(bytes_le=spf[variable:variable + 16])
    require(var_name == "AMITSESetup" and u32(spf, variable + 0x64) == 0xf013, "Unexpected password varstore")

    pe = Image(browser)
    registry = pe.relative(0x22839, "0fb705")
    require(pe.relative(0x22850, "488d15") == registry, "Control registry reference mismatch")
    pe.instruction(0x22859, "66413b4714")             # compare object descriptor's type
    pe.instruction(0x2288a, "4d8b441618")            # select registered callback
    pe.instruction(0x22895, "41ff5228")              # call control's registration method
    pe.instruction(0x228b0, "488d0c804c8d34cd00000000")  # stride = type index * 40
    handlers = {}
    for i in range(15):
        kind, vtable, enabled, callback, _ = struct.unpack("<5Q", pe.read(registry + 40 * i, 40))
        require(kind and kind not in handlers, "Invalid control registry")
        handlers[kind] = {"input_rva": hex(u64(pe.read(vtable + 32, 8), 0)),
                          "callback_rva": hex(callback), "registered": bool(enabled)}
    require(pe.read(registry + 15 * 40, 40) == bytes(40), "Unterminated control registry")
    expected = {1: 0x22d2c, 13: 0x230c4, 14: 0x22e64, 27: 0x6c5c}
    require(all(handlers[k]["registered"] and handlers[k]["callback_rva"] == hex(v) for k, v in expected.items()),
            "Unexpected native callback binding")

    # REF and tab-menu callbacks independently select a page in the same app.
    require(pe.relative(0x22d58, "488b0d") == pe.relative(0x22e73, "488b05"), "Different browser owners")
    pe.instruction(0x22d5f, "450fb74808")
    pe.instruction(0x22d75, "44894928")
    pe.instruction(0x22e7a, "410fb74808894828")
    require(pe.relative(0x6c7e5, "e8") == 0x6c6d4, "Unexpected tab selection target")
    pe.instruction(0x6c700, "6641894808")
    pe.instruction(0x6c70d, "41ff5108")
    # The page callback loop is also entered with phase 3. After the
    # per-question call it tests browser state, with no test of RAX.
    pe.instruction(0x2443d, "bf03000000")
    require(pe.relative(0x2444c, "e8") == 0x3fa60, "Unexpected phase-3 dispatcher")
    require(pe.relative(0x3fb5d, "e8") == 0x3ed4c, "Unexpected per-question dispatch")
    pe.instruction(0x3fb62, "803d682307000075424c3b2daed107007539")
    pe.instruction(0x3fb8e, "33c0")

    # F10 is a browser hotkey. Its callback takes a separate save/confirmation
    # path and uses the returned boolean for the application's exit state.
    hotkeys = pe.relative(0x224cf, "4c8d35")
    pe.instruction(0x224df, "488d3440498d14f6")      # 24-byte hotkey records
    pe.instruction(0x22517, "6683fb09")              # nine records
    keys = [struct.unpack("<IIQII", pe.read(hotkeys + 24 * i, 24)) for i in range(9)]
    matches = [k for k in keys if k[:2] == (0x14, 0)]
    require(len(matches) == 1 and matches[0][2] == 0x4b4d8, "Unexpected F10 binding")
    require(pe.relative(0x4b4e1, "e8") == 0x202d0 and pe.relative(0x202db, "e8") == 0x20300,
            "Unexpected F10 save dispatch")
    pe.instruction(0x4b4e6, "88435a")
    return {
        "model": METADATA["model"], "version": METADATA["version"], "stock_cap_sha256": METADATA["firmware"]["cap_sha256"],
        "setup_sha256": digest(setup), "AMITSE_sha256": digest(browser), "AMITSESetupData_sha256": digest(spf),
        "formset": str(UUID(bytes_le=spf[owner_off:owner_off + 16])), "native_page_count": len(pages),
        "native_protected_subtree": [{"page": i, "form": hex(pages[i]["form"])} for i in sorted(protected)],
        "only_static_incoming_control": {"from_form": hex(pages[1]["form"]), "question": "0x3", "to_page": 6,
                                         "to_form": "0x2713", "hii_callback": False, "native_type": 1,
                                         "spf_record": hex(ref)},
        "security": security, "oem_password_store": {"name": var_name, "guid": str(guid), "native_index": 5},
        "control_registry_rva": hex(registry), "native_controls": {str(k): handlers[k] for k in expected},
        "page_callback_loop": {"phase": 3, "rva": "0x3fa60", "per_question_call": "0x3ed4c",
                               "return_status_directly_tested_as_entry_veto": False},
        "f10": {"scan": "0x14", "modifiers": 0, "callback_rva": "0x4b4d8", "save_wrapper_rva": "0x202d0",
                "save_handler_rva": "0x20300"},
        "static_scope": "Shipped SPF and Setup IFR plus control, tab and hotkey dispatch in the stock AMITSE PE.",
        "runtime_coverage": "Dynamic favorites, history, direct SendForm, OEM reset, full save and authentication require runtime evidence."
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", nargs="?", type=Path, default=DEFAULT_INPUT)
    args = parser.parse_args()
    print(json.dumps(inspect_static(*artifacts(args.firmware)), indent=2))

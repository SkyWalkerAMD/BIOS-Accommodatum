"""Independently read back a resource-only Setup PE, its HII list and the matching SPF."""
import argparse
import json
from pathlib import Path
import struct
import sys
from uuid import UUID

import pefile

BOARD = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BOARD))
from native.verify_native import artifacts
from verify_baseline import METADATA, digest, require

SECURITY = 0x271D
QUESTION = 0x70F2
FORMSET = UUID("7b59104a-c00d-4158-87ff-f04d6396a915")
SETUP_FILE = UUID("899407d7-99fe-43d8-9a21-79ec328cac21")
TITLES = {"en-US": "Set or change Ai Tweaker password", "zh-chs": "设置或更改 Ai Tweaker 密码"}
HELP = {"en-US": "Register an independent Ai Tweaker password or change it using the current password.",
        "zh-chs": "登记独立的 Ai Tweaker 密码，或验证当前密码后更改密码。"}


def word(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def dword(data, offset):
    return struct.unpack_from("<I", data, offset)[0]


def pe_hii(pe):
    resource, = pe.DIRECTORY_ENTRY_RESOURCE.entries
    branch, = resource.directory.entries
    entry, = branch.directory.entries
    require(str(resource.name) == "HII", "Wrong PE resource name")
    leaf = entry.data.struct
    payload = pe.get_data(leaf.OffsetToData, leaf.Size)
    size = dword(payload, 16)
    require(20 < size <= len(payload) and not any(payload[size:]), "Bad named PE resource extent")
    return payload[:size]


def check_pe_layout(stock, image, before, after):
    """Validate all non-resource data and account for each changed PE header field."""
    section, reloc = after.sections[-2:]
    original, old_reloc = before.sections[-2:]
    require(section.Name.rstrip(b"\0") == b".rsrc" and reloc.Name.rstrip(b"\0") == b".reloc"
            and len(before.sections) == len(after.sections), "Unexpected PE sections")
    delta = reloc.PointerToRawData - old_reloc.PointerToRawData
    allowed = bytearray(image[:section.PointerToRawData])
    opt = after.OPTIONAL_HEADER
    for header, field in ((opt, "SizeOfInitializedData"), (opt.DATA_DIRECTORY[2], "Size"),
                          (section, "Misc_VirtualSize"), (section, "SizeOfRawData"), (reloc, "PointerToRawData")):
        off = header.get_field_absolute_offset(field)
        allowed[off:off+4] = stock[off:off+4]
    require(allowed == stock[:original.PointerToRawData] and delta == len(image)-len(stock) and
            delta == section.SizeOfRawData-original.SizeOfRawData and delta % opt.FileAlignment == 0 and
            opt.SizeOfInitializedData == before.OPTIONAL_HEADER.SizeOfInitializedData+delta and
            opt.DATA_DIRECTORY[2].Size == section.Misc_VirtualSize and
            section.Misc_VirtualSize <= section.SizeOfRawData and
            section.VirtualAddress + section.Misc_VirtualSize <= reloc.VirtualAddress and
            image[reloc.PointerToRawData:] == stock[old_reloc.PointerToRawData:], "Unaccounted PE change")
    leaf = after.DIRECTORY_ENTRY_RESOURCE.entries[0].directory.entries[0].directory.entries[0].data.struct
    start = after.get_offset_from_rva(leaf.OffsetToData)
    prefix = bytearray(image[section.PointerToRawData:start])
    off = leaf.get_field_absolute_offset("Size")
    prefix[off-section.PointerToRawData:off-section.PointerToRawData+4] = stock[off:off+4]
    require(prefix == stock[original.PointerToRawData:start] and leaf.Size > 0 and
            start + leaf.Size <= section.PointerToRawData + section.Misc_VirtualSize and
            not any(image[start+leaf.Size:reloc.PointerToRawData]), "Invalid HII resource extent or padding")


def packages(data):
    require(UUID(bytes_le=data[:16]) == SETUP_FILE and dword(data, 16) == len(data), "Wrong HII owner or size")
    pos, parts = 20, []
    while pos < len(data):
        header = dword(data, pos)
        size = header & 0xffffff
        require(4 <= size <= len(data) - pos, "HII package outside list")
        parts.append(data[pos:pos + size])
        pos += size
    require([p[3] for p in parts] == [2] + [4] * 10 + [0xdf] and parts[-1] == bytes.fromhex("040000df"),
            "HII package order or final terminator changed")
    return parts


def language_table(pkg):
    start = dword(pkg, 8)
    require(46 < start < len(pkg) and dword(pkg, 4) == start, "Invalid string header")
    lang = pkg[46:pkg.index(0, 46, start)].decode("ascii")
    values = [None]
    pos = start
    while pos < len(pkg) - 1:
        tag = pkg[pos]
        pos += 1
        if tag == 0x21:
            values.extend([None] * word(pkg, pos))
            pos += 2
        else:
            require(tag == 0x14, "Invalid string block")
            begin = pos
            while word(pkg, pos):
                pos += 2
            values.append(pkg[begin:pos].decode("utf-16-le"))
            pos += 2
    require(pos == len(pkg) - 1 and pkg[pos] == 0, "String package terminator")
    return lang, values


def ifr_ops(forms):
    nodes, controls, questions = {}, [], []
    scopes = []
    pos = 4
    while pos < len(forms):
        op, flags = forms[pos:pos + 2]
        size = flags & 127
        require(2 <= size <= len(forms) - pos, "Invalid IFR instruction")
        data = forms[pos:pos+size]
        nodes[pos] = data
        if op in (2, 3, 8, 0x0c) and (1, SECURITY) in scopes:
            controls.append(pos)
        if op in (5, 6, 7, 8, 0x0c, 0x0f, 0x1a, 0x1b, 0x1c, 0x23) and word(data, 6) == QUESTION:
            require(op == 0x0c and scopes == [(0x0e, FORMSET), (1, SECURITY)], "Question owner or visibility")
            questions.append(pos)
        if op == 0x29:
            require(scopes and flags == 2, "Unmatched IFR scope")
            scopes.pop()
        elif flags & 128:
            value = None
            if op == 1:
                value = word(data, 2)
            elif op == 0x0e:
                value = UUID(bytes_le=data[2:18])
            scopes.append((op, value))
        pos += size
    require(not scopes, "Unclosed IFR scope")
    return nodes, controls, questions


def read_hii(stock, built):
    original, current = packages(stock), packages(built)
    old_ops, old_controls, absent = ifr_ops(original[0])
    new_ops, controls, found = ifr_ops(current[0])
    require(not absent and len(found) == 1 and len(old_controls) == 15 and controls == old_controls + found,
            "Security control inventory or duplicate question")
    at, = found
    action = new_ops[at]
    prompt, help_id, qid, store, info, flags, config = struct.unpack_from("<HHHHHBH", action, 2)
    require(action[:2] == b"\x0c\x8f" and (qid, store, info, flags, config) == (QUESTION, 0, 0xffff, 4, 0)
            and new_ops[at+len(action)] == b"\x29\x02", "Invalid interactive ACTION")
    old_order = list(old_ops)
    matching = [pos for pos in new_ops if pos not in (at, at + len(action))]
    require(list(old_ops.values()) == [new_ops[pos] for pos in matching], "An original IFR instruction changed")
    address_map = dict(zip(old_order, matching, strict=True))
    labels = {}
    for old, new in zip(original[1:-1], current[1:-1], strict=True):
        name, originals = language_table(old)
        lang, values = language_table(new)
        require(lang == name and lang not in labels and (prompt, help_id) == (len(originals), len(originals)+1)
                and values[:-2] == originals and old[3:-1] == new[3:len(old)-1], "Original string tokens changed")
        expected = ([None, None] if lang == "x-UEFI-AMI" else
                    [TITLES.get(lang, TITLES["en-US"]), HELP.get(lang, HELP["en-US"])])
        require(values[-2:] == expected, "Incorrect new text in " + lang)
        labels[lang] = values[prompt]
    require(set(TITLES) <= labels.keys(), "Missing English or Chinese")
    return address_map, old_controls, controls, at, prompt, help_id, labels


def directory(data):
    require(data[:4] == b"$SPF" and dword(data, 0x44) == len(data), "Bad SPF signature or size")
    sections = struct.unpack_from("<8I", data, 0x28)
    require(tuple(sorted(set(sections))) == sections, "SPF sections overlap")
    _, table, controls, variables, _, _, owners, _ = sections
    count = dword(data, table)
    starts = list(struct.unpack_from(f"<{count}I", data, table + 4))
    require(starts == sorted(set(starts)) and starts[0] >= table + 4 * (count + 1), "Invalid page index")
    pages = []
    for index, (p, limit) in enumerate(zip(starts, starts[1:] + [controls], strict=True)):
        owner, form = struct.unpack_from("<HH", data, p + 8)
        n = dword(data, p + 28)
        require(p + 32 + 4*n <= limit and word(data, p + 16) == index, "Invalid page record")
        rows = [controls + off for off in struct.unpack_from(f"<{n}I", data, p + 32)]
        require(all(controls <= row <= variables-64 and word(data, row+38) == owner for row in rows),
                "Invalid control row or owner")
        pages.append((owner, form, p, rows))
    guid_entry = owners + dword(data, owners + 8)
    require(UUID(bytes_le=data[guid_entry:guid_entry+16]) == FORMSET and dword(data, guid_entry+16) == 1,
            "Directory's Setup owner differs")
    return sections, pages


def read_spf(stock, built, forms, hii_data):
    mapping, old_ifr, new_ifr, at, prompt, help_id, _ = hii_data
    sections, old_pages = directory(stock)
    new_sections, pages = directory(built)
    old_vars, new_vars = sections[3], new_sections[3]
    require(len(pages) == len(old_pages) == 383 and new_sections[:3] == sections[:3]
            and all(n-o == 64 for o, n in zip(sections[3:], new_sections[3:])), "Unexpected SPF section change")
    sec, = [p for owner, form, p, _ in pages if (owner, form) == (1, SECURITY)]
    require(stock[:0x34] == built[:0x34] and stock[0x48:sec+28] == built[0x48:sec+28],
            "Unexpected header or page change")
    at_slot = sec + 32 + len(old_ifr)*4
    require(stock[sec+32:at_slot] == built[sec+32:at_slot] and
            stock[at_slot+4:sections[2]] == built[at_slot+4:sections[2]], "Unrelated page directory changed")
    rows = {}
    extra = []
    for a, b in zip(old_pages, pages, strict=True):
        owner, form, _, old = a
        new = b[3]
        require(a[:3] == b[:3], "Page owner, form, or address changed")
        if (owner, form) == (1, SECURITY):
            require([dword(stock, r+40) for r in old] == old_ifr and
                    [dword(built, r+40) for r in new] == new_ifr and new[:-1] == old,
                    "Security page entries disagree with the IFR")
            extra.append(new[-1])
        else:
            require(old == new, "Another page's controls changed")
        rows.update((r, owner) for r in old)
    entry, = extra
    require(entry == old_vars and all(word(built, r+12) != QUESTION for r, owner in rows.items() if owner == 1),
            "Duplicate Setup control or misplaced record")
    starts = sorted(rows)
    require(starts[0] == sections[2], "Control section start")
    for r, end in zip(starts, starts[1:]+[old_vars], strict=True):
        if rows[r] != 1:
            require(stock[r:end] == built[r:end], "Foreign formset control changed")
            continue
        before, condition = struct.unpack_from("<Qq", stock, r + 40)
        after, displacement = struct.unpack_from("<Qq", built, r + 40)
        require(mapping[before] == after and mapping[before+condition] == after+displacement
                and stock[r:r+40] == built[r:r+40] and stock[r+56:end] == built[r+56:end],
                "Original control, IFR reference, or condition target changed")
    require((word(built, entry+12), word(built, entry+20), word(built, entry+22), word(built, entry+24),
             word(built, entry+32), word(built, entry+36), word(built, entry+38), word(built, entry+60)) ==
            (QUESTION, 27, 4, 0xffff, help_id, 15, 1, prompt), "New AMITSE descriptor differs from IFR")
    require(built[entry:entry+12] == bytes(12) and struct.unpack_from("<Qq", built, entry+40) == (at, 0)
            and dword(built, entry+28) == 0x21 and built[entry+56:entry+60] == bytes(4),
            "Unexpected storage, flags, condition or defaults")
    size_field, new_size_field = sections[4], new_sections[4]
    require(stock[old_vars:size_field] == built[new_vars:new_size_field] and
            stock[size_field+4:] == built[new_size_field+4:] and dword(built, new_size_field) == len(forms),
            "SPF package-length index, variables or tail tables changed")
    return {"pages": len(pages), "unique_original_records": len(rows), "setup_ifr_references_checked":
            sum(owner == 1 for owner in rows.values()), "security_page_index": 4, "security_controls_before": len(old_ifr),
            "security_controls_after": len(new_ifr), "question_occurrences_in_setup_directory": len(extra),
            "action_record_offset": hex(entry), "action_ifr_offset": hex(at), "condition_displacement": 0}


def verify(stock_path, hii, spf, image):
    setup, old_spf, browser = artifacts(stock_path)
    before, after = pefile.PE(data=setup), pefile.PE(data=image)
    check_pe_layout(setup, image, before, after)
    require(pe_hii(after) == hii, "Standalone HII differs from the module PE resource")
    for a, b in zip(before.sections, after.sections, strict=True):
        require((a.Name, a.VirtualAddress, a.Characteristics) == (b.Name, b.VirtualAddress, b.Characteristics),
                "PE section identity, RVA or protection changed")
        if a.Name.rstrip(b"\0") != b".rsrc":
            require(a.get_data() == b.get_data() and a.Misc_VirtualSize == b.Misc_VirtualSize,
                    "PE section content changed outside .rsrc")
    require(before.OPTIONAL_HEADER.AddressOfEntryPoint == after.OPTIONAL_HEADER.AddressOfEntryPoint and
            before.OPTIONAL_HEADER.SizeOfImage == after.OPTIONAL_HEADER.SizeOfImage, "Image entry or mapped size changed")
    data = read_hii(pe_hii(before), hii)
    details = read_spf(old_spf, spf, packages(hii)[0], data)
    return {"board": "ASUS Pro WS W890-SAGE", "project": "A5710", "bios": "0603",
            "stock_cap_sha256": METADATA["firmware"]["cap_sha256"], "stock_setup_sha256": digest(setup),
            "stock_amitse_sha256": digest(browser), "stock_spf_sha256": digest(old_spf),
            "outputs": {name: {"bytes": len(buf), "sha256": digest(buf)} for name, buf in
                        (("A5710-0603-Setup.hii", hii), ("A5710-0603-AMITSESetupData.spf", spf),
                         ("A5710-0603-Setup-menu.pe", image))},
            "package_list_guid": str(SETUP_FILE), "formset": str(FORMSET), "security_form": hex(SECURITY),
            "action": hex(QUESTION), "question_occurrences_in_ifr": 1, "direct_unconditional_form_child": True,
            "prompt": hex(data[4]), "help": hex(data[5]), "titles": data[6], "spf": details,
            "original_ifr_instructions_preserved": len(data[0]), "original_strings_per_language": data[4]-1,
            "old_pages_and_controls_checked": True, "setup_code_and_relocations_match_factory": True,
            "startup_handler_integrated": False, "flashback_candidate": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("stock", "hii", "spf", "image", "report"):
        parser.add_argument("--"+name, type=Path, required=True)
    args = parser.parse_args()
    report = verify(args.stock, args.hii.read_bytes(), args.spf.read_bytes(), args.image.read_bytes())
    args.report.write_bytes((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode())
    print("A5710 native resources verified: 15 original Security controls plus one bilingual 0x70F2.")

"""Independently verify A5710 0603 Setup, page directory and subpage DXE readback."""
import argparse
import json
from pathlib import Path
import struct
import sys
from uuid import UUID

import pefile

BOARD = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BOARD / "native-menu-0603"), str(BOARD)]
from native.verify_native import DEFAULT_INPUT, artifacts
from verify_baseline import METADATA, digest, require
from verify_menu import (FORMSET, HELP, TITLES, check_pe_layout, directory, dword,
                         language_table, packages, pe_hii, word)

DRIVER = UUID("aa0c22a7-52bb-4d69-8eef-f5f79e3e7c20")
CHILD = UUID("a5710603-7be5-46e1-b8c7-241d3629a202")
DATABASE = UUID("ef9fc172-a1b2-4693-b327-6d32fc416042")
HII_STRING = UUID("0fd96974-23aa-4cdc-b9cb-98d17750322a")
IFR_TIANO = UUID("0f0b1735-87a0-4193-b266-538c38af48ce")
PLATFORM_SETUP = UUID("93039971-8545-4b04-b45e-32eb8326040e")
SECURITY, REF, CHILD_FORM, ACTION = 0x271D, 0x70F2, 0x7001, 0x70F4
QUESTION_OPS = {5, 6, 7, 8, 0x0C, 0x0F, 0x1A, 0x1B, 0x1C, 0x23}
COMPONENTS = ("A5710-0603-Security-REF.pe", "A5710-0603-Subpage.spf",
              "A5710-0603-AiTweakerSubpage.efi", "A5710-0603-AiTweakerSubpage.ffs")
LABELS = {
    "en-US": ("English", "Ai Tweaker password", "Select to manage the Ai Tweaker password.",
              "Set or change Ai Tweaker password", "Not set", "Set", "Status unavailable"),
    "zh-chs": ("简体中文", "Ai Tweaker 密码", "选择以管理 Ai Tweaker 独立密码。",
               "设置或更改 Ai Tweaker 密码", "未设置", "已设置", "状态不可用"),
}


def instructions(forms):
    """Keep the exact opcode bytes, source offsets and direct parent chain."""
    require(dword(forms, 0) == (len(forms) | 2 << 24), "Wrong IFR package length/type")
    nodes, scope = {}, []
    at = 4
    while at < len(forms):
        op, size_byte = forms[at:at + 2]
        size = size_byte & 0x7f
        require(2 <= size <= len(forms) - at, "IFR opcode exceeds package")
        data = forms[at:at + size]
        nodes[at] = (data, tuple(scope))
        if op == 0x29:
            require(scope and size_byte == 2, "Invalid IFR END")
            scope.pop()
        elif size_byte & 0x80:
            owner = None
            if op == 0x0e:
                owner = UUID(bytes_le=data[2:18])
            elif op == 1:
                owner = word(data, 2)
            scope.append((op, owner))
        at += size
    require(not scope, "Unclosed IFR scope")
    return nodes


def occurrences(nodes, qid):
    return [at for at, (data, _) in nodes.items()
            if data[0] in QUESTION_OPS and word(data, 6) == qid]


def setup_resources(stock, current):
    before, after = pefile.PE(data=stock), pefile.PE(data=current)
    check_pe_layout(stock, current, before, after)
    for old, new in zip(before.sections, after.sections, strict=True):
        require((old.Name, old.VirtualAddress, old.Characteristics) ==
                (new.Name, new.VirtualAddress, new.Characteristics), "Setup PE section mapping changed")
        if old.Name.rstrip(b"\0") != b".rsrc":
            require(old.Misc_VirtualSize == new.Misc_VirtualSize and old.get_data() == new.get_data(),
                    "Original Setup code/data changed outside .rsrc")
    factory = packages(pe_hii(before))
    hii = pe_hii(after)
    built = packages(hii)
    original, nodes = instructions(factory[0]), instructions(built[0])
    require(not occurrences(original, REF), "Factory Setup already owns source question")
    require(len(occurrences(nodes, REF)) == 1, "Expected exactly one Setup REF question")
    at, = occurrences(nodes, REF)
    ref, parents = nodes[at]
    require(parents == ((0x0e, FORMSET), (1, SECURITY)), "New REF is hidden, nested or on the wrong form")
    require(ref[:2] == bytes((0x0f, 33)), "Expected visible unscoped IFR REF3")
    prompt, help_id, qid, store, info, flags, target_form, target_qid = struct.unpack_from("<HHHHHBHH", ref, 2)
    require((qid, store, info, flags, target_form, target_qid) == (REF, 0, 0xffff, 0, CHILD_FORM, 0)
            and UUID(bytes_le=ref[17:33]) == CHILD, "REF3 destination or question fields differ")
    surviving = [pos for pos in nodes if pos != at]
    require(list(original.values()) == [nodes[pos] for pos in surviving], "Original IFR or scope changed")
    relocation = dict(zip(original, surviving, strict=True))
    original_security = [pos for pos, (raw, scope) in original.items()
                         if (1, SECURITY) in scope and raw[0] in (2, 3, 8, 0x0c)]
    require(len(original_security) == 15 and original_security[-1] < at, "Factory Security inventory")
    for qid in (0x17, 0x18):
        matching = [pos for pos in original_security if original[pos][0][0] == 8
                    and word(original[pos][0], 6) == qid]
        require(len(matching) == 1 and nodes[relocation[matching[0]]][0][12] == 0,
                "Factory Administrator/User PASSWORD or native flags changed")
    labels = {}
    for pkg, updated in zip(factory[1:-1], built[1:-1], strict=True):
        lang, orig = language_table(pkg)
        current_lang, strings = language_table(updated)
        require(current_lang == lang and lang not in labels and pkg[3:-1] == updated[3:len(pkg) - 1]
                and strings[:-3] == orig and help_id == len(orig) + 1 and prompt == len(orig) + 2,
                "Factory labels, language order or new token mapping changed")
        expected = ([None] * 3 if lang == "x-UEFI-AMI" else
                    [TITLES.get(lang, TITLES["en-US"]), HELP.get(lang, HELP["en-US"]),
                     LABELS.get(lang, LABELS["en-US"])[1]])
        require(strings[-3:] == expected, "Incorrect Setup labels in " + lang)
        labels[lang] = strings[prompt]
    require(set(LABELS) <= labels.keys(), "Missing English/Chinese source title")
    report = {"original_instructions": len(original), "original_security_controls": len(original_security),
              "setup_hii_sha256": digest(hii), "question": hex(REF), "ifr_offset": hex(at),
              "prompt": hex(prompt), "help": hex(help_id), "titles": labels, "destination": str(CHILD),
              "form": hex(CHILD_FORM), "direct_visible_ref3_occurrences": 1,
              "factory_password_controls": ["0x17", "0x18"], "all_nonresource_setup_sections_unchanged": True}
    return report, relocation, original_security, len(factory[0]), len(built[0])


def ffs_image(data, image):
    require(UUID(bytes_le=data[:16]) == DRIVER and data[17:20] == bytes((0xaa, 7, 0))
            and int.from_bytes(data[20:23], "little") == len(data) and data[23] == 0xf8
            and (sum(data[:24]) - data[17] - data[23]) % 256 == 0, "Invalid DXE FFS header")
    at, sections = 24, []
    while at < len(data):
        size = int.from_bytes(data[at:at + 3], "little")
        require(4 <= size <= len(data) - at, "Invalid DXE FFS section size")
        sections.append((data[at + 3], data[at + 4:at + size]))
        end = at + size
        at = min((end + 3) & ~3, len(data))
        require(not any(data[end:at]), "Nonzero FFS section padding")
    require([kind for kind, _ in sections] == [0x13, 0x10] and sections[1][1] == image,
            "FFS sections or embedded subpage PE differ")
    depex = sections[0][1]
    require(len(depex) == 36 and depex[0] == depex[17] == 2 and depex[-2:] == bytes((3, 8)) and
            {UUID(bytes_le=depex[1:17]), UUID(bytes_le=depex[18:34])} == {DATABASE, HII_STRING},
            "DXE DEPEX must require both HII Database and HII String before driver startup")
    pe = pefile.PE(data=image)
    entry = pe.get_section_by_rva(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
    require(pe.FILE_HEADER.Machine == 0x8664 and pe.OPTIONAL_HEADER.Subsystem == 11 and entry is not None
            and entry.Characteristics & 0x20000000, "Wrong subpage machine, subsystem or entry")
    return pe


def child_resources(image, ffs):
    pe = ffs_image(ffs, image)
    # A compiled program can also refer to the GUID as a stand-alone constant.
    # Accept only a length-bounded package list whose first package is FORMS.
    found = []
    for section in pe.sections:
        blob = section.get_data()
        pos = blob.find(DRIVER.bytes_le)
        while pos != -1:
            if pos + 24 <= len(blob):
                size = dword(blob, pos + 16)
                if 24 < size <= len(blob) - pos and blob[pos + 23] == 2:
                    found.append(blob[pos:pos + size])
            pos = blob.find(DRIVER.bytes_le, pos + 1)
    require(len(found) == 1, "Expected one embedded subpage HII list")
    hii, = found
    at, parts = 20, []
    while at < len(hii):
        size = dword(hii, at) & 0xffffff
        require(4 <= size <= len(hii) - at, "Invalid child HII package length")
        parts.append(hii[at:at + size])
        at += size
    require([p[3] for p in parts] == [2, 4, 4, 0xdf] and len(parts[-1]) == 4, "Subpage package set")
    forms = parts[0]
    nodes = instructions(forms)
    root = ((0x0e, CHILD),)
    form_scope = root + ((1, CHILD_FORM),)
    formsets = [raw for raw, _ in nodes.values() if raw[0] == 0x0e]
    child_forms = [(raw, parents) for raw, parents in nodes.values() if raw[0] == 1]
    require(len(formsets) == 1 and len(formsets[0]) == 39 and UUID(bytes_le=formsets[0][2:18]) == CHILD
            and struct.unpack_from("<HH", formsets[0], 18) == (2, 3)
            and formsets[0][22] == 1 and UUID(bytes_le=formsets[0][23:39]) == PLATFORM_SETUP
            and child_forms == [(struct.pack("<BBHH", 1, 0x86, CHILD_FORM, 2), root)],
            "Child formset, form or title mismatch")
    classes = [(raw, parents) for raw, parents in nodes.values()
               if raw[0] == 0x5f and raw[2:18] == IFR_TIANO.bytes_le and raw[18] == 3]
    require(len(classes) == 1 and classes[0][1] == root and word(classes[0][0], 19) == 0xa571,
            "Child IFR class mismatch")
    actionable = [(pos, raw, parents) for pos, (raw, parents) in nodes.items() if raw[0] in QUESTION_OPS]
    require(len(actionable) == 1, "Unexpected questions on child form")
    pos, raw, parents = actionable[0]
    require(raw[:2] == bytes((0x0c, 0x8f)) and struct.unpack_from("<HHHHHBH", raw, 2) ==
            (4, 3, ACTION, 0, 0xffff, 4, 0) and parents == form_scope
            and nodes[pos + len(raw)][0] == bytes((0x29, 2)), "Child ACTION ownership or fields differ")
    texts = {}
    for package in parts[1:-1]:
        lang, strings = language_table(package)
        require(lang not in texts and lang in LABELS and tuple(strings[1:]) == LABELS[lang], "Subpage labels")
        texts[lang] = {"page": strings[2], "action": strings[4], "status_tokens": strings[5:8]}
    require(texts.keys() == LABELS.keys(), "Child display languages")
    return {"driver_ffs": str(DRIVER), "depex_hii_database": str(DATABASE), "depex_hii_string": str(HII_STRING),
            "depex_operation": "AND", "ffs_pe_matches_efi": True,
            "hii_sha256": digest(hii), "formset": str(CHILD), "class": "0xa571", "form": hex(CHILD_FORM),
            "question": hex(ACTION), "action_ifr_offset": hex(pos), "action_flags": "INTERACTIVE",
            "action_occurrences": 1, "translations": texts}, len(forms)


def owner_entries(data, offset):
    count = dword(data, offset)
    positions = struct.unpack_from(f"<{count}I", data, offset + 4)
    first = 4 + 4 * count
    require(len(data) == offset + first + count * 20 and
            positions == tuple(range(first, first + count * 20, 20)), "Directory ownership table layout")
    return [(UUID(bytes_le=data[offset+p:offset+p+16]), dword(data, offset+p+16)) for p in positions]


def record(data, at):
    return (word(data, at + 12), word(data, at + 20), word(data, at + 22), word(data, at + 24),
            dword(data, at + 28), word(data, at + 32), word(data, at + 36), word(data, at + 38),
            *struct.unpack_from("<Qq", data, at + 40), word(data, at + 60))


def read_directory(factory, built, source, child):
    info, reloc, old_ifr, old_size, new_size = source
    child_info, child_size = child
    old, old_pages = directory(factory)
    new, new_pages = directory(built)
    require(len(old_pages) == 383 and len(new_pages) == 384 and old[:2] == new[:2]
            and factory[:0x30] == built[:0x30] and factory[0x48:old[1]] == built[0x48:new[1]],
            "A5710 directory header or page count differs")
    old_owners, owners = owner_entries(factory, old[6]), owner_entries(built, new[6])
    require(len(old_owners) == 11 and owners == old_owners + [(CHILD, 0xa571)]
            and all(guid != CHILD for guid, _ in old_owners), "Child owner and class")
    require(factory[old[3]:old[4]] == built[new[3]:new[4]] and factory[old[5]:old[6]] == built[new[5]:new[6]],
            "Original variable or auxiliary directory changed")
    lengths = built[new[4]:new[5]]
    require(dword(factory, old[4]) == old_size and dword(lengths, 0) == new_size
            and lengths[4:-8] == factory[old[4]+4:old[5]] and struct.unpack_from("<II", lengths, len(lengths)-8)
            == (child_size, 0xa571), "SPF package length/class directory")
    old_rows = {}
    original_count = 0
    link = None
    security_idx = None
    for index, (original, current) in enumerate(zip(old_pages, new_pages[:-1], strict=True)):
        owner, form, p, rows = original
        _, _, q, actual = current
        require(original[:2] == current[:2] and factory[p:p+28] == built[q:q+28],
                "Original page metadata")
        new_only = (owner, form) == (1, SECURITY)
        require(len(actual) == len(rows) + int(new_only), "Another original page's controls changed")
        require([r-old[2] for r in rows] == [r-new[2] for r in actual[:len(rows)]], "Control links or order")
        old_end = old_pages[index+1][2] if index+1 < len(old_pages) else old[2]
        new_end = new_pages[index+1][2]
        if not new_only:
            require(factory[p:old_end] == built[q:new_end], "Original encoded page descriptor")
        else:
            security_idx = index
            link = actual[-1]
            require([dword(factory, r+40) for r in rows] == old_ifr and len(old_ifr) == 15,
                    "Original Security's IFR and page controls differ")
            require([word(built, r+20) for r in actual[:15] if word(built, r+12) in (0x17, 0x18)] == [13, 13],
                    "Native Administrator/User SPF controls lost")
        for r in rows:
            require(r not in old_rows or old_rows[r] == owner, "Multiple owners of one control")
            old_rows[r] = owner
        original_count += len(rows)
    require(link is not None and security_idx == 4, "No unique native Security page")
    owner, form, cp, child_rows = new_pages[-1]
    require((owner, form, len(child_rows), word(built, cp+14)) == (11, CHILD_FORM, 1, 2),
            "New directory page owner, form, title or count")
    starts = sorted(old_rows)
    require(starts[0] == old[2], "Unexpected first control")
    for r, end in zip(starts, starts[1:] + [old[3]], strict=True):
        q = new[2] + r - old[2]
        size = end - r
        if old_rows[r] == 1:
            ref, cond = struct.unpack_from("<Qq", factory, r+40)
            target, displacement = struct.unpack_from("<Qq", built, q+40)
            require(target == reloc[ref] and target+displacement == reloc[ref+cond] and
                    factory[r:r+40] == built[q:q+40] and factory[r+56:end] == built[q+56:q+size],
                    "Original Setup control, opcode or condition link")
        else:
            require(factory[r:end] == built[q:q+size], "Original foreign control changed")
    row, = child_rows
    require(link-new[2] == old[3]-old[2] and row == link+64 and row+64 == new[3], "New row extents")
    require(record(built, link) == (REF, 1, security_idx, 0, 1, int(info["help"], 16), 15, 1,
                                   int(info["ifr_offset"], 16), 0, int(info["prompt"], 16)),
            "Parent REF type, destination lookup, title, owner or IFR location")
    native_ref, = [r for owner, form, _, rows in old_pages if (owner, form) == (1, 0x2714)
                   for r in rows if word(factory, r+12) == 0x056b]
    for begin, end in ((0, 12), (14, 22), (24, 32), (34, 36), (38, 40), (56, 60), (62, 64)):
        require(built[link+begin:link+end] == factory[native_ref+begin:native_ref+end],
                "Source descriptor differs from native cross-formset control layout")
    require(record(built, row) == (ACTION, 27, len(new_pages)-1, 0xffff, 0x21, 3, 0, owner,
                                  int(child_info["action_ifr_offset"], 16), 0, 4),
            "Subpage ACTION type, visibility, owner, callback or IFR location")
    require(not any(built[row:row+12] + built[row+14:row+20] + built[row+26:row+28] +
                    built[row+34:row+36] + built[row+56:row+60] + built[row+62:row+64]),
            "Unexpected storage, additional flags or defaults for child ACTION")
    return {"original_pages": len(old_pages), "pages": len(new_pages), "original_owners": len(old_owners),
            "owners": len(owners), "original_control_references": original_count,
            "unique_original_controls_preserved": len(old_rows), "native_setup_ifr_and_condition_links":
            sum(v == 1 for v in old_rows.values()), "security_index": security_idx, "security_controls": 16,
            "source_ref_row": hex(link), "source_destination_index": 0, "target_page_index": len(new_pages)-1,
            "target_owner_index": owner, "action_row": hex(row), "child_controls": 1}


def verify_components(stock_path, components):
    """Verify the four supplied byte strings, e.g. directly re-extracted from the completed CAP."""
    setup, stock_pages, browser = artifacts(Path(stock_path))
    components = {name: bytes(components[name]) for name in COMPONENTS}
    parent, spf, image, ffs = (components[name] for name in COMPONENTS)
    source = setup_resources(setup, parent)
    child = child_resources(image, ffs)
    return {"board": "ASUS Pro WS W890-SAGE", "project": "A5710", "version": "0603",
            "scope": "Static readback of the four supplied components. Runtime and capsule evidence are separate.",
            "stock_cap_sha256": METADATA["firmware"]["cap_sha256"], "stock_setup_sha256": digest(setup),
            "stock_amitse_sha256": digest(browser), "stock_page_directory_sha256": digest(stock_pages),
            "components": {name: {"bytes": len(data), "sha256": digest(data)} for name, data in components.items()},
            "setup": source[0], "subpage": child[0], "directory": read_directory(stock_pages, spf, source, child)}


def verify(stock_path, out):
    return verify_components(stock_path, {name: (out / name).read_bytes() for name in COMPONENTS})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--out", type=Path, required=True, help="Directory containing the four extracted components")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    result = verify(args.stock, args.out)
    args.report.write_bytes((json.dumps(result, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    print(f"A5710 0603 Setup, directory and subpage resources verified: {args.report}")

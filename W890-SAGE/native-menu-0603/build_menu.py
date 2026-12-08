"""Build paired Setup HII and AMITSESetupData resources from the pinned A5710 0603."""
import argparse
from pathlib import Path
import struct
import sys
from uuid import UUID

import pefile
from edk2basetools.AutoGen.UniClassObject import UniFileClassObject
from edk2basetools.Common.Misc import PathClass

BOARD = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BOARD / "oem-integration"))
from build_oem import HERE as OEM, LIB, build as build_oem
from native.verify_native import artifacts, native_pages, security_questions, u16, u24, u32
from verify_baseline import METADATA, package_at, require

HII = "A5710-0603-Setup.hii"
SPF = "A5710-0603-AMITSESetupData.spf"
SETUP = "A5710-0603-Setup-menu.pe"
SECURITY, SET = 0x271D, 0x70F2


def form_end(forms, form_id):
    scopes = []
    ends = []
    pos = 4
    while pos < len(forms):
        op, flags = forms[pos:pos + 2]
        size = flags & 0x7f
        require(2 <= size <= len(forms) - pos, "Invalid IFR extent")
        if op == 0x29:
            require(scopes and flags == 2, "Unmatched IFR END")
            if scopes.pop() == form_id:
                ends.append(pos)
        elif flags & 0x80:
            scopes.append(u16(forms, pos + 2) if op == 1 else None)
        pos += size
    require(not scopes and len(ends) == 1, "Expected exactly one target form")
    return ends[0]


def new_strings():
    uni = UniFileClassObject([PathClass(str(OEM / "Strings.uni"))])
    names = ("STR_W890_SET", "STR_W890_SET_HELP")
    texts = {}
    for lang, items in uni.OrderedStringList.items():
        by_name = {item.StringName: item.StringValue for item in items}
        texts[lang] = [by_name[name] for name in names]
        require(all(value.endswith("\0") and "\0" not in value[:-1] for value in texts[lang]),
                "Expected a single terminated string for each OEM token")
    require(set(texts) == {"en-US", "zh-chs"}, "Unexpected OEM languages")
    return texts


def length_header(package):
    return len(package).to_bytes(3, "little") + package[3:]


def extend_strings(package, texts):
    lang = package[46:package.index(0, 46)].decode("ascii")
    pos, last = u32(package, 8), 0
    while package[pos] != 0:
        op = package[pos]
        pos += 1
        if op == 0x21:  # EFI_HII_SIBT_SKIP2
            last += u16(package, pos)
            pos += 2
        else:
            require(op == 0x14, "Unexpected stock string encoding")
            while pos + 2 <= len(package) and package[pos:pos + 2] != bytes(2):
                pos += 2
            require(pos + 2 <= len(package), "Unterminated stock string")
            pos += 2
            last += 1
    require(pos + 1 == len(package) and last + 2 < 0x10000, "Unexpected string table end")
    if lang == "x-UEFI-AMI":
        extra = bytes.fromhex("21 02 00")  # Reserve the IDs in the private package.
    else:
        extra = b"".join(b"\x14" + value.encode("utf-16-le") for value in texts.get(lang, texts["en-US"]))
    return last + 1, length_header(package[:-1] + extra + b"\0")


def menu_resource(setup, compiled):
    forms = package_at(setup, "form_package", 2)
    start = METADATA["setup"]["form_package"]["pe_offset"] - 20
    stock = setup[start:start + u32(setup, start + 16)]
    require(stock[:16] == UUID(METADATA["setup"]["ffs_guid"]).bytes_le and stock[20:20+len(forms)] == forms,
            "Wrong native Setup package list")
    packages = []
    tokens = set()
    pos = 20 + len(forms)
    texts = new_strings()
    while stock[pos + 3] == 4:
        size = u24(stock, pos)
        require(48 <= size <= len(stock) - pos, "Invalid string package extent")
        first, extended = extend_strings(stock[pos:pos + size], texts)
        packages.append(extended)
        tokens.add(first)
        pos += size
    require(len(tokens) == 1 and len(packages) == 10 and stock[pos:] == bytes.fromhex("040000df"),
            "Mismatched native token ranges or END package")
    prompt = tokens.pop()
    q = security_questions(compiled)[SET]
    at = q["ifr_offset"]
    require(compiled[at:at + 2] == b"\x0c\x8f" and compiled[at+15:at+17] == b"\x29\x02"
            and (q["prompt"], u16(compiled, at + 4)) == (2, 3), "Unexpected compiled set/change ACTION")
    action = bytearray(compiled[at:at + 17])
    struct.pack_into("<HH", action, 2, prompt, prompt + 1)
    insert = form_end(forms, SECURITY)
    new_forms = length_header(forms[:insert] + action + forms[insert:])
    body = new_forms + b"".join(packages) + stock[pos:]
    return stock[:16] + struct.pack("<I", len(body) + 20) + body, forms, insert, len(action), prompt


def page_resource(stock, forms, insert, growth, prompt):
    pages = native_pages(stock)
    security, = [p for p in pages if p["form"] == SECURITY and p["owner"] == 1]
    rows = security["controls"]
    table, controls, variables, lengths = (u32(stock, k) for k in (0x2c, 0x30, 0x34, 0x38))
    page = u32(stock, table + 4 + 4 * security["index"])
    slot = page + 32 + 4 * len(rows)
    require(len(rows) == 15 and slot + 4 == u32(stock, table + 8 + 4 * security["index"])
            and stock[slot:slot+4] == bytes(4), "Security page has no free aligned slot")
    require((u32(stock, lengths), u32(stock, lengths + 4)) == (len(forms), 1),
            "Unexpected Setup form-package association")
    # Start from a registered stock ACTION of this page. The new control is an
    # unconditional peer and owns a new ordinal, question, IFR offset and tokens.
    source, = [r for r in rows if u16(stock, r + 12) == 0x271e]
    row = bytearray(stock[source:source + 64])
    require(u16(row, 20) == 27 and u16(row, 22) == security["index"] and u16(row, 38) == security["owner"],
            "Unexpected stock ACTION layout")
    struct.pack_into("<H", row, 12, SET)
    # The stock status row has a two-tick refresh period in flags byte 1.
    # Set/change is a user action and has no periodic refresh.
    require(row[28:32] == bytes.fromhex("21 02 00 00"), "Unexpected ACTION flags")
    row[29] = 0
    struct.pack_into("<H", row, 32, prompt + 1)
    struct.pack_into("<H", row, 36, len(rows))
    struct.pack_into("<Qq", row, 40, insert, 0)
    struct.pack_into("<H", row, 60, prompt)
    result = bytearray(stock)
    struct.pack_into("<I", result, page + 28, len(rows) + 1)
    struct.pack_into("<I", result, slot, variables - controls)
    # Offsets in the control's owner IFR are distinct from offsets in the SPF.
    # Condition displacements are relative to their control's opcode.
    owned = {r for p in pages if p["owner"] == security["owner"] for r in p["controls"]}
    for r in owned:
        old, delta = struct.unpack_from("<Qq", stock, r + 40)
        require(old < len(forms), "Control points outside Setup IFR")
        new = old + (growth if old >= insert else 0)
        target = old + delta
        require(0 <= target < len(forms), "Invalid relative condition")
        new_target = target + (growth if target >= insert else 0)
        struct.pack_into("<Qq", result, r + 40, new, new_target - new)
    struct.pack_into("<I", result, lengths, len(forms) + growth)
    # The control section grows at its end. All following sections move together
    # and keep their own relative index tables unchanged.
    for field in range(0x34, 0x48, 4):
        struct.pack_into("<I", result, field, u32(stock, field) + len(row))
    result[variables:variables] = row
    return result


def setup_resource_image(stock, hii):
    """Replace the sole PE resource. All section RVAs and executable bytes stay fixed."""
    pe = pefile.PE(data=stock)
    section, reloc = pe.sections[-2:]
    resource, = pe.DIRECTORY_ENTRY_RESOURCE.entries
    item, = resource.directory.entries
    language, = item.directory.entries
    leaf = language.data.struct
    require(str(resource.name) == "HII" and section.Name.rstrip(b"\0") == b".rsrc"
            and reloc.Name.rstrip(b"\0") == b".reloc" and reloc.PointerToRawData + reloc.SizeOfRawData == len(stock)
            and section.PointerToRawData + section.SizeOfRawData == reloc.PointerToRawData,
            "Unexpected resource or relocation section layout")
    start = pe.get_offset_from_rva(leaf.OffsetToData)
    end = reloc.PointerToRawData
    old_size = u32(stock, start + 16)
    require(start == METADATA["setup"]["form_package"]["pe_offset"] - 20 and old_size <= leaf.Size
            and not any(stock[start + old_size:end]), "Unexpected trailing PE resource data")
    require(not pe.FILE_HEADER.PointerToSymbolTable and not pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size
            and all(entry.struct.PointerToRawData < end for entry in pe.DIRECTORY_ENTRY_DEBUG),
            "Unexpected file-relative PE payload")
    def align(value, multiple):
        return (value + multiple - 1) // multiple * multiple

    leaf_size = align(len(hii), 2)
    virtual_size = align(start - section.PointerToRawData + leaf_size, 8)
    raw_size = align(virtual_size, pe.OPTIONAL_HEADER.FileAlignment)
    require(section.VirtualAddress + align(virtual_size, pe.OPTIONAL_HEADER.SectionAlignment) <= reloc.VirtualAddress,
            "HII exceeds the resource section's RVA range")
    change = raw_size - section.SizeOfRawData
    result = bytearray(stock[:start] + hii)
    result.extend(bytes(section.PointerToRawData + raw_size - len(result)))
    result.extend(stock[end:])
    for owner, field, value in (
        (leaf, "Size", leaf_size), (section, "Misc_VirtualSize", virtual_size),
        (pe.OPTIONAL_HEADER.DATA_DIRECTORY[2], "Size", virtual_size), (section, "SizeOfRawData", raw_size),
        (reloc, "PointerToRawData", end + change),
        (pe.OPTIONAL_HEADER, "SizeOfInitializedData", pe.OPTIONAL_HEADER.SizeOfInitializedData + change),
    ):
        struct.pack_into("<I", result, owner.get_field_absolute_offset(field), value)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("stock", "zig", "vfr", "work", "out"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    setup, pages, _ = artifacts(args.stock)
    work = args.work.resolve() / "oem"
    result = build_oem(args.zig.resolve(), args.vfr.resolve(), args.stock, work)
    require((work / LIB).read_bytes() == (OEM / LIB).read_bytes(), "Policy library differs from baseline")
    hii, forms, insert, growth, prompt = menu_resource(setup, (work / "ReviewForm.hpk").read_bytes())
    spf = page_resource(pages, forms, insert, growth, prompt)
    image = setup_resource_image(setup, hii)
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / HII).write_bytes(hii)
    (args.out / SPF).write_bytes(spf)
    (args.out / SETUP).write_bytes(image)
    print(f"{HII}: {len(hii)} bytes; {SPF}: {len(spf)} bytes; {SETUP}: {len(image)} bytes; "
          f"OEM library: {result['sha256']}")


if __name__ == "__main__":
    main()

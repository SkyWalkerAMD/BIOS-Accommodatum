"""Read the W890E-SAGE SE 0603 Setup package from the stock CAP or its ZIP."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import struct
import sys
from uuid import UUID
import zipfile


CAP_NAME = "Pro-WS-W890E-SAGE-SE-ASUS-0603.CAP"
CAP_LENGTH = 67_112_960
CAP_SHA = "c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1"
SETUP_GUID = UUID("899407d7-99fe-43d8-9a21-79ec328cac21")
TSE_GUID = UUID("b1da0adf-4f77-4070-a88e-bffe1c60529a")
LZMA_GUID = UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf")
FORMSET = UUID("7b59104a-c00d-4158-87ff-f04d6396a915")
SETUP_SHA = "c1cf9d755c2ea043d44f19fdf4009cf8b12b03f85e8939034de19ee18251b72e"
TSE_SHA = "43f80bf738e0b1101431b7319a8a9c0060655e708f22f5b6379620aee862e6fe"
PACKAGE_SHA = "75a727401471a17eeec7d8f96547332faf38a58dfae30750a1f81117a230b4fa"
FORMS_SHA = "0111abd4e9914a32b865fc95af15990687a9d05f984df533c30e028e38cbba2f"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def u24(data, offset):
    return int.from_bytes(data[offset:offset + 3], "little")


def u16(data, offset):
    return struct.unpack_from("<H", data, offset)[0]


def read_cap(path):
    path = Path(path)
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as archive:
            members = [item for item in archive.infolist()
                       if item.filename.rsplit("/", 1)[-1].upper() == CAP_NAME.upper()]
            require(len(members) == 1 and members[0].file_size == CAP_LENGTH,
                    "Expected one W890E-SAGE SE 0603 capsule of the stock length")
            data = archive.read(members[0])
    else:
        require(path.stat().st_size == CAP_LENGTH, "Unexpected capsule length")
        data = path.read_bytes()
    require(sha(data) == CAP_SHA, "Capsule SHA-256 differs from W890E-SAGE SE 0603")
    return data


def expand(section):
    require(section[3] == 2 and section[4:20] == LZMA_GUID.bytes_le
            and u16(section, 20) == 24 and len(section) == u24(section, 0),
            "Unexpected GUID-defined LZMA section")
    return lzma.decompress(section[24:], format=lzma.FORMAT_ALONE)


def sections(data):
    at = 0
    while at < len(data):
        size = u24(data, at)
        require(4 <= size <= len(data) - at, "Invalid firmware section length")
        yield data[at:at + size]
        at = (at + size + 3) & ~3


def driver(expanded, at, guid, expected_hash):
    require(expanded[at:at + 16] == guid.bytes_le and expanded[at + 18] == 7,
            "Expected an EFI driver FFS file with the stock GUID")
    size = u24(expanded, at + 20)
    images = []
    for section in sections(expanded[at + 24:at + size]):
        if section[3] == 2:
            images.extend(sub[4:] for sub in sections(expand(section)) if sub[3] == 0x10)
        elif section[3] == 0x10:
            images.append(section[4:])
    require(len(images) == 1 and sha(images[0]) == expected_hash, "Driver PE32 digest mismatch")
    return images[0]


def packages(data):
    pos = 20  # EFI_HII_PACKAGE_LIST_HEADER
    while pos < len(data):
        length = u24(data, pos)
        require(4 <= length <= len(data) - pos, "Invalid HII package length")
        yield data[pos:pos + length]
        pos += length


def english_tokens(strings, wanted):
    pos = struct.unpack_from("<I", strings, 8)[0]
    titles = {}
    for token in range(1, max(wanted) + 1):
        require(strings[pos] == 0x14, "Unexpected stock English string block")
        start = pos + 1
        end = start
        while end + 2 <= len(strings) and strings[end:end + 2] != b"\x00\x00":
            end += 2
        require(end + 2 <= len(strings), "Unterminated English string")
        if token in wanted:
            titles[token] = strings[start:end].decode("utf-16-le")
        pos = end + 2
    return titles


def menus(forms, english):
    require(forms[4] == 0x0E and forms[6:22] == FORMSET.bytes_le, "Unexpected Setup formset")
    declarations, links, credentials = {}, [], []
    parents = []
    pos = 4
    expected_forms = {0x2712: "Main", 0x2713: "Ai Tweaker", 0x271D: "Security"}
    expected_questions = {0x271E: "Administrator Password", 0x271F: "User Password",
                          0x17: "Administrator Password", 0x18: "User Password"}
    while pos < len(forms):
        op, header = forms[pos:pos + 2]
        length = header & 0x7F
        require(2 <= length <= len(forms) - pos, "Malformed IFR opcode")
        item = forms[pos:pos + length]
        pos += length
        if op == 0x29:  # EFI_IFR_END
            require(parents, "Unmatched IFR end")
            parents.pop()
            continue
        current = parents[-1] if parents else None
        if op == 1:  # EFI_IFR_FORM
            current = u16(item, 2)
            if current in expected_forms:
                require(current not in declarations, "Duplicate form")
                declarations[current] = u16(item, 4)
        elif op == 0x0F and length >= 15 and u16(item, 13) in (0x2713, 0x271D):
            links.append((u16(item, 13), u16(item, 6), u16(item, 2)))
        elif op in (8, 12) and current == 0x271D:  # PASSWORD and ACTION
            question = u16(item, 6)
            if question in expected_questions:
                credentials.append((question, op, u16(item, 2)))
        if header & 0x80:
            parents.append(current)
    require(not parents and declarations.keys() == expected_forms.keys(), "Missing stock form")
    require({(form, qid) for form, qid, _ in links}.issuperset({(0x2713, 3), (0x271D, 0x12)}),
            "Missing stock menu reference")
    require(sorted((q, op) for q, op, _ in credentials) == [(0x17, 8), (0x18, 8), (0x271E, 12), (0x271F, 12)],
            "Unexpected stock platform password fields or actions")
    titles = english_tokens(english, set(declarations.values()) | {token for _, _, token in credentials}
                            | {token for _, _, token in links})
    require(all(titles[token] == expected_forms[form] for form, token in declarations.items())
            and all(titles[token] == expected_questions[qid] for qid, _, token in credentials),
            "Unexpected stock menu or password title")
    return {
        "forms": {f"0x{form:04x}": titles[token] for form, token in sorted(declarations.items())},
        "references": [{"form": f"0x{form:04x}", "qid": f"0x{qid:04x}", "title": titles[token]}
                       for form, qid, token in links],
        "platform_password_controls": [{"qid": f"0x{qid:04x}", "opcode": "PASSWORD" if op == 8 else "ACTION",
                                       "title": titles[token]} for qid, op, token in credentials],
    }


def stock_drivers(path):
    cap = read_cap(path)
    offset = 0x1841090  # Pinned to the complete CAP digest above.
    expanded = expand(cap[offset:offset + u24(cap, offset)])
    require(len(expanded) == 27_533_328, "Unexpected stock firmware volume length")
    return (driver(expanded, 0x129408, SETUP_GUID, SETUP_SHA),
            driver(expanded, 0x19000F0, TSE_GUID, TSE_SHA))


def package_profile(setup, tse):
    at = setup.index(SETUP_GUID.bytes_le)
    length = struct.unpack_from("<I", setup, at + 16)[0]
    package = setup[at:at + length]
    require(sha(package) == PACKAGE_SHA, "Setup HII package-list SHA-256 mismatch")
    parts = list(packages(package))
    require(parts[0][3] == 2 and sha(parts[0]) == FORMS_SHA and parts[-1] == b"\x04\0\0\xdf",
            "Unexpected Setup forms or end package")
    languages = {p[46:p.index(0, 46)].decode("ascii"): p for p in parts if p[3] == 4}
    report = {
        "model": "ASUS Pro WS W890E-SAGE SE", "version": "0603", "input": "stock",
        "cap_bytes": CAP_LENGTH, "cap_sha256": CAP_SHA, "setup_pe_sha256": sha(setup),
        "amitse_pe_sha256": sha(tse), "hii_package_list_bytes": len(package),
        "hii_package_list_sha256": sha(package), "forms_sha256": sha(parts[0]),
        "languages": list(languages), **menus(parts[0], languages["en-US"]),
    }
    return package, report


def stock_packages(path):
    return package_profile(*stock_drivers(path))[0]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path)
    parser.add_argument("--package-out", type=Path, help="write verified HII bytes for the OVMF fixture")
    parser.add_argument("--setup-out", type=Path, help="write verified stock Setup PE data for the test fixture")
    parser.add_argument("--tse-out", type=Path, help="write verified stock AMITSE PE data for the test fixture")
    parser.add_argument("--report", type=Path, help="also write the readback report as UTF-8 JSON")
    args = parser.parse_args()
    try:
        paths = [path.resolve() for path in (args.firmware, args.package_out, args.setup_out,
                                              args.tse_out, args.report) if path is not None]
        if len(set(paths)) != len(paths) or any(
                a.exists() and b.exists() and a.samefile(b)
                for i, a in enumerate(paths) for b in paths[i + 1:]):
            raise ValueError("The stock input and output files must have distinct paths")
        setup, tse = stock_drivers(args.firmware)
        package, report = package_profile(setup, tse)
        result = json.dumps(report, indent=2) + "\n"
        if args.package_out:
            args.package_out.write_bytes(package)
        if args.setup_out:
            args.setup_out.write_bytes(setup)
        if args.tse_out:
            args.tse_out.write_bytes(tse)
        if args.report:
            args.report.write_text(result, encoding="utf-8")
        print(result, end="")
    except (ValueError, OSError, KeyError, zipfile.BadZipFile, lzma.LZMAError, struct.error) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()

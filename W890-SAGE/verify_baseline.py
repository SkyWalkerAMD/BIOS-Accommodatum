"""Read the exact Pro WS W890-SAGE 0603 stock capsule and verify its native menus."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import struct
import sys
from uuid import UUID
import zipfile


TRACK = Path(__file__).resolve().parent
METADATA = json.loads((TRACK / "baseline.json").read_text(encoding="utf-8"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stock_cap(path):
    meta = METADATA["firmware"]
    if path.suffix.lower() == ".zip":
        require(path.stat().st_size == meta["zip_bytes"], "Stock ZIP size mismatch.")
        with path.open("rb") as stream:
            require(hashlib.file_digest(stream, "sha256").hexdigest() == meta["zip_sha256"], "Stock ZIP SHA-256 mismatch.")
        with zipfile.ZipFile(path) as package:
            entry = package.getinfo(meta["cap_name"])
            require(entry.file_size == meta["cap_bytes"], "Stock ZIP member size mismatch.")
            cap = package.read(entry)
    else:
        require(path.stat().st_size == meta["cap_bytes"], "Stock CAP size mismatch.")
        cap = path.read_bytes()
    require(digest(cap) == meta["cap_sha256"], "CAP SHA-256 does not identify the approved Pro WS W890-SAGE 0603 baseline.")
    return cap


def unpack_setup(cap):
    meta = METADATA["setup"]
    offset = meta["guided_section_cap_offset"]
    size = int.from_bytes(cap[offset:offset + 3], "little")
    require(size == meta["guided_section_bytes"] and cap[offset + 3] == 2, "Unexpected guided section.")
    require(UUID(bytes_le=cap[offset + 4:offset + 20]) == UUID(meta["compression_guid"]), "Unexpected compression format.")
    data_offset = struct.unpack_from("<H", cap, offset + 20)[0]
    require(data_offset == 24, "Unexpected guided section data offset.")
    expanded = lzma.decompress(cap[offset + data_offset:offset + size], format=lzma.FORMAT_ALONE)
    require(len(expanded) == meta["expanded_bytes"], "Expanded firmware length mismatch.")
    start = meta["pe_offset_in_expanded"]
    pe = expanded[start:start + meta["pe_bytes"]]
    require(digest(pe) == meta["pe_sha256"], "Setup PE SHA-256 mismatch.")
    return pe


def package_at(pe, key, kind):
    spec = METADATA["setup"][key]
    start = spec["pe_offset"]
    data = pe[start:start + spec["bytes"]]
    require(data[3] == kind and int.from_bytes(data[:3], "little") == len(data), "HII package header mismatch.")
    require(digest(data) == spec["sha256"], "HII package SHA-256 mismatch.")
    return data


def english_names(strings, wanted):
    require(strings[46:52] == b"en-US\0", "Unexpected HII package language.")
    cursor = struct.unpack_from("<I", strings, 8)[0]
    labels = {}
    # This pinned package uses consecutive uncompressed UCS-2 tokens through
    # the last requested title. A different block encoding must be reviewed.
    for token in range(1, max(wanted) + 1):
        require(cursor < len(strings) and strings[cursor] == 0x14, "Unexpected HII string block.")
        start = cursor + 1
        cursor = start
        while cursor + 2 <= len(strings) and strings[cursor:cursor + 2] != b"\0\0":
            cursor += 2
        require(cursor + 2 <= len(strings), "Unterminated HII string.")
        if token in wanted:
            labels[token] = strings[start:cursor].decode("utf-16-le")
        cursor += 2
    return labels


def inspect_menus(pe):
    meta = METADATA["setup"]
    forms = package_at(pe, "form_package", 0x02)
    strings = package_at(pe, "english_package", 0x04)
    require(forms[4] == 0x0E and UUID(bytes_le=forms[6:22]) == UUID(meta["formset_guid"]), "Setup formset mismatch.")
    labels = english_names(strings, {row["title_token"] for row in meta["menus"]})
    menus = []
    for row in meta["menus"]:
        declaration = row["declaration_pe_offset"] - meta["form_package"]["pe_offset"]
        link = row["reference_pe_offset"] - meta["form_package"]["pe_offset"]
        require(forms[declaration:declaration + 2] == b"\x01\x86", "Expected a scoped IFR FORM.")
        declared_id, title = struct.unpack_from("<HH", forms, declaration + 2)
        require(forms[link:link + 2] == b"\x0f\x0f", "Expected an IFR REF.")
        ref_title = struct.unpack_from("<H", forms, link + 2)[0]
        ref_id = struct.unpack_from("<H", forms, link + 13)[0]
        question = struct.unpack_from("<H", forms, link + 6)[0]
        require(declared_id == ref_id == row["form_id"], "Form declaration and link differ.")
        require(title == ref_title == row["title_token"] and labels[title] == row["title"], "Menu title mismatch.")
        require(question == row["ref_question_id"], "Unexpected link question ID.")
        menus.append({"title": labels[title], "form_id": hex(ref_id), "reference_question_id": hex(question)})
    return menus


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path, nargs="?", default=TRACK / "baseline" / METADATA["firmware"]["zip_name"])
    args = parser.parse_args()
    try:
        cap = stock_cap(args.firmware)
        menus = inspect_menus(unpack_setup(cap))
    except (OSError, KeyError, ValueError, zipfile.BadZipFile, lzma.LZMAError, struct.error) as exc:
        print(json.dumps({"accepted": False, "error": str(exc)}, ensure_ascii=True), file=sys.stderr)
        return 1
    print(json.dumps({"accepted": True, "model": METADATA["model"], "version": METADATA["version"],
                      "cap_sha256": digest(cap), "menus": menus, "hardware_tested": False}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())

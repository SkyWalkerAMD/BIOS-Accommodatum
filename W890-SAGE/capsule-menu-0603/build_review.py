"""Package the 2165297 A5710 menu resources in the factory 0603 capsule for offline review."""
import argparse
import json
import lzma
import os
from pathlib import Path
import struct
import sys
import tempfile
from uuid import UUID

BOARD = Path(__file__).resolve().parents[1]
MENU = BOARD / "native-menu-0603"
sys.path.insert(0, str(BOARD))
from native.verify_native import PAGE_DATA, DEFAULT_INPUT, expand_guided, u16, u24, u32, u64
from verify_baseline import METADATA, digest, require, stock_cap

NAME = "A5710-0603-MENU-OFFLINE-REVIEW.CAP"
OUTER = 0x1841000
FV_BYTES = 0x630000
CONTAINER = UUID("9e21fd93-9c72-4c15-8c4b-e77f1db2d792")
SETUP = UUID(METADATA["setup"]["ffs_guid"])
PAGES = UUID(PAGE_DATA)
SECTION_GUID = UUID(METADATA["setup"]["compression_guid"]).bytes_le
FILTER = {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 24, "lc": 3, "lp": 0, "pb": 2,
          "mode": lzma.MODE_NORMAL, "mf": lzma.MF_BT4, "nice_len": 64}


def align(n, a):
    return (n + a - 1) & -a


def inventory(fv):
    """Walk the pinned erase-polarity-one volumes; all their files have standard headers."""
    h = u16(fv, 48)
    require(fv[40:44] == b"_FVH" and u64(fv, 32) == len(fv) and h == 72 and
            sum(struct.unpack_from("<36H", fv)) & 0xffff == 0 and
            u32(fv, 56) * u32(fv, 60) == len(fv), "FV header, checksum or block map")
    off = align(h, 8)
    rows = []
    while off + 24 <= len(fv) and fv[off:off+24] != b"\xff" * 24:
        header = fv[off:off+24]
        size = u24(header, 20)
        require(header[19] == 0 and header[17] == 0xaa and header[23] == 0xf8 and
                (sum(header) - header[17] - header[23]) & 255 == 0, "Unexpected FFS attributes or checksum")
        end = off + size
        following = align(end, 8)
        require(24 <= size < 0xffffff and following <= len(fv) and
                fv[end:following] == b"\xff" * (following-end), "FFS span or alignment")
        rows.append((UUID(bytes_le=header[:16]), off, fv[off:end]))
        off = following
    require(fv[off:] == b"\xff" * (len(fv)-off), "Unexpected occupied FV tail")
    return rows


def guid_file(rows, guid):
    found = [(off, file) for name, off, file in rows if name == guid]
    require(len(found) == 1, "Expected one FFS for " + str(guid))
    return found[0]


def make_file(template, body):
    header = bytearray(template[:24])
    size = 24 + len(body)
    require(size < 0xffffff and header[19] == 0, "Unsupported FFS encoding")
    header[20:23] = size.to_bytes(3, "little")
    header[16] = 0
    header[16] = (header[17] + header[23] - sum(header)) & 255
    return bytes(header) + body


def replace_section(stream, kind, old_payload, new_payload):
    data = bytearray()
    pos = matches = 0
    while pos < len(stream):
        size = u24(stream, pos)
        require(4 <= size < 0xffffff and pos+size <= len(stream), "Invalid section")
        section = stream[pos:pos+size]
        if section[3] == kind:
            require(section[4:] == old_payload, "Stock section content differs")
            section = (len(new_payload)+4).to_bytes(3, "little") + bytes([kind]) + new_payload
            matches += 1
        data.extend(section)
        pos += size
        if pos < len(stream):
            next_pos = align(pos, 4)
            require(stream[pos:next_pos] == bytes(next_pos-pos), "Section alignment")
            data.extend(bytes(-len(data) % 4))
            pos = next_pos
    require(matches == 1, "Missing or duplicate target section")
    return bytes(data)


def compress_guided(template, plain, compression_filter=None):
    require(template[3:20] == b"\x02"+SECTION_GUID and template[20:24] == b"\x18\0\x01\0" and
            template[24:29] == bytes.fromhex("5d 00 00 00 01"), "Unexpected guided LZMA format")
    encoded = lzma.compress(plain, format=lzma.FORMAT_ALONE, filters=[compression_filter or FILTER])
    require(encoded[:5] == template[24:29], "LZMA properties differ")
    result = (len(encoded)+24).to_bytes(3, "little") + template[3:24] + encoded[:5]
    result += len(plain).to_bytes(8, "little") + encoded[13:]
    require(expand_guided(result) == plain, "Guided-section compression round trip")
    return result


def assemble(stock, setup_pe, page_data, original_setup, original_pages, *, page_filter=None):
    outer = stock[OUTER:OUTER+FV_BYTES]
    outer_files = inventory(outer)
    parent_off, parent = guid_file(outer_files, CONTAINER)
    section = parent[24:]
    require(parent[18] == 0x0b and OUTER+parent_off+24 == METADATA["setup"]["guided_section_cap_offset"]
            and len(section) == METADATA["setup"]["guided_section_bytes"], "Wrong A5710 DXE container")
    raw = expand_guided(section)
    require(raw[:12] == bytes.fromhex("0800001900000000ffffff17") and u32(raw, 12) == len(raw)-8,
            "Wrong extended FV_IMAGE section")
    inner = raw[16:]
    files = inventory(inner)
    _, setup_file = guid_file(files, SETUP)
    _, pages_file = guid_file(files, PAGES)
    require((setup_file[18], pages_file[18]) == (7, 2), "Target FFS types")
    setup_body = replace_section(setup_file[24:], 0x10, original_setup, setup_pe)
    old_packed = pages_file[24:]
    pages_stream = replace_section(expand_guided(old_packed), 0x18,
                                   PAGES.bytes_le+original_pages, PAGES.bytes_le+page_data)
    replacements = {SETUP: make_file(setup_file, setup_body),
                    PAGES: make_file(pages_file, compress_guided(old_packed, pages_stream, page_filter))}
    rebuilt = bytearray(inner[:files[0][1]])
    for guid, _, original in files:
        rebuilt.extend(replacements.get(guid, original))
        rebuilt.extend(b"\xff" * (-len(rebuilt) % 8))
    require(len(rebuilt) <= len(inner), "Updated files exceed the original inner FV")
    rebuilt.extend(b"\xff" * (len(inner)-len(rebuilt)))
    packed_parent = make_file(parent, compress_guided(section, raw[:16]+rebuilt))
    # Keep each following physical FFS at its factory offset with a PI padding file.
    slot = align(len(parent), 8)
    used = align(len(packed_parent), 8)
    gap = slot - used
    require(gap >= 24 and outer_files[0][2][18] == 0xf0, "No room for an aligned outer padding file")
    padding = make_file(outer_files[0][2], b"\xff" * (gap-24))
    data = bytearray(stock)
    begin = OUTER + parent_off
    data[begin:begin+slot] = packed_parent + b"\xff" * (used-len(packed_parent)) + padding
    require(len(data) == len(stock), "Capsule length changed")
    return data


def build(source, output):
    from native.verify_native import artifacts
    recorded = (MENU / "readback.json").read_bytes().replace(b"\r\n", b"\n")
    require(digest(recorded) == "8c63dbc54c64b11a4a0a10120a98b519a5289c3959d66c5738cbc1544cbcb799",
            "Wrong 2165297 readback manifest")
    outputs = json.loads(recorded)["outputs"]
    pe_name, spf_name = "A5710-0603-Setup-menu.pe", "A5710-0603-AMITSESetupData.spf"
    pe, spf = ((MENU / n).read_bytes() for n in (pe_name, spf_name))
    require(digest(pe) == outputs[pe_name]["sha256"] and digest(spf) == outputs[spf_name]["sha256"],
            "Resource input differs from 2165297")
    stock = stock_cap(source)
    original_setup, original_pages, _ = artifacts(source)
    result = assemble(stock, pe, spf, original_setup, original_pages)
    output.mkdir(parents=True, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(dir=output, delete=False)
    temporary = Path(tmp.name)
    try:
        with tmp:
            tmp.write(result)
        os.replace(temporary, output / NAME)
    finally:
        temporary.unlink(missing_ok=True)
    return output / NAME


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=DEFAULT_INPUT)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    path = build(args.stock, args.out)
    print(digest(path.read_bytes()), path.name)

"""Read the three unmodified W890-SAGE 0603 components and their PI dependency expressions."""
from pathlib import Path
import lzma
import struct
import sys
from uuid import UUID

BOARD = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(BOARD))
from verify_baseline import METADATA, digest, require, stock_cap

DEFAULT_CAP = BOARD / "baseline" / METADATA["firmware"]["zip_name"]
HOB = UUID("7650a0f2-0d91-4b0c-923b-bdcf22d16435")
DATA_PROTOCOL = UUID("83e72b1e-6842-407c-96c3-6bdee8255034")
FUNCTION_PROTOCOL = UUID("fd480a76-b134-4ef7-adfe-b0e054639807")
PCD = UUID("01f34d25-4de2-23ad-3ff3-36353ff323f1")
PEIM_GUID = UUID("c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f")
FIRST_DXE = UUID("fe9af6aa-17f9-4a67-b009-e37579385de5")
SECOND_DXE = UUID("56d60ee4-5ccf-485c-bbbb-fedae2b24146")


def u16(data, pos):
    return struct.unpack_from("<H", data, pos)[0]


def u32(data, pos):
    return struct.unpack_from("<I", data, pos)[0]


def u24(data, pos):
    return int.from_bytes(data[pos:pos + 3], "little")


def ffs(volume, pos, guid, kind):
    length = u24(volume, pos + 20)
    data = volume[pos:pos + length]
    require(length == len(data) and data[:16] == guid.bytes_le and data[18] == kind
            and data[23] == 0xf8 and (sum(data[:24]) - data[17] - data[23]) % 256 == 0, "FFS identity")
    result = {}
    p = 24
    while p < len(data):
        n = u24(data, p)
        require(4 <= n <= len(data) - p, "Bad FFS section")
        result[data[p + 3]] = data[p + 4:p + n]
        p = (p + n + 3) & ~3
    return result


def main_fv(cap):
    meta = METADATA["setup"]
    pos = meta["guided_section_cap_offset"]
    return lzma.decompress(cap[pos + 24:pos + meta["guided_section_bytes"]], format=lzma.FORMAT_ALONE)


def component_sections(cap, volume=None):
    if volume is None:
        volume = main_fv(cap)
    producer = ffs(cap, 0x3ea1768, PEIM_GUID, 6)
    data_dxe = ffs(volume, 0x181e118, FIRST_DXE, 7)
    fn_dxe = ffs(volume, 0x18203c8, SECOND_DXE, 7)
    require(producer[0x1b] == b"\x02" + PCD.bytes_le + b"\x08", "PE32 PEIM dependency")
    pcd_dxe = UUID("13a3f0f6-264a-3ef0-f2e0-dec512342f34")
    require(data_dxe[0x13] == b"\x02" + pcd_dxe.bytes_le + b"\x08", "Data DXE dependency")
    require(fn_dxe[0x13] == b"\x02" + pcd_dxe.bytes_le + b"\x02" + DATA_PROTOCOL.bytes_le + b"\x03\x08",
            "Interface DXE dependencies")
    require(digest(producer[0x10]) == "b7bf3681d12372b50dc7462c638651cfa9fe874364b25b8f0c07037a43d6c067", "PEIM image")
    require(digest(data_dxe[0x10]) == "19262570fe26127af7513529baa0778b81a89f2a818275849c10860c35d465d3", "Data DXE")
    require(digest(fn_dxe[0x10]) == "08976ac2896c362c4d86203ebdd0bb3fb036c175a0abb092ac76d99cf16e0f57", "Interface DXE")
    return producer, data_dxe, fn_dxe


def load(path):
    return tuple(sections[0x10] for sections in component_sections(stock_cap(path)))


def pe_image(raw):
    pos = u32(raw, 0x3c)
    require(raw[pos:pos + 4] == b"PE\0\0", "Expected PE")
    opt = pos + 24
    x64 = u16(raw, opt) == 0x20b
    base = struct.unpack_from("<Q" if x64 else "<I", raw, opt + (24 if x64 else 28))[0]
    image = bytearray(u32(raw, opt + 56))
    header = u32(raw, opt + 60)
    image[:header] = raw[:header]
    table = opt + u16(raw, pos + 20)
    for i in range(u16(raw, pos + 6)):
        at = table + i * 40
        va, n, off = struct.unpack_from("<III", raw, at + 12)
        require(va + n <= len(image) and off + n <= len(raw), "Invalid PE section")
        image[va:va + n] = raw[off:off + n]
    return base, u32(raw, opt + 16), bytes(image)

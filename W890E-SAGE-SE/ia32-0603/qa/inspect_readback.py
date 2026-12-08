"""Read the stock FFS, the expanded OVMF volume, and a stopped guest's PI HOB chain."""
import hashlib
import lzma
import struct
from uuid import UUID


PEIM = UUID("c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f").bytes_le
TARGET = UUID("7650a0f2-0d91-4b0c-923b-bdcf22d16435").bytes_le
LZMA = UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf").bytes_le
FS = UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def u24(data, offset):
    return int.from_bytes(data[offset:offset + 3], "little")


def stock_files(cap, manifest):
    files = {}
    identities = {}
    for row in manifest["images"]:
        if UUID(row["ffs_guid"]).bytes_le != PEIM:
            continue
        offset = int(row["ffs_cap_offset"], 16)
        size = u24(cap, offset + 20)
        ffs = cap[offset:offset + size]
        require(24 <= size < 0xffffff and len(ffs) == size and ffs[:16] == PEIM and ffs[18] == 6,
                "Unexpected stock FFS identity or extent")
        require((sum(ffs[:24]) - ffs[17] - ffs[23]) & 255 == 0 and sha(ffs) == row["ffs_sha256"],
                "Stock FFS checksum or SHA-256 mismatch")
        pos = 24
        images = []
        while pos < len(ffs):
            n = u24(ffs, pos)
            require(4 <= n <= len(ffs) - pos, "Invalid original FFS section")
            section = ffs[pos + 4:pos + n]
            if ffs[pos + 3] == 0x10:
                pe = struct.unpack_from("<I", section, 60)[0]
                require(section[:2] == b"MZ" and section[pe:pe + 4] == b"PE\0\0" and
                        struct.unpack_from("<H", section, pe + 4)[0] == 0x14c and
                        struct.unpack_from("<H", section, pe + 24)[0] == 0x10b, "Expected IA32 PE32")
                images.append(("PE32", section, struct.unpack_from("<I", section, pe + 40)[0]))
            if ffs[pos + 3] == 0x12:
                require(section[:2] == b"VZ" and struct.unpack_from("<H", section, 2)[0] == 0x14c,
                        "Expected IA32 TE")
                images.append(("TE", section, struct.unpack_from("<I", section, 8)[0]))
            pos = (pos + n + 3) & ~3
        require(len(images) == 1, "Expected one IA32 executable per PEIM")
        fmt, image, entry = images[0]
        require(fmt == row["image_format"] and sha(image) == row["image_sha256"] and fmt not in files,
                "Original executable disagrees with the 0603 readback")
        files[fmt] = ffs
        identities[fmt] = {"ffs_bytes": size, "ffs_sha256": sha(ffs), "image_sha256": sha(image),
                           "entry_rva": hex(entry)}
    require(set(files) == {"PE32", "TE"}, "Expected both 0603 PEIMs sharing this FFS GUID")
    return files, identities


def ovmf_pei_files(code):
    """Independently decompress the outer GUID section and enumerate the volume containing PEI Core."""
    start = code.index(LZMA) - 4
    size = u24(code, start)
    data = struct.unpack_from("<H", code, start + 20)[0]
    require(code[start + 3] == 2 and 24 <= data < size <= len(code) - start, "Invalid OVMF enclosure")
    image = lzma.decompress(code[start + data:start + size], format=lzma.FORMAT_ALONE)
    volumes = []
    i = 0
    while (i := image.find(b"_FVH", i)) >= 0:
        fv = i - 40
        i += 4
        if fv < 0 or fv + 56 > len(image) or image[fv + 16:fv + 32] != FS:
            continue
        n = struct.unpack_from("<Q", image, fv + 32)[0]
        head = struct.unpack_from("<H", image, fv + 48)[0]
        require(56 <= head <= n <= len(image) - fv and head % 2 == 0 and
                sum(struct.unpack_from(f"<{head // 2}H", image, fv)) & 65535 == 0, "Invalid OVMF FV")
        pos = fv + ((head + 7) & ~7)
        rows = []
        while pos + 24 <= fv + n and image[pos:pos + 24] != b"\xff" * 24:
            length = u24(image, pos + 20)
            require(24 <= length < 0xffffff and length <= fv + n - pos, "Invalid OVMF FFS extent")
            rows.append(image[pos:pos + length])
            pos = fv + ((pos - fv + length + 7) & ~7)
        if any(row[18] == 4 for row in rows):
            volumes.append(rows)
    require(len(volumes) == 1, "Expected one expanded OVMF PEI volume")
    return volumes[0]


def audit_images(base, control, positive, original):
    before, empty, populated = [ovmf_pei_files(code) for code in (base, control, positive)]
    require(before == empty, "Control changed one or more PEI files")
    selected = [ffs for ffs in populated if ffs[:16] == PEIM]
    require(selected == [original["PE32"]] and selected[0] != original["TE"],
            "Selected whole FFS differs from the stock platform PE32")
    require([ffs for ffs in populated if ffs[:16] != PEIM] == before,
            "Other PEI files changed or the control already contained this GUID")


def parse_list(memory):
    require(len(memory) >= 56 and struct.unpack_from("<HHI", memory) == (1, 56, 0),
            "First entry is not a PI hand-off info table")
    pos, count = 0, 0
    matches = []
    while pos + 8 <= len(memory):
        kind, length, reserved = struct.unpack_from("<HHI", memory, pos)
        require(length >= 8 and length & 7 == 0 and length <= len(memory) - pos and reserved == 0,
                "Invalid or truncated HOB record")
        if kind == 4:
            require(length >= 24, "Truncated GUID extension HOB")
            if memory[pos + 8:pos + 24] == TARGET:
                row = memory[pos:pos + length]
                matches.append({"index": count, "hob_length": length, "after_guid_header_bytes": length - 24,
                                "after_guid_header_sha256": sha(row[24:]), "whole_hob_sha256": sha(row)})
        pos += length
        count += 1
        if kind == 0xffff:
            require(length == 8, "Invalid end of HOB list")
            return count, pos, matches
    raise ValueError("Missing end of HOB list")

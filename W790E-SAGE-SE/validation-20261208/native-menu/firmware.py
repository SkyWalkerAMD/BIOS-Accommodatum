"""Read the exact W790E-SAGE SE 1904 images and their original English HII resources."""

import hashlib
import lzma
import struct
import uuid
import zipfile


CANDIDATE = "b1223ca05cf9630382e5fc014457d3c6343aaf7d970b58e5769950200f65ac02"
STOCK = "aba26bf927de341f1859dd6b5f35645564d5aea104fb26bcc7b5a98bcd96b0b3"
GUIDS = {
    "Setup": "899407d7-99fe-43d8-9a21-79ec328cac21",
    "AMITSE": "b1da0adf-4f77-4070-a88e-bffe1c60529a",
    "Provider": "8b4e0d52-28b5-4d1f-b4bc-750e9d9d1904",
}
MODULE_HASHES = {
    "Setup": "8639b4369648aaf87e21259a53efa5d2c32bf1dfc4567b4e2b7cb3ec94a2395a",
    "AMITSE": "620b83adfd75d77f40d7f6e65b1120af733c8fdea56e0b480efaa3feb70ab9df",
    "Provider": "d71f2891d25f52ddf19a7b8b86222b3d7df498ebdbc8c8c05fe7cafa0f49a305",
}
FORMSET = uuid.UUID("7b59104a-c00d-4158-87ff-f04d6396a915")
TEST_LIST = uuid.UUID("f2631d68-8b10-4dd2-bd65-21db9ffa782d")
QUESTIONS = {5, 6, 7, 8, 12, 15, 26, 27, 28, 35}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def u16(data, at):
    return struct.unpack_from("<H", data, at)[0]


def u32(data, at):
    return struct.unpack_from("<I", data, at)[0]


def u64(data, at):
    return struct.unpack_from("<Q", data, at)[0]


def read_image(path, stock=False):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as package:
            end = "Pro-WS-W790E-SAGE-SE-ASUS-1904.CAP" if stock else ".review.bin"
            names = [n for n in package.namelist() if n.endswith(end)]
            require(len(names) == 1, "Expected exactly one 1904 image in the supplied ZIP")
            data = package.read(names[0])
    else:
        data = path.read_bytes()
    require(sha(data) == (STOCK if stock else CANDIDATE), "Unexpected 1904 image SHA-256")
    return data


def ffs(data, start):
    size, header = u64(data, start + 32), u16(data, start + 48)
    end = start + size
    require(data[start + 40:start + 44] == b"_FVH" and start + header < end <= len(data), "Invalid FV")
    at = start + header
    while at + 24 <= end and data[at:at + 24] != b"\xff" * 24:
        extent = int.from_bytes(data[at + 20:at + 23], "little")
        require(24 <= extent <= end - at, "Invalid FFS extent")
        yield str(uuid.UUID(bytes_le=data[at:at + 16])), data[at + 24:at + extent]
        at = (at + extent + 7) & ~7


def sections(data):
    cursor = 0
    while cursor + 4 <= len(data):
        size = int.from_bytes(data[cursor:cursor + 3], "little")
        require(4 <= size <= len(data) - cursor, "Invalid section extent")
        yield data[cursor + 3], data[cursor:cursor + size]
        cursor = (cursor + size + 3) & ~3


def unpack_lzma(guided):
    require(guided[4:20] == uuid.UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf").bytes_le, "Expected LZMA GUID")
    encoded = guided[u16(guided, 20):]
    props = encoded[0]
    decoder = lzma.LZMADecompressor(format=lzma.FORMAT_RAW, filters=[{
        "id": lzma.FILTER_LZMA1, "lc": props % 9, "lp": (props // 9) % 5, "pb": props // 45,
        "dict_size": u32(encoded, 1),
    }])
    raw = decoder.decompress(encoded[13:])
    require(len(raw) == u64(encoded, 5), "Expanded size mismatch")
    return raw


def modules(data, stock=False):
    collected = {}
    outer = list(ffs(data, 0x3181000))
    container = next(value for guid, value in outer if guid == "9e21fd93-9c72-4c15-8c4b-e77f1db2d792")
    guided, = [v for kind, v in sections(container) if kind == 2]
    raw = unpack_lzma(guided)
    inner = list(ffs(raw, 16))
    for name in (("Setup", "AMITSE") if stock else GUIDS):
        bodies = [v for guid, v in (outer if name == "Provider" else inner) if guid == GUIDS[name]]
        require(len(bodies) == 1, f"Expected exactly one {name} FFS")
        body = bodies[0]
        if name == "AMITSE":
            wrapper, = [v for kind, v in sections(body) if kind == 2]
            body = unpack_lzma(wrapper)
        pes = [v[4:] for kind, v in sections(body) if kind == 0x10]
        require(len(pes) == 1 and pes[0][:2] == b"MZ", f"Invalid {name} PE")
        if not stock:
            require(sha(pes[0]) == MODULE_HASHES[name], f"{name} differs from the reviewed PE")
        collected[name] = pes[0]
    return collected


def resources(setup):
    nt = u32(setup, 60)
    pe_resource_dir = nt + 24 + 112 + 2 * 8
    base = map_rva(setup, u32(setup, pe_resource_dir), u32(setup, pe_resource_dir + 4))
    directory = base
    target = 0
    for wanted in ("HII", 1, 1033):
        count = u16(setup, directory + 12) + u16(setup, directory + 14)
        found = []
        for i in range(count):
            key, value = struct.unpack_from("<II", setup, directory + 16 + i * 8)
            if key & 0x80000000:
                at = base + (key & 0x7fffffff)
                key = setup[at + 2:at + 2 + 2 * u16(setup, at)].decode("utf-16le")
            if key == wanted:
                found.append(value)
        require(len(found) == 1, f"Missing or ambiguous PE resource component {wanted}")
        target = found[0]
        require(bool(target & 0x80000000) == (wanted != 1033), "Invalid resource directory/leaf")
        directory = base + (target & 0x7fffffff)
    rva, size = struct.unpack_from("<II", setup, directory)
    off = map_rva(setup, rva, size)
    resource = setup[off:off + size]
    length = u32(resource, 16)
    require(resource[:16] == uuid.UUID(GUIDS["Setup"]).bytes_le and length <= size
            and not any(resource[length:]), "Invalid Setup package-list header or padding")
    package = resource[:length]
    forms, langs, end_seen = [], {}, False
    pos = 20
    while pos < length:
        header = u32(package, pos)
        extent, kind = header & 0xffffff, header >> 24
        require(4 <= extent <= length - pos, "Invalid HII package extent")
        part = package[pos:pos + extent]
        if kind == 2:
            require(part[4] == 0x0e and part[6:22] == FORMSET.bytes_le, "Unexpected formset")
            forms.append(part)
        elif kind == 4:
            language = part[46:part.index(0, 46)].decode("ascii")
            require(language not in langs, "Duplicate HII language")
            langs[language] = part
        elif kind == 0xdf:
            require(extent == 4 and pos + extent == length, "Invalid HII package list terminator")
            end_seen = True
        else:
            raise ValueError(f"Unexpected 1904 Setup package type {kind:#x}")
        pos += extent
    require(end_seen and len(forms) == 1 and "en-US" in langs, "Incomplete 1904 Setup resource")
    return package, forms[0], langs


def form_info(forms):
    cursor, end = 4, len(forms)
    stack, titles, ends, questions, refs = [], {}, {}, [], {}
    form_id = None
    while cursor < end:
        opcode, flags = forms[cursor:cursor + 2]
        size = flags & 127
        require(2 <= size <= end - cursor, "Truncated IFR opcode")
        if opcode == 1:
            require(size >= 6 and flags & 128 and form_id is None, "Unexpected IFR form")
            form_id = u16(forms, cursor + 2)
            require(form_id not in titles, "Duplicate IFR form in the single Setup formset")
            titles[form_id] = u16(forms, cursor + 4)
        if opcode in QUESTIONS:
            require(size >= 13, "Invalid IFR question")
            questions.append((form_id, opcode, u16(forms, cursor + 6), u16(forms, cursor + 2)))
            if opcode == 15 and 15 <= size < 33:
                refs.setdefault(form_id, set()).add(u16(forms, cursor + 13))
        if opcode == 41:
            require(bool(stack) and size == 2 and not flags & 128, "Unbalanced IFR END")
            if stack.pop() == 1:
                ends[form_id] = cursor
                form_id = None
        elif flags & 128:
            stack.append(opcode)
        cursor += size
    require(not stack and titles.keys() == ends.keys(), "Unbalanced IFR form scopes")
    return titles, ends, questions, refs


def map_rva(pe, rva, size):
    nt = u32(pe, 60)
    require(pe[nt:nt + 4] == b"PE\0\0" and u16(pe, nt + 4) == 0x8664, "Expected x64 PE")
    table = nt + 24 + u16(pe, nt + 20)
    for i in range(u16(pe, nt + 6)):
        section = table + 40 * i
        va, raw_size, raw_at = struct.unpack_from("<III", pe, section + 12)
        delta = rva - va
        if 0 <= delta and delta + size <= raw_size:
            return raw_at + delta
    raise ValueError("RVA not backed by a file section")


def setup_config_pe(pe):
    # The frozen 1904 table identified in the integration review. Read all three
    # fields from the PE's own section, before any EFI relocation is applied.
    image_base = u64(pe, u32(pe, 60) + 48)
    table = map_rva(pe, 0x2bdd0, 24)
    return [(value - image_base) for value in struct.unpack_from("<QQQ", pe, table)]

"""Extend only the erased area of the pinned QEMU OVMF test volumes."""
import hashlib
import lzma
import struct
from uuid import UUID

IA32_CODE = "c8161f6e8464778e13795297e87f5e83cf97c8987480eea1d80742f6c98c18a9"
X64_CODE = "33090cc07675baa5190d9f1e84bf5176b33bcbfa9bacac522961150cdb6dbb2a"
PRODUCER = "c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f"
PRODUCER_FFS = "91cfaf2460ab6ebf3d37894fa112b55422c52043e212289b020a10cee1dfc449"
INITIAL_HOB_SHA = "8e397cc2720dd5dd05d9fe174b94d1d8aed05b11ffb95ae881043886854a4cb3"


def verify(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def size24(data, off):
    return int.from_bytes(data[off:off + 3], "little")


def probe_ffs(pe, *, pei):
    # Project-owned identities. PEI waits for permanent memory, DXE for HII.
    dependency = UUID("f894643d-c449-42d1-8ea8-85bdd8c65bde" if pei else
                      "ef9fc172-a1b2-4693-b327-6d32fc416042").bytes_le
    def section(kind, data):
        return (4 + len(data)).to_bytes(3, "little") + bytes([kind]) + data
    body = section(0x1b if pei else 0x13, b"\x02" + dependency + b"\x08")
    body += bytes(-len(body) % 4) + section(0x10, pe)
    hdr = bytearray(24)
    hdr[:16] = UUID("b68e80d5-e4a5-42b8-9823-e61c89cf5f3e" if pei else
                    "9b3e26b2-3315-41dc-a48b-e4d0ac6d16c1").bytes_le
    hdr[17:20] = bytes([0xaa, 6 if pei else 7, 0])
    hdr[20:23] = (len(body) + 24).to_bytes(3, "little")
    hdr[16] = -(sum(hdr) - hdr[17]) & 0xff
    hdr[23] = 0xf8
    return bytes(hdr) + body


def original_peim(cap):
    pos = 0x3ea1768
    file = cap[pos:pos + size24(cap, pos + 20)]
    verify(sha(file) == PRODUCER_FFS and UUID(bytes_le=file[:16]) == UUID(PRODUCER) and
           file[18] == 6, "Unexpected stock PE32 PEIM FFS")
    depex = file[28:24 + size24(file, 24)]
    verify(depex == b"\x02" + UUID("01f34d25-4de2-23ad-3ff3-36353ff323f1").bytes_le + b"\x08",
           "Unexpected native PEIM dependency expression")
    return file


def fv_free(raw, offset):
    verify(raw[offset + 40:offset + 44] == b"_FVH", "Missing firmware-volume header")
    h = struct.unpack_from("<H", raw, offset + 48)[0]
    end = offset + struct.unpack_from("<Q", raw, offset + 32)[0]
    verify(h >= 72 and h % 2 == 0 and end <= len(raw) and
           sum(struct.unpack_from("<" + "H" * (h // 2), raw, offset)) % 65536 == 0,
           "Invalid firmware volume")
    pos = (offset + h + 7) & ~7
    while pos + 24 <= end and raw[pos:pos + 24] != b"\xff" * 24:
        length = size24(raw, pos + 20)
        verify(24 <= length <= end - pos, "Invalid FFS extent")
        pos = (pos + length + 7) & ~7
    verify(not raw[pos:end].strip(b"\xff"), "Volume tail contains data")
    return pos, end


def extend_ovmf(code, *, ia32, pei_files=(), dxe_files=()):
    verify(sha(code) == (IA32_CODE if ia32 else X64_CODE), "Unsupported OVMF CODE identity")
    outer = 0x78
    sec = outer + 24
    old_size = size24(code, outer + 20)
    body = sec + 24
    verify(code[outer + 18] == 0x0b and code[sec + 3] == 2 and
           code[sec + 4:sec + 20] == UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf").bytes_le and
           size24(code, sec) == old_size - 24 and struct.unpack_from("<H", code, sec + 20)[0] == 24,
           "Unexpected QEMU firmware-volume container")
    raw = bytearray(lzma.decompress(code[body:outer + old_size], format=lzma.FORMAT_ALONE))
    for offset, files in ((0x80, pei_files), (0xe0090, dxe_files)):
        pos, end = fv_free(raw, offset)
        for file in files:
            verify(size24(file, 20) == len(file) and pos + len(file) <= end, "Invalid additional FFS")
            raw[pos:pos + len(file)] = file
            pos = (pos + len(file) + 7) & ~7
    packed = lzma.compress(raw, format=lzma.FORMAT_ALONE, filters=[
        {"id": lzma.FILTER_LZMA1, "dict_size": 1 << 24, "lc": 3, "lp": 0, "pb": 2}])
    packed = packed[:5] + len(raw).to_bytes(8, "little") + packed[13:]
    verify(lzma.decompress(packed, format=lzma.FORMAT_ALONE) == raw, "Compression round trip failed")
    section = bytearray(code[sec:body]) + packed
    section[:3] = len(section).to_bytes(3, "little")
    header = bytearray(code[outer:sec])
    header[20:23] = (len(section) + 24).to_bytes(3, "little")
    header[16] = 0
    header[16] = -(sum(header) - header[17] - header[23]) & 0xff
    end = outer + len(section) + 24
    erased_end = 0x348000
    verify(end <= erased_end and not code[outer + old_size:erased_end].strip(b"\xff"),
           "No free space in the test image")
    return code[:outer] + header + section + b"\xff" * (erased_end - end) + code[erased_end:]

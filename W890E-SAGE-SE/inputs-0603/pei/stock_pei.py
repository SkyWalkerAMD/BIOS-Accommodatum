"""Attribute references to the W890E-SAGE SE 0603 GUID HOB in the stock CAP."""
import argparse
from collections import Counter
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
from uuid import UUID

from pei_paths import classify


BOARD = Path(__file__).resolve().parents[2]
READER = next((p for p in (BOARD / "verify-stock.py", BOARD / "0603-menu/verify-stock.py")
               if p.is_file()), None)
if READER is None:
    raise FileNotFoundError("Missing 0603-menu/verify-stock.py")
spec = importlib.util.spec_from_file_location("w890e_stock_reader", READER)
stock = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stock)
HOB = UUID("7650a0f2-0d91-4b0c-923b-bdcf22d16435")
FILESYSTEMS = {UUID(g).bytes_le for g in ("8c8ce578-8a3d-4f1c-9935-896185c32dd3",
                                          "5473c07a-3dcb-4dca-bd6f-1e9689e7349a")}
PINS = {
    0x3B12F78: "f5e930c95d339e3c8d1355a5e7cbab45b511c08d01373c19a074e89a2310fdd2",
    0x3B35DF0: "5798f99d7f954d2e1349d7ec7fa2f50ee9e7710c4c3ad5e269afc464d17f2913",
    0x3E9BA38: "bce466f18cc951556aafe75bc86490713bb0a61ef83dddf59007cbaf765a1435",
    0x3EF1B70: "bd66d9917d9078f2cebc6fb10aeab00794dbbe8e03ff03fbbb6e61d461d35136",
}


def occurrences(data, needle):
    at = -1
    while (at := data.find(needle, at + 1)) >= 0:
        yield at


def volumes(data):
    for signature in occurrences(data, b"_FVH"):
        start = signature - 40
        if start < 0 or start + 72 > len(data) or data[start+16:start+32] not in FILESYSTEMS:
            continue
        size = struct.unpack_from("<Q", data, start + 32)[0]
        hlen = stock.u16(data, start + 48)
        if not (56 <= hlen <= min(size, 4096) and hlen % 2 == 0 and size <= len(data) - start):
            continue
        if sum(struct.unpack_from(f"<{hlen//2}H", data, start)) % 65536 == 0:
            yield start, size, hlen


def volume_files(data, start, size, hlen):
    at = start + ((hlen + 7) & ~7)
    end = start + size
    while at + 24 <= end and data[at:at+24] not in (b"\xff" * 24, bytes(24)):
        length = stock.u24(data, at + 20)
        header = 24
        if length == 0xFFFFFF:
            length = struct.unpack_from("<Q", data, at + 24)[0]
            header = 32
        stock.require(header <= length <= end - at, "Unrecognized FFS length")
        yield at, data[at:at + length], header
        at = start + ((at - start + length + 7) & ~7)


def expanded_volumes(cap, counts):
    streams = [("CAP", cap)]
    seen = set()
    while streams:
        label, data = streams.pop()
        yield label, data
        for pos in occurrences(data, stock.LZMA_GUID.bytes_le):
            at = pos - 4
            if at < 0 or data[at + 3] != 2 or data[at + 20:at + 22] != b"\x18\x00":
                continue
            length = stock.u24(data, at)
            if not 24 < length <= len(data) - at:
                continue
            section = data[at:at+length]
            key = hashlib.sha256(section).digest()
            if key in seen:
                continue
            seen.add(key)
            counts["distinct_lzma_sections"] += 1
            streams.append((f"{label}/LZMA@{at:#x}", stock.expand(section)))


def sections(data):
    for part in stock.sections(data):
        if part[3] == 2:
            yield from sections(stock.expand(part))
        else:
            stock.require(part[3] in (0x10, 0x12, 0x14, 0x15, 0x19, 0x1B),
                          "Unreviewed PEI section type")
            yield part[3], part[4:]


def required_ppis(leaves):
    expr, = [body for kind, body in leaves if kind == 0x1B]
    i, pp = 0, []
    while i < len(expr) and expr[i] == 2:
        pp.append(str(UUID(bytes_le=expr[i+1:i+17])))
        i += 17
    stock.require(pp and expr[i:] == b"\x03" * (len(pp) - 1) + b"\x08",
                  "Expected the stock conjunctive PEI DEPEX")
    return pp


class Image:
    """Map stock IA32 PE32 or TE VAs back to file bytes, including TE stripping."""
    def __init__(self, data):
        self.data = data
        if data[:2] == b"MZ":
            pe = struct.unpack_from("<I", data, 0x3c)[0]
            stock.require(data[pe:pe+4] == b"PE\0\0" and stock.u16(data, pe+24) == 0x10B,
                          "Expected PE32")
            machine, count = struct.unpack_from("<HH", data, pe + 4)
            first = pe + 24 + stock.u16(data, pe + 20)
            self.base = struct.unpack_from("<I", data, pe + 52)[0]
            self.entry = self.base + struct.unpack_from("<I", data, pe + 40)[0]
            adjust = 0
            self.format = "PE32"
        else:
            stock.require(data[:2] == b"VZ", "Expected TE image")
            machine = stock.u16(data, 2)
            count, first = data[4], 40
            adjust = first - stock.u16(data, 6)
            self.base = struct.unpack_from("<Q", data, 16)[0]
            self.entry = self.base + struct.unpack_from("<I", data, 8)[0]
            self.format = "TE"
        stock.require(machine == 0x14C, "Expected IA32 image")
        self.sections = []
        for i in range(count):
            name, vsize, va, raw_size, pos = struct.unpack_from("<8sIIII", data, first + 40*i)
            self.sections.append((name.rstrip(b"\0"), self.base + va, min(vsize, raw_size),
                                  pos + adjust))

    def read(self, va, size):
        for _, base, length, pos in self.sections:
            if base <= va and va + size <= base + length:
                offset = pos + va - base
                return self.data[offset:offset+size]
        raise ValueError("Code evidence is outside this original PE/TE")

    def u32(self, va):
        return int.from_bytes(self.read(va, 4), "little")

    def check(self, va, code):
        expected = bytes.fromhex(code)
        stock.require(self.read(va, len(expected)) == expected, f"Instruction mismatch at {va:#x}")

    def call(self, va, expect=None):
        self.check(va, "e8")
        target = (va + 5 + self.u32(va + 1)) & 0xFFFFFFFF
        if expect is not None:
            stock.require(target == expect, "Unexpected relative call target")
        return target

    def guid_xrefs(self):
        literals = [base + i for _, base, length, pos in self.sections
                    for i in occurrences(self.data[pos:pos+length], HOB.bytes_le)]
        stock.require(len(literals) == 1, "Expected a single image-local HOB GUID literal")
        address = struct.pack("<I", literals[0])
        refs = [base + i for name, base, length, pos in self.sections if name == b".text"
                for i in occurrences(self.data[pos:pos+length], address)]
        return literals[0], refs


def inspect(firmware):
    cap = stock.read_cap(firmware)
    # Original FSPM region selected by the wrapper. Confirm the IA32 call path and
    # the presence of an in-image FspMemoryInit entry in its actual info header.
    fsp = cap[0x3B01094:0x3B010EC]
    fsp_size, fsp_base, image_attr, component_attr = struct.unpack_from("<IIHH", fsp, 24)
    memory_entry = struct.unpack_from("<I", fsp, 0x3C)[0]
    stock.require(fsp[:4] == b"FSPH" and fsp[16:24] == b"GNRSRFSP" and
                  fsp_base == 0xFFB00000 and component_attr >> 12 == 2 and
                  image_attr & 4 == 0 and 0 < memory_entry < fsp_size,
                  "Unexpected FSP-M configuration")
    counts, found = Counter(), {}
    for label, data in expanded_volumes(cap, counts):
        for start, size, hlen in volumes(data):
            counts["valid_ffs2_or_ffs3_volumes"] += 1
            for at, ffs, header in volume_files(data, start, size, hlen):
                if ffs[18] not in (4, 6, 8):  # PEI_CORE, PEIM, COMBINED_PEIM_DRIVER
                    continue
                counts["pei_core_peim_or_combined_files"] += 1
                leaves = list(sections(ffs[header:]))
                for kind, body in leaves:
                    if kind not in (0x10, 0x12):
                        continue
                    counts["pei_executable_sections"] += 1
                    if HOB.bytes_le not in body:
                        continue
                    digest = stock.sha(ffs)
                    stock.require(label == "CAP" and digest == PINS.get(at) and at not in found,
                                  "Unexpected target GUID carrier")
                    image = Image(body)
                    guid_va, refs = image.guid_xrefs()
                    record = classify(at, image, guid_va, refs)
                    found[at] = {
                        "ffs_guid": str(UUID(bytes_le=ffs[:16])), "volume_cap_offset": hex(start),
                        "ffs_cap_offset": hex(at), "ffs_sha256": digest, "image_format": image.format,
                        "machine": "IA32", "image_sha256": stock.sha(body), "image_bytes": len(body),
                        "ui_names": [v.decode("utf-16-le").rstrip("\0") for k, v in leaves if k == 0x15],
                        "pei_depex_all_of": required_ppis(leaves),
                        "guid_pointer_operand_rvas_in_text": [hex(a - image.base) for a in refs],
                        **record}
    stock.require(found.keys() == PINS.keys(), "Expected all four stock carriers")
    return {"board": "ASUS Pro WS W890E-SAGE SE", "version": "0603",
            "cap_sha256": stock.CAP_SHA, "hob_guid": str(HOB), "inventory": dict(sorted(counts.items())),
            "scope": "static CAP readback", "cold_boot_observed": False,
            "images": [found[k] for k in sorted(found)]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("firmware", type=Path)
    p.add_argument("--report", type=Path)
    args = p.parse_args()
    result = json.dumps(inspect(args.firmware), indent=2) + "\n"
    if args.report:
        args.report.write_bytes(result.encode("utf-8"))
    else:
        print(result, end="")


if __name__ == "__main__":
    main()

"""Verify the stock ASUS Pro WS W890E-SAGE SE 0603 signing chain and menu volume."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

BOARD = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BOARD / "native-0603/dependencies"))
from stock_dependencies import FILES, stock


# Offsets apply only after stock.read_cap has checked the complete 0603 SHA-256.
OUTER_FV = 0x1841000
PACKED_DXE = 0x1841090
FWKEY_FFS = 0x3E3F228


def signing_layout(cap):
    header, flags, size, body, table = struct.unpack_from("<IIIHH", cap, 16)
    stock.require(UUID(bytes_le=cap[:16]) == UUID("4a3ca68b-7723-48fb-803d-578cc1fec44d")
                  and (header, flags, size, body, table) == (4096, 0x10005, len(cap), 4096, 0x458),
                  "Unexpected capsule header")
    signed = []
    extents = []
    end = table
    while end + 24 <= header:
        record = cap[end:end + 24]
        end += 24
        if record == bytes(24):
            break
        _, offset, length, _, attributes = struct.unpack("<QIIII", record)
        start = body + offset
        stock.require(length > 0 and start + length <= size, "Invalid ROM area")
        extents.append((start, start + length))
        if attributes & 0x200:
            signed.append((start, start + length))
    else:
        raise ValueError("ROM layout terminator missing")
    cursor = body
    for start, stop in sorted(extents):
        stock.require(start == cursor, "Gap or overlap in ROM layout")
        cursor = stop
    stock.require(len(extents) == 32 and cursor == size, "Incomplete 0603 ROM layout")
    return signed, (table, end)


def signed_digest(image, spans, table):
    digest = hashlib.sha256()
    data = memoryview(image)
    for start, end in (*spans, table):
        digest.update(data[start:end])
    return digest.digest()


def verify_pss(block, digest):
    stock.require(len(block) == 528 and UUID(bytes_le=block[:16]) ==
                  UUID("51aa59de-fdf2-4ea3-bc63-875fb7842ee9"), "Unexpected RSA/SHA-256 block")
    key = rsa.RSAPublicNumbers(65537, int.from_bytes(block[16:272], "big")).public_key()
    stock.require(key.key_size == 2048, "Expected RSA-2048")
    scheme = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=8)
    try:
        key.verify(block[272:], digest, scheme, utils.Prehashed(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def menu_volume(cap, signed):
    size = struct.unpack_from("<Q", cap, OUTER_FV + 32)[0]
    end = OUTER_FV + size
    stock.require(cap[OUTER_FV + 40:OUTER_FV + 44] == b"_FVH" and (OUTER_FV, end) in signed,
                  "Complete outer DXE firmware volume must be a signed ROM area")
    section_end = PACKED_DXE + stock.u24(cap, PACKED_DXE)
    stock.require(OUTER_FV < PACKED_DXE < section_end <= end, "DXE section outside signed volume")
    expanded = stock.expand(cap[PACKED_DXE:section_end])
    modules = {}
    for name, expected_pe in (("setup", stock.SETUP_SHA), ("amitse", stock.TSE_SHA)):
        offset, guid, _, expected_ffs = FILES[name]
        ffs = expanded[offset:offset + stock.u24(expanded, offset + 20)]
        stock.require(stock.sha(ffs) == expected_ffs, "Unexpected FFS for " + name)
        pe = stock.driver(expanded, offset, UUID(guid), expected_pe)
        modules[name] = {"ffs_guid": guid, "ffs_sha256": stock.sha(ffs), "pe_sha256": stock.sha(pe)}
    return {"cap_offset": OUTER_FV, "end_exclusive": end, "bytes": size,
            "sha256": stock.sha(cap[OUTER_FV:end]), "packed_section_bytes": section_end - PACKED_DXE,
            "modules": modules}


def examine(firmware):
    cap = stock.read_cap(firmware)
    signed, table = signing_layout(cap)
    volume = menu_volume(cap, signed)
    stock.require(struct.unpack_from("<IHH", cap, 0x20) == (0x438, 0x200, 0xEF1)
                  and UUID(bytes_le=cap[0x28:0x38]) == UUID("a7717414-c616-4977-9420-844712a735bf"),
                  "Unexpected WIN_CERTIFICATE_UEFI_GUID")
    leaf, root = cap[0x38:0x248], cap[0x248:0x458]
    fwkey = cap[FWKEY_FFS:FWKEY_FFS + 284]
    stock.require(UUID(bytes_le=fwkey[:16]) == UUID("3feec852-f14c-4e7f-97fd-4c3a8c5bbecc")
                  and stock.sha(fwkey) == "aab7a09f061f639084084aee307202007019a96287dae9ce44fd28151b268523"
                  and fwkey[24:28] == b"\x04\x01\x00\x19" and fwkey[28:] == root[16:272],
                  "FWkey raw section must match the certificate public modulus")
    payload = signed_digest(cap, signed, table)
    leaf_key_hash = hashlib.sha256(leaf[16:272]).digest()
    stock.require(verify_pss(leaf, payload), "Stock firmware signature failed")
    stock.require(verify_pss(root, leaf_key_hash), "Stock firmware-key certificate failed")

    # Change a byte inside the compressed data that actually produced both PE files.
    # The negative control is never serialized.
    packed_data = PACKED_DXE + stock.u16(cap, PACKED_DXE + 20) + 13
    for offset, label in ((packed_data, "compressed DXE data"), (table[0], "ROM layout")):
        control = bytearray(cap)
        control[offset] ^= 1
        stock.require(not verify_pss(leaf, signed_digest(control, signed, table)),
                      f"Changed {label} unexpectedly verified")
    stock.require(cap[0x3E7FC2D:0x3E7FC37] == b"A5709.CAP\0", "FlashBack name mismatch")
    return {
        "board": "ASUS Pro WS W890E-SAGE SE", "bios_version": "0603", "input": "factory_recovery",
        "bytes": len(cap), "sha256": stock.sha(cap), "flashback_filename": "A5709.CAP",
        "scheme": "RSA-2048 PSS / SHA-256 / MGF1-SHA256 / 8-byte salt",
        "signed_rom_area_count": len(signed), "signed_rom_bytes": sum(b - a for a, b in signed),
        "signed_layout_bytes_including_terminator": table[1] - table[0],
        "signed_firmware_digest": payload.hex(), "firmware_signature_valid": True,
        "certificate_message": "SHA-256 of the 256-byte firmware signing modulus",
        "firmware_modulus_sha256": leaf_key_hash.hex(), "certificate_signature_valid": True,
        "certificate_modulus_sha256": stock.sha(root[16:272]), "matches_image_fwkey": True,
        "signed_menu_volume": volume, "changed_packed_dxe_rejected_by_stock_signature": True,
        "changed_layout_rejected_by_stock_signature": True,
        "physical_flashback_trust_policy": "unverified", "physical_update_performed": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path, help="stock 0603 CAP or ZIP containing it")
    parser.add_argument("--check", type=Path, help="compare with a saved JSON report")
    args = parser.parse_args()
    result = examine(args.firmware)
    if args.check:
        stock.require(result == json.loads(args.check.read_bytes()), "Stock signature report differs")
        print("PASS: stock capsule, both signatures, signed menu volume and negative control")
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

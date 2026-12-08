"""Check the private credential key against the pinned W890-SAGE 0603 stock image."""
import argparse
import json
import lzma
from pathlib import Path
import struct
import sys
import uuid


TRACK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TRACK))
import verify_baseline as baseline


NAME = "W890SageAiTweakerCredential"
GUID = uuid.UUID("f8cc3901-9791-5bd2-b99b-12f68c6b2168")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def store_declarations(forms):
    cursor = 4
    stores = []
    while cursor < len(forms):
        require(cursor + 2 <= len(forms), "Truncated IFR opcode header")
        opcode, length_flags = forms[cursor:cursor + 2]
        length = length_flags & 0x7f
        require(length >= 2 and cursor + length <= len(forms), "Invalid IFR opcode length")
        op = forms[cursor:cursor + length]
        if opcode in (0x24, 0x25, 0x26):
            # EFI_IFR_VARSTORE uses GUID first; NAME_VALUE and EFI use ID first.
            start = 2 if opcode == 0x24 else 4
            require(len(op) >= start + 16, "Short IFR varstore declaration")
            stores.append(uuid.UUID(bytes_le=op[start:start + 16]))
        cursor += length
    require(bool(stores), "No stock IFR varstores found")
    return stores


def lzma_sections(blob, compression_guid):
    cursor = 0
    while True:
        match = blob.find(compression_guid, cursor)
        if match < 0:
            return
        cursor = match + len(compression_guid)
        section = match - 4
        if section < 0 or section + 24 > len(blob) or blob[section + 3] != 0x02:
            continue
        size = int.from_bytes(blob[section:section + 3], "little")
        data_start = struct.unpack_from("<H", blob, section + 20)[0]
        if not 24 <= data_start < size or section + size > len(blob):
            continue
        yield lzma.decompress(blob[section + data_start:section + size],
                              format=lzma.FORMAT_ALONE)


def verify(stock):
    # stock_cap() pins model, revision and full SHA-256 before decompression.
    capsule = baseline.stock_cap(stock)
    setup = baseline.unpack_setup(capsule)
    forms = baseline.package_at(setup, "form_package", 0x02)
    baseline.inspect_menus(setup)
    formset = uuid.UUID(bytes_le=forms[6:22])
    seed = baseline.METADATA["model"] + "/Ai Tweaker password/v1"
    require(uuid.uuid5(formset, seed) == GUID, "Credential GUID derivation failed")
    stores = store_declarations(forms)
    require(GUID not in stores, "Credential GUID collides with a native varstore")

    needles = [GUID.bytes_le, GUID.bytes, NAME.encode("utf-16-le"), NAME.encode("ascii")]
    compressed_guid = uuid.UUID(baseline.METADATA["setup"]["compression_guid"]).bytes_le
    blobs = [capsule]
    checked = 0
    expanded_bytes = 0
    while blobs:
        blob = blobs.pop()
        require(all(value not in blob for value in needles),
                "Credential name or GUID already occurs in stock firmware")
        for expanded in lzma_sections(blob, compressed_guid):
            blobs.append(expanded)
            checked += 1
            expanded_bytes += len(expanded)
    require(checked > 0, "No stock LZMA sections checked")
    return {
        "model": baseline.METADATA["model"],
        "version": baseline.METADATA["version"],
        "stock_cap_sha256": baseline.digest(capsule),
        "stock_formset_guid": str(formset),
        "uuid_v5_name": seed,
        "credential_guid": str(GUID),
        "credential_name": NAME,
        "uefi_attributes": 3,
        "setup_formset_varstore_declarations_checked": len(stores),
        "raw_capsule_bytes_checked": len(capsule),
        "stock_guided_lzma_sections_checked": checked,
        "expanded_bytes_checked": expanded_bytes,
        "key_occurrences": 0,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock", type=Path, nargs="?",
                        default=TRACK / "baseline" / baseline.METADATA["firmware"]["zip_name"])
    print(json.dumps(verify(parser.parse_args().stock), indent=2))

"""Read back a complete A5710 menu review CAP, check its signature and run its own components."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from zipfile import ZipFile

import pefile

from build_review import BOARD, CONTAINER, DEFAULT_INPUT, FV_BYTES, MENU, NAME, OUTER, PAGES, SETUP
from build_review import align, guid_file, inventory
from check_callbacks import replay
from native.verify_native import BROWSER, artifacts, expand_guided, u16, u24, u32
from verify_baseline import METADATA, digest, require, stock_cap
from verify_menu import pe_hii, verify as verify_menu

sys.path.insert(0, str(BOARD / "oem-integration"))
from check_stock import fv_header, public_signature, verify_signatures

EXTRACTOR_ZIP = "20ff18208913d32c99e3b002717abeddaa3b6509ac62e6699e462b0f533be646"
EXTRACTOR_EXE = "e372554c8ec1c8f1ad123d739072eb699cf011d12d2d71954bcdb63c79812fb0"


def fingerprint(data):
    return {"bytes": len(data), "sha256": digest(data)}


def read_sections(file, guided):
    stream = expand_guided(file[24:]) if guided else file[24:]
    sections = {}
    at = 0
    while at < len(stream):
        size = u24(stream, at)
        kind = stream[at+3]
        require(kind not in sections and 4 <= size <= len(stream)-at, "Invalid target section directory")
        sections[kind] = stream[at+4:at+size]
        next_at = min(align(at+size, 4), len(stream))
        require(not any(stream[at+size:next_at]), "Invalid section alignment bytes")
        at = next_at
    return sections


def read_layout(stock, candidate, setup, spf):
    end = OUTER + FV_BYTES
    require(len(stock) == len(candidate) and candidate[:OUTER] == stock[:OUTER] and candidate[end:] == stock[end:],
            "Changes outside the selected A5710 firmware volume")
    old_fv, new_fv = stock[OUTER:end], candidate[OUTER:end]
    old_files, new_files = inventory(old_fv), inventory(new_fv)
    pos, original = guid_file(old_files, CONTAINER)
    other_pos, embedded = guid_file(new_files, CONTAINER)
    require(pos == other_pos and original[:16] == embedded[:16] and original[17:20] == embedded[17:20],
            "Outer FV image file identity or position changed")
    boundary = pos + align(len(original), 8)
    require(new_fv[:pos] == old_fv[:pos] and new_fv[boundary:] == old_fv[boundary:],
            "A physical file outside the parent slot changed")
    pad, = [(off, f) for _, off, f in new_files if pos < off < boundary]
    require(pad[0] == pos+align(len(embedded), 8) and pad[0]+len(pad[1]) == boundary and
            pad[1][18] == 0xf0 and pad[1][24:] == b"\xff" * (len(pad[1])-24), "Invalid parent slot padding")
    require([(g, off, f) for g, off, f in new_files if off != pad[0] and g != CONTAINER] ==
            [(g, off, f) for g, off, f in old_files if g != CONTAINER], "Another outer FFS moved or changed")

    first, second = expand_guided(original[24:]), expand_guided(embedded[24:])
    require(first[:16] == second[:16] and u32(second, 12) == len(second)-8, "Nested FV image section changed size")
    before, after = first[16:], second[16:]
    a, b = inventory(before), inventory(after)
    require(before[:u16(before, 48)] == after[:u16(after, 48)] and [g for g, _, _ in a] == [g for g, _, _ in b],
            "Inner FV header or file order changed")
    changes = {}
    for (guid, old_at, old), (_, new_at, new) in zip(a, b, strict=True):
        if old == new:
            continue
        require(guid in (SETUP, PAGES) and guid not in changes and old[:16] == new[:16] and
                old[17:20] == new[17:20] and old[23] == new[23], "Unrelated inner FFS changed")
        file_sections = read_sections(old, guid == PAGES)
        replaced = read_sections(new, guid == PAGES)
        target = 0x10 if guid == SETUP else 0x18
        require(list(replaced) == list(file_sections) and
                all(file_sections[k] == replaced[k] for k in replaced if k != target), "Companion section changed")
        expected = setup if guid == SETUP else PAGES.bytes_le + spf
        require(replaced[target] == expected, "FFS and independent extraction disagree")
        changes[guid] = {"old_offset": hex(old_at), "new_offset": hex(new_at), "old": fingerprint(old),
                         "new": fingerprint(new), "section_type": hex(target)}
    require(set(changes) == {SETUP, PAGES}, "Expected exactly two changed inner FFS files")
    return {"outer": fv_header(new_fv), "inner": fv_header(after), "outer_ffs_before": len(old_files),
            "outer_ffs_after": len(new_files), "outer_padding_file_bytes": len(pad[1]), "inner_ffs": len(a),
            "original_inner_ffs_byte_identical": len(a)-len(changes), "inner_order_unchanged": True,
            "inner_free_bytes": len(after)-align(b[-1][1]+len(b[-1][2]), 8),
            "only_changed_physical_slot": {"start": hex(OUTER+pos), "end_exclusive": hex(OUTER+boundary)},
            "all_other_physical_bytes_equal": True, "changed_inner_files": {str(k): v for k, v in changes.items()}}


def signature_status(stock, candidate):
    # The strict existing factory checker validates the envelope, issuer, SPI key
    # file and complete region map. Both capsules carry those same header bytes.
    original = verify_signatures(stock)
    header_bytes = original["header_bytes"]
    require(stock[:header_bytes] == candidate[:header_bytes], "Capsule header or signature bytes changed")
    view = memoryview(candidate)
    signed = hashlib.sha256()
    start = u16(candidate, 30)
    at = start
    for _ in range(original["rom_areas"]):
        _, address, length, _, attributes = struct.unpack_from("<QIIII", candidate, at)
        if attributes & 0x200:
            signed.update(view[header_bytes+address:header_bytes+address+length])
        at += 24
    require(candidate[at:at+24] == bytes(24), "Region table terminator")
    signed.update(view[start:at+24])
    leaf, issuer = candidate[0x38:0x248], candidate[0x248:start]
    key_valid = public_signature(issuer, hashlib.sha256(leaf[16:272]).digest())
    payload_valid = public_signature(leaf, signed.digest())
    require(key_valid and not payload_valid and signed.hexdigest() != original["signed_content_sha256"],
            "Unexpected signature state for the modified menu review image")
    return {"scheme": original["scheme"], "capsule_header_identical_to_factory": True,
            "factory_signing_key_signature_valid": key_valid, "stock_payload_signature_valid": True,
            "stock_signed_digest": original["signed_content_sha256"], "review_signed_digest": signed.hexdigest(),
            "review_payload_signature_valid": payload_valid, "resigned": False, "flashback_controller_tested": False}


def extract_capsule(cap_path, archive, work):
    require(digest(archive.read_bytes()) == EXTRACTOR_ZIP, "Use the pinned UEFIExtract NE A75 archive")
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp)
        with ZipFile(archive) as package:
            exe_bytes = package.read("UEFIExtract.exe")
        require(digest(exe_bytes) == EXTRACTOR_EXE, "Wrong extractor executable")
        tool = folder / "UEFIExtract.exe"
        tool.write_bytes(exe_bytes)
        guids = [str(g).upper() for g in (SETUP, PAGES, BROWSER)]
        env = os.environ.copy()
        env.update(dict.fromkeys(("TMP", "TEMP", "TMPDIR"), str(folder)))
        process = subprocess.run([tool, cap_path.resolve(), *guids, "-o", "Setup", "SPF", "AMITSE",
                                  "-m", "body", "body", "body", "-t", "10", "18", "10"],
                                 env=env, cwd=folder, capture_output=True)
        require(process.returncode == 0, f"UEFIExtract returned {process.returncode}")
        expected = [folder / name / "body.bin" for name in ("Setup", "SPF", "AMITSE")]
        require(set(folder.glob("*/body.bin")) == set(expected), "Unexpected number of extracted components")
        return tuple(path.read_bytes() for path in expected)


def verify(stock_path, cap_path, extractor_zip, work):
    stock = stock_cap(stock_path)
    image = cap_path.read_bytes()
    require(len(image) == len(stock) and image.count(b"$FID") == 1, "Capsule length or FID count")
    fid = image.index(b"$FID")
    require(image[fid+7:fid+13] == b"A5710\0" and image[fid+32:fid+44] == b"05\x0035\x0006\x0003\x00"
            and b"Pro WS W890-SAGE\0" in image, "Wrong board or BIOS version")
    firmware_sig = signature_status(stock, image)
    setup, spf, browser = extract_capsule(cap_path, extractor_zip, work)
    hii = pe_hii(pefile.PE(data=setup))
    stock_setup, stock_spf, stock_browser = artifacts(stock_path)
    require(browser == stock_browser, "Extracted AMITSE differs from A5710 factory AMITSE")
    for name, value in (("A5710-0603-Setup-menu.pe", setup), ("A5710-0603-AMITSESetupData.spf", spf),
                        ("A5710-0603-Setup.hii", hii)):
        require(value == (MENU / name).read_bytes(), "Capsule component differs from 2165297: " + name)
    layout = read_layout(stock, image, setup, spf)
    menu = verify_menu(stock_path, hii, spf, setup)
    require(menu == json.loads((MENU / "readback.json").read_text(encoding="utf-8")),
            "Final capsule menu no longer matches the qualified native readback")
    callbacks = replay(stock_setup, stock_spf, setup, hii, spf, browser)
    return {"board": METADATA["model"], "project": "A5710", "bios": "0603", "file": NAME,
            "kind": "complete capsule for offline menu review", "parent_commit": "2165297954a0a1a241db169143b7a2c240c100c5",
            "stock_cap": fingerprint(stock), "review_cap": fingerprint(image), "fid_version_fields": ["05","35","06","03"],
            "signature": firmware_sig, "volumes": layout,
            "independent_extractor": {"name": "UEFIExtract NE A75", "archive_sha256": EXTRACTOR_ZIP,
                                      "exe_sha256": EXTRACTOR_EXE},
            "extracted": {"Setup": fingerprint(setup), "HII_from_Setup": fingerprint(hii),
                          "AMITSESetupData": fingerprint(spf), "AMITSE": fingerprint(browser)},
            "menu": menu, "callbacks": callbacks, "flashback_candidate": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=DEFAULT_INPUT)
    for opt in ("cap", "extractor-zip", "work", "report"):
        parser.add_argument("--"+opt, required=True, type=Path)
    args = parser.parse_args()
    result = verify(args.stock, args.cap, args.extractor_zip, args.work)
    args.report.write_bytes((json.dumps(result, ensure_ascii=False, indent=2) + "\n").encode())
    print(result["review_cap"]["sha256"], "verified from CAP; no startup binding; payload signature invalid")

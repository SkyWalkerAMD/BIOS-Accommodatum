"""Verify the factory W890-SAGE 0603 capsule and exercise its Windows naming utility."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from uuid import UUID
import zipfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

BOARD = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BOARD))
from verify_baseline import METADATA, digest, package_at, require, stock_cap, unpack_setup
from native.verify_native import BROWSER, BROWSER_SHA, PAGE_DATA, PAGE_DATA_SHA
from native.verify_native import expand_guided, inspect_static, read_driver
from qa.check_boards import FOREIGN as SE_CAP_SHA

ROOT_MODULUS_SHA = "9d6f3acabb2aa73885209894db1a06242206a3c51226b01fd88a2270723dc104"
UPDATER_GUID = "97af1d95-203c-42de-8d6b-d13eb7e5a55a"
UPDATER_PE_SHA = "45d02b5e9db7255f22ef6c7e48c023a31f917c824f69d01f79db758a82a3ff15"


def public_signature(block, message_digest):
    require(len(block) == 528 and block[:16] == UUID("51aa59de-fdf2-4ea3-bc63-875fb7842ee9").bytes_le,
            "Invalid RSA/SHA-256 block")
    n = int.from_bytes(block[16:272], "big")
    require(n.bit_length() == 2048, "Wrong modulus length")
    key = rsa.RSAPublicNumbers(65537, n).public_key()
    try:
        key.verify(block[272:], message_digest, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=8),
                   utils.Prehashed(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def verify_signatures(cap, setup_extent=None):
    require(cap[:16] == UUID("4a3ca68b-7723-48fb-803d-578cc1fec44d").bytes_le, "Wrong capsule GUID")
    header, flags, total, rom, layout = struct.unpack_from("<IIIHH", cap, 16)
    require((header, flags, total, rom, layout) == (4096, 0x10005, len(cap), 4096, 0x458),
            "Unexpected W890-SAGE capsule envelope")
    require(struct.unpack_from("<IHH", cap, 32) == (0x438, 0x200, 0xef1) and
            cap[40:56] == UUID("a7717414-c616-4977-9420-844712a735bf").bytes_le,
            "Unexpected WIN_CERTIFICATE")
    leaf, issuer = cap[0x38:0x248], cap[0x248:layout]
    modulus = issuer[16:272]
    require(digest(modulus) == ROOT_MODULUS_SHA, "Wrong factory issuer for this baseline")
    key_ffs = UUID("3feec852-f14c-4e7f-97fd-4c3a8c5bbecc").bytes_le
    pos = cap.index(key_ffs, rom)
    hdr = cap[pos:pos+24]
    require((sum(hdr) - hdr[17] - hdr[23]) % 256 == 0 and hdr[18:24] == bytes.fromhex("02 00 1c 01 00 f8")
            and cap[pos+24:pos+28] == bytes.fromhex("04 01 00 19") and cap[pos+28:pos+284] == modulus,
            "Issuer differs from the stock firmware key FFS")
    require(public_signature(issuer, hashlib.sha256(leaf[16:272]).digest()), "Factory signing-key signature failed")
    areas = []
    end = layout
    while end + 24 <= header:
        entry = cap[end:end+24]
        end += 24
        if entry == bytes(24):
            break
        _, off, size, _, attributes = struct.unpack("<QIIII", entry)
        require(size and rom + off + size <= total, "ROM area exceeds capsule")
        areas.append((rom + off, rom + off + size, attributes))
    require(len(areas) == 32 and end == 0x770 and entry == bytes(24), "ROM area table extent")
    ordered = sorted(areas)
    require(ordered[0][0] == rom and ordered[-1][1] == total and
            all(a[1] == b[0] for a, b in zip(ordered, ordered[1:])), "ROM map does not partition the image")
    view = memoryview(cap)

    def content_hash(changed_byte=None):
        context = hashlib.sha256()
        for start, stop, attrs in areas:
            if not attrs & 0x200:
                continue
            if changed_byte is not None and start <= changed_byte < stop:
                context.update(view[start:changed_byte])
                context.update(bytes([cap[changed_byte] ^ 1]))
                context.update(view[changed_byte+1:stop])
            else:
                context.update(view[start:stop])
        context.update(view[layout:end])
        return context.digest()

    firmware_digest = content_hash()
    require(public_signature(leaf, firmware_digest), "Factory firmware signature failed")
    result = {
        "header_bytes": header, "spi_bytes": total - rom, "flags": hex(flags), "rom_areas": len(areas),
        "scheme": "RSA-2048 PSS / SHA-256 / MGF1-SHA256 / salt length 8",
        "issuer_modulus_sha256": digest(modulus), "issuer_matches_stock_raw_ffs": True,
        "signing_modulus_sha256": digest(leaf[16:272]), "issuer_signature_on_signing_modulus_valid": True,
        "signed_content_sha256": firmware_digest.hex(), "firmware_signature_valid": True,
    }
    if setup_extent is not None:
        setup_start, setup_end = setup_extent
        covering = [a for a in areas if a[0] <= setup_start < setup_end <= a[1] and a[2] & 0x200]
        require(len(covering) == 1, "Setup container is not covered by one signed area")
        changed = content_hash(setup_start + 24)
        require(not public_signature(leaf, changed), "Altered Setup area accepted")
        result.update(setup_signed_area_cap_start=hex(covering[0][0]), setup_signed_area_bytes=covering[0][1]-covering[0][0],
                      one_bit_changed_in_setup_section_sha256=changed.hex(), factory_signature_valid_for_changed_setup=False)
    return result


def check_other_model(path, signatures):
    data = path.read_bytes()
    require(digest(data) == SE_CAP_SHA and len(data) == METADATA["firmware"]["cap_bytes"], "Wrong SE fixture")
    fid = data.index(b"$FID")
    require(data[fid+7:fid+13] == b"A5709\0" and data[fid+38:fid+44] == b"06\x0003\x00", "SE factory ID")
    other = verify_signatures(data)
    for key in ("signing_modulus_sha256", "issuer_modulus_sha256"):
        require(other[key] == signatures[key], "Unexpected factory key on SE comparison input")
    return {"model": "ASUS Pro WS W890E-SAGE SE", "version": "0603", "fid_project": "A5709",
            "cap_sha256": SE_CAP_SHA, "cap_bytes": len(data), "same_signing_and_issuer_keys": True,
            "firmware_and_signing_key_signatures_valid": True, "signed_content_sha256": other["signed_content_sha256"],
            "w890_sage_board_identity_matches": False}


def fv_header(data):
    length, = struct.unpack_from("<Q", data, 32)
    header, _, ext = struct.unpack_from("<HHH", data, 48)
    require(length == len(data) and data[40:44] == b"_FVH" and 56 <= header <= len(data)
            and header % 2 == 0 and ext + 20 <= length, "Invalid FV extent")
    require(sum(struct.unpack_from(f"<{header//2}H", data)) & 0xffff == 0, "FV header checksum")
    return {"fv_name": str(UUID(bytes_le=data[ext:ext+16])), "bytes": length,
            "header_checksum_valid": True, "sha256": digest(data)}


def updater_resources(expanded):
    guid = UUID(UPDATER_GUID).bytes_le
    start = expanded.index(guid)
    hdr = expanded[start:start+24]
    limit = start + int.from_bytes(hdr[20:23], "little")
    require(hdr[18] == 7 and hdr[23] == 0xf8 and limit <= len(expanded) and
            (sum(hdr) - hdr[17] - hdr[23]) % 256 == 0, "Updater FFS header")
    pos = start + 24
    while pos < limit:
        size = int.from_bytes(expanded[pos:pos+3], "little")
        require(4 <= size <= limit-pos, "Updater section bounds")
        if expanded[pos+3] == 0x10:
            pe = expanded[pos+4:pos+size]
            require(digest(pe) == UPDATER_PE_SHA, "Updater PE mismatch")
            for phrase in ("selected file is not a proper bios", "security verification failed"):
                require(any(phrase.encode(enc) in pe.lower() for enc in ("ascii", "utf-16-le")),
                        "Missing updater resource")
            return {"ffs_guid": UPDATER_GUID, "pe_sha256": digest(pe),
                    "invalid_bios_and_security_failure_messages_present": True}
        pos = (pos + size + 3) & ~3
    raise ValueError("Updater PE missing")


def audit(source, work, se_cap):
    cap = stock_cap(source)
    profile = METADATA["setup"]
    start, size = profile["guided_section_cap_offset"], profile["guided_section_bytes"]
    signature = verify_signatures(cap, (start, start+size))
    fv_start = int(signature["setup_signed_area_cap_start"], 16)
    outer = fv_header(cap[fv_start:fv_start+signature["setup_signed_area_bytes"]])
    expanded = expand_guided(cap[start:start+size])
    require(expanded[8:12] == bytes.fromhex("ff ff ff 17") and
            8 + struct.unpack_from("<I", expanded, 12)[0] == len(expanded), "Nested FV image section")
    inner = fv_header(expanded[16:])
    setup = unpack_setup(cap)
    pages = read_driver(expanded, PAGE_DATA, 2, 0x18, "AMITSESetupData")
    browser = read_driver(expanded, BROWSER, 7, 0x10, "AMITSE")
    require(digest(pages) == PAGE_DATA_SHA and digest(browser) == BROWSER_SHA, "Factory browser identity")
    inspect_static(setup, pages, browser)
    fid = cap.index(b"$FID")
    require(cap.count(b"$FID") == 1 and cap[fid+7:fid+13] == b"A5710\0" and
            cap[fid+32:fid+44] == b"05\x0035\x0006\x0003\x00" and b"Pro WS W890-SAGE\0" in cap,
            "Factory board/version identifiers")
    name = METADATA["firmware"]["cap_name"]
    renamed = METADATA["firmware"]["factory_flashback_name"]
    work.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(source) as package, tempfile.TemporaryDirectory(dir=work) as directory:
        local = Path(directory)
        tool = local / "BIOSRenamer.exe"
        tool.write_bytes(package.read(tool.name))
        tool_sha = digest(tool.read_bytes())
        require(tool_sha == "412449d304c606dc57aa902fdf9bd040b756732b34307d2c274ebe9e06bf8732", "Renamer identity")
        (local / name).write_bytes(cap)
        env = os.environ.copy()
        env.update(dict.fromkeys(("TMP", "TEMP", "TMPDIR"), str(local)))
        subprocess.run([str(tool)], cwd=local, env=env, input=b"\r\n", capture_output=True, check=True, timeout=30)
        require(not (local / name).exists() and (local / renamed).read_bytes() == cap, "Renamer output differs")
    return {"board": METADATA["model"], "version": METADATA["version"], "input_kind": "ASUS factory ZIP",
            "zip_sha256": METADATA["firmware"]["zip_sha256"], "cap_sha256": digest(cap), "cap_bytes": len(cap),
            "fid_project": "A5710", "fid_version_fields": ["05", "35", "06", "03"],
            "renamer": {"sha256": tool_sha, "filename": renamed, "content_identical": True},
            "capsule": signature, "outer_fv": outer, "inner_fv": inner,
            "factory_setup": {"pe_sha256": digest(setup), "forms_sha256": digest(package_at(setup, "form_package", 2)),
                              "en_us_sha256": digest(package_at(setup, "english_package", 4)),
                              "amitse_sha256": digest(browser), "amitse_setup_data_sha256": digest(pages)},
            "factory_updater_resources": updater_resources(expanded),
            "same_version_other_board": check_other_model(se_cap, signature),
            "onboard_flashback_policy_executed": False, "ez_flash_executed": False, "modified_cap": None}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, required=True)
    parser.add_argument("--se-cap", type=Path, required=True)
    parser.add_argument("--work", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    result = audit(args.stock, args.work.resolve(), args.se_cap)
    args.report.write_bytes((json.dumps(result, indent=2) + "\n").encode())
    print("Factory authorization and negative control verified. Renamer output verified byte for byte.")

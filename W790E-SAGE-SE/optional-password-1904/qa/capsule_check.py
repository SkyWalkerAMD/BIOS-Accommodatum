"""Audit an exported W790E-SAGE SE 1904 CAP against the factory package and build record."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import struct
import subprocess
import sys
import tempfile
from uuid import UUID
from zipfile import ZipFile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils

FEATURE = Path(__file__).resolve().parents[1]
BOARD = FEATURE.parent
VALIDATION = BOARD / "validation-20261208" if (BOARD / "validation-20261208").is_dir() else BOARD
sys.path.insert(0, str(VALIDATION / "native-menu"))
import firmware as fw

STOCK_NAME = "Pro-WS-W790E-SAGE-SE-ASUS-1904.CAP"
STOCK_SHA256 = "aba26bf927de341f1859dd6b5f35645564d5aea104fb26bcc7b5a98bcd96b0b3"
EXTRACTOR_SHA256 = "e372554c8ec1c8f1ad123d739072eb699cf011d12d2d71954bcdb63c79812fb0"
MENU_GUID = "fe612b72-203c-47b1-8560-a66d946eb371"
CAP_GUID = UUID("4a3ca68b-7723-48fb-803d-578cc1fec44d")
RSA_CERT_GUID = UUID("a7717414-c616-4977-9420-844712a735bf")
SHA256_GUID = UUID("51aa59de-fdf2-4ea3-bc63-875fb7842ee9")
AREA = struct.Struct("<QIIII")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def pss_valid(data, offset, message_digest):
    require(UUID(bytes_le=data[offset:offset+16]) == SHA256_GUID, "RSA block digest identifier")
    n = int.from_bytes(data[offset+16:offset+272], "big")
    require(n.bit_length() == 2048 and n % 2 == 1, "RSA public modulus")
    key = rsa.RSAPublicNumbers(65537, n).public_key()
    try:
        key.verify(data[offset+272:offset+528], message_digest,
                   padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=8), utils.Prehashed(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


def inspect(data):
    require(len(data) == 4096 + 64 * 1024**2 and UUID(bytes_le=data[:16]) == CAP_GUID, "CAP size or GUID")
    header, flags, declared, body, table = struct.unpack_from("<IIIHH", data, 16)
    require((header, flags, declared, body, table) == (4096, 0x10001, len(data), 4096, 0x458), "CAP header")
    require(struct.unpack_from("<IHH", data, 32) == (0x438, 0x200, 0xef1) and
            UUID(bytes_le=data[40:56]) == RSA_CERT_GUID, "AMI certificate header")
    areas = []
    pos = table
    content = hashlib.sha256()
    view = memoryview(data)
    while pos + AREA.size <= header:
        physical, start, size, kind, attributes = AREA.unpack_from(data, pos)
        pos += AREA.size
        if not (physical or start or size or kind or attributes):
            break
        require(size > 0 and start + size <= len(data)-body and
                physical == (1 << 32) - (len(data)-body) + start, "ROM region bounds or mapping")
        areas.append((start, size, attributes))
        if attributes & 0x200:
            content.update(view[body+start:body+start+size])
    require(len(areas) == 22 and pos == 0x680, "ROM layout count or terminator")
    cursor = 0
    for start, size, _ in sorted(areas):
        require(start == cursor, "ROM area gap or overlap")
        cursor += size
    require(cursor == len(data)-body, "ROM layout does not cover the entire firmware body")
    content.update(view[table:pos])
    return areas, {"firmware_signature": pss_valid(data, 0x38, content.digest()),
                   "certificate_signature": pss_valid(data, 0x248, hashlib.sha256(view[0x20:0x248]).digest())}


def extract(exe, cap, work, names):
    work.mkdir()
    ids = {**fw.GUIDS, "Menu": MENU_GUID}
    cmd = [str(exe), str(cap.resolve()), *(ids[n].upper() for n in names), "-o", *names,
           "-m", *("file" if n == "Menu" else "body" for n in names),
           "-t", *("FF" if n == "Menu" else "10" for n in names)]
    env = dict(os.environ, TMP=str(work), TEMP=str(work), TMPDIR=str(work))
    subprocess.run(cmd, cwd=work, env=env, stdout=subprocess.DEVNULL, check=True)
    return {n: (work/n/("file.ffs" if n == "Menu" else "body.bin")).read_bytes() for n in names}


def audit(args):
    with ZipFile(args.stock_zip) as z:
        names = [i for i in z.infolist() if PurePosixPath(i.filename).name == STOCK_NAME]
        require(len(names) == 1, "factory ZIP must contain exactly one named 1904 CAP")
        stock = z.read(names[0])
    require(digest(stock) == STOCK_SHA256 and args.recovery.read_bytes() == stock, "factory recovery differs")
    require(args.cap.name == "PWW790SG.CAP" and not args.cap.samefile(args.recovery), "candidate/recovery separation")
    cap = args.cap.read_bytes()
    recorded = json.loads(args.build_record.read_bytes())
    require(digest(cap) == recorded["sha256"] and digest(memoryview(cap)[4096:]) == recorded["body_sha256"],
            "delivered CAP or body differs from build")
    areas, candidate_sigs = inspect(cap)
    stock_areas, stock_sigs = inspect(stock)
    require(areas == stock_areas and cap[:4096] == stock[:4096], "factory header or region map changed")
    changed = [n for n, (at, size, _) in enumerate(areas) if
               memoryview(cap)[4096+at:4096+at+size] != memoryview(stock)[4096+at:4096+at+size]]
    require(changed == [13] and areas[13][2] & 0x200, "unexpected modified ROM range")
    require(all(stock_sigs.values()) and candidate_sigs == {"firmware_signature": False, "certificate_signature": True},
            "signature control mismatch")
    for marker in (b"Pro WS W790E-SAGE SE\0", b"PWW790SG.CAP", b"$FID"):
        require(cap.count(marker) == stock.count(marker) == 1 and cap.index(marker) == stock.index(marker),
                "missing or ambiguous board identity")
    fid = cap.index(b"$FID")
    size = struct.unpack_from("<H", cap, fid+5)[0]
    require(size == 120 and cap[fid:fid+size] == stock[fid:fid+size] and cap[fid+38:fid+44] == b"19\x0004\x00",
            "factory firmware ID or version differs")
    args.scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="capsule-", dir=args.scratch.resolve()) as tmp:
        work = Path(tmp)
        with ZipFile(args.extractor_zip) as z:
            tool_bytes = z.read("UEFIExtract.exe")
        require(digest(tool_bytes) == EXTRACTOR_SHA256, "unexpected UEFIExtract binary")
        exe = work/"UEFIExtract.exe"
        exe.write_bytes(tool_bytes)
        image_parts = extract(exe, args.cap, work/"candidate", ["Setup", "AMITSE", "Provider", "Menu"])
        stock_parts = extract(exe, args.recovery, work/"stock", ["Setup", "Menu"])
    components = {}
    for name in ("Setup", "AMITSE", "Provider"):
        pe = image_parts[name]
        require(pe[:2] == b"MZ" and pe[fw.u32(pe, 60):fw.u32(pe, 60)+4] == b"PE\0\0", name + " PE header")
        summary = {"bytes": len(pe), "sha256": digest(pe)}
        require(summary == recorded["components"][name], name + " differs from build record")
        components[name] = {"ffs_guid": fw.GUIDS[name], **summary}
    hii = fw.resources(image_parts["Setup"])[0]
    require(hii == fw.resources(stock_parts["Setup"])[0] and image_parts["Menu"] == stock_parts["Menu"],
            "original Setup HII or AMITSESetupData differs")
    resources = {"Setup_HII": digest(hii), "AMITSESetupData": digest(image_parts["Menu"])}
    require(resources == recorded["menu_resources"], "menu resources differ from build record")
    return {"result": "PASS", "board": "ASUS Pro WS W790E-SAGE SE", "version": "1904",
            "file": args.cap.name, "bytes": len(cap), "sha256": digest(cap),
            "body_bytes": len(cap)-4096, "body_sha256": digest(memoryview(cap)[4096:]),
            "recovery_sha256": STOCK_SHA256, "fid_cap_offset": hex(fid), "factory_fid_and_header_equal": True,
            "rom_area_count": len(areas), "rom_map_covers_entire_body": True, "changed_rom_areas": changed,
            "changed_area_body_offset": hex(areas[13][0]), "changed_area_bytes": areas[13][1],
            "signature_scheme": "RSA-2048/PSS, SHA-256, MGF1-SHA-256, 8-byte salt",
            "signatures": {"stock": stock_sigs, "candidate": candidate_sigs},
            "extractor_sha256": EXTRACTOR_SHA256, "components": components, "menu_resources": resources,
            "flashback_acceptance": "not tested", "hardware_boot": "not tested"}


def main():
    root = Path.cwd()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cap", type=Path, default=FEATURE/"candidate/PWW790SG.CAP")
    ap.add_argument("--build-record", type=Path, default=FEATURE/"readback.json")
    ap.add_argument("--recovery", type=Path, default=root/"local/tracks/W790E-SAGE-SE/recovery-1904/PWW790SG.CAP")
    ap.add_argument("--stock-zip", type=Path, default=root/"local/BIOS-build-inputs/required-build-baselines.zip")
    ap.add_argument("--extractor-zip", type=Path, default=root/"local/BIOS-build-inputs/tools/UEFIExtract_NE_A75_win64.zip")
    ap.add_argument("--report", type=Path, default=Path(__file__).with_name("capsule-result.json"))
    ap.add_argument("--scratch", type=Path, default=root/".tmp-codex/W790E-SAGE-SE/optional-audit")
    args = ap.parse_args()
    report = audit(args)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(report["result"], report["file"], report["sha256"])


if __name__ == "__main__":
    main()

"""Read the published A5710 0507/0603 capsules and compare their actual Setup resources."""
import argparse
import json
from pathlib import Path
import struct
import sys
from uuid import UUID
import zipfile
import zlib

import pefile

BOARD = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BOARD / "oem-integration"))
from check_stock import verify_signatures
from native.verify_native import BROWSER, PAGE_DATA, Image, expand_guided, native_pages, read_driver, security_questions
from native.verify_native import u16, u24, u32
from verify_baseline import METADATA, digest, english_names, require


OFFICIAL = {
    "0507": ("06b99b4a2eb1dd52109f2af6c9583378367cc872291198d5bea9633276b241b3",
             "15fff3a05bfd00c24c545c6c5f2d5c99cb5b64c048339ec8012d504f6ed7c924"),
    "0603": (METADATA["firmware"]["zip_sha256"], METADATA["firmware"]["cap_sha256"]),
}
CREDENTIAL_NAME = "W890SageAiTweakerCredential"
CREDENTIAL_GUID = UUID("f8cc3901-9791-5bd2-b99b-12f68c6b2168")
TIANO_HII = UUID("0f0b1735-87a0-4193-b266-538c38af48ce")


def occurrences(buf, needle):
    at = buf.find(needle)
    while at >= 0:
        yield at
        at = buf.find(needle, at+1)


def setup_volume(cap):
    guid = UUID(METADATA["setup"]["compression_guid"]).bytes_le
    owner = UUID(METADATA["setup"]["ffs_guid"]).bytes_le
    results = []
    for pos in occurrences(cap, guid):
        start = pos-4
        if start < 0 or cap[start+3] != 2 or u16(cap, pos+16) != 24:
            continue
        size = u24(cap, start)
        if not 24 < size <= len(cap)-start:
            continue
        expanded = expand_guided(cap[start:start+size])
        for at in occurrences(expanded, owner):
            hdr = expanded[at:at+24]
            if len(hdr) != 24 or hdr[18] != 7 or hdr[23] != 0xf8:
                continue
            require((sum(hdr)-hdr[17]-hdr[23]) % 256 == 0, "Invalid Setup FFS header")
            end = at+u24(hdr, 20)
            require(at+24 < end <= len(expanded), "Invalid Setup FFS size")
            cursor = at+24
            while cursor < end:
                n = u24(expanded, cursor)
                require(4 <= n <= end-cursor, "Invalid section size")
                if expanded[cursor+3] == 0x10:
                    results.append((expanded[cursor+4:cursor+n], expanded))
                cursor = (cursor+n+3) & ~3
    require(len(results) == 1, "Expected a unique Setup PE section")
    return results[0]


def form_resources(setup):
    pe = pefile.PE(data=setup)
    res, = [e for e in pe.DIRECTORY_ENTRY_RESOURCE.entries if str(e.name) == "HII"]
    block = res.directory.entries[0].directory.entries[0].data.struct
    data = pe.get_data(block.OffsetToData, block.Size)
    end = u32(data, 16)
    require(20 <= end <= len(data), "Invalid HII resource")
    offset, forms, english = 20, [], []
    while offset < end:
        size = u24(data, offset)
        require(4 <= size <= end-offset, "Invalid package in HII list")
        pkg = data[offset:offset+size]
        if pkg[3] == 2:
            forms.append(pkg)
        if pkg[3] == 4 and pkg[46:52] == b"en-US\0":
            english.append(pkg)
        offset += size
    require(len(forms) == len(english) == 1, "Expected one form package and one English package")
    return forms[0], english[0]


def security_extension_opcodes(forms):
    stack = []
    seen = scoped_guid = scoped_labels = total_guid = 0
    offset = 4
    while offset < len(forms):
        opcode, flags = forms[offset:offset+2]
        size = flags & 0x7f
        require(2 <= size <= len(forms)-offset, "Malformed IFR opcode")
        if opcode == 0x29:
            require(bool(stack), "Unbalanced IFR END")
            stack.pop()
        if opcode == 0x5f:
            total_guid += 1
            if 0x271d in stack:
                scoped_guid += 1
                if size >= 21 and forms[offset+2:offset+18] == TIANO_HII.bytes_le and forms[offset+18] == 0:
                    scoped_labels += 1
        if flags & 0x80:
            form = u16(forms, offset+2) if opcode == 1 else None
            if form == 0x271d:
                seen += 1
            stack.append(form)
        offset += size
    require(not stack and seen == 1, "Ambiguous Security IFR scope")
    return {"guid_opcodes_in_package": total_guid, "guid_opcodes_in_security": scoped_guid,
            "tiano_labels_in_security": scoped_labels}


def text_profile(raw):
    pe = pefile.PE(data=raw)
    section, = [s for s in pe.sections if s.Name.rstrip(b"\0") == b".text"]
    text = section.get_data()[:section.Misc_VirtualSize]
    return {"text_crc32": zlib.crc32(text), "text_rva": section.VirtualAddress, "text_bytes": len(text),
            "entry_rva": pe.OPTIONAL_HEADER.AddressOfEntryPoint, "image_bytes": pe.OPTIONAL_HEADER.SizeOfImage}


def inspect(path):
    with zipfile.ZipFile(path) as archive:
        entry, = [e for e in archive.infolist() if e.filename.lower().endswith(".cap")]
        cap = archive.read(entry)
        fid, = occurrences(cap, b"$FID")
        require(cap[fid+7:fid+13] == b"A5710\0" and b"Pro WS W890-SAGE\0" in cap, "Different motherboard")
        members = sorted(archive.namelist())
        cfg_name, = [name for name in members if name.lower().endswith(".cfg")]
        cfg_header, *file_lines = archive.read(cfg_name).decode("ascii").splitlines()
        cfg = dict(line.split("=", 1) for line in file_lines)
        require(cfg_header.startswith("[ZIP]") and set(cfg) == {"BIOS", "MEFILE", "TOOL", "CFG", "ZipFileName"}
                and cfg["BIOS"] == entry.filename and cfg["CFG"] == cfg_name
                and set(members) == {cfg[k] for k in ("BIOS", "MEFILE", "TOOL", "CFG")}, "Unexpected packaging CFG")
    version = (cap[fid+38:fid+40] + cap[fid+41:fid+43]).decode("ascii")
    require(version in OFFICIAL and cap[fid+40] == cap[fid+43] == 0, "Unexpected version")
    zip_sha, cap_sha = digest(path.read_bytes()), digest(cap)
    require((zip_sha, cap_sha) == OFFICIAL[version], "Unexpected package bytes")
    sig = verify_signatures(cap)
    setup, volume = setup_volume(cap)
    spf = read_driver(volume, PAGE_DATA, 2, 0x18, "AMITSESetupData")
    browser = read_driver(volume, BROWSER, 7, 0x10, "AMITSE")
    forms, en = form_resources(setup)
    formset = str(UUID(bytes_le=forms[6:22]))
    require(formset == METADATA["setup"]["formset_guid"], "Wrong formset")
    pages = native_pages(spf)
    security, = [p for p in pages if p["form"] == 0x271d]
    tweaker, = [p for p in pages if p["form"] == 0x2713]
    root, = [p for p in pages if p["form"] == 0x2710 and p["owner"] == security["owner"] == tweaker["owner"]]
    ref, = [r for r in root["controls"] if u16(spf, r+24) == tweaker["index"]]
    ref_ifr = u32(spf, ref+40)
    require(forms[ref_ifr:ref_ifr+2] == b"\x0f\x0f" and
            u16(forms, ref_ifr+6) == u16(spf, ref+12) == 3 and u16(forms, ref_ifr+13) == tweaker["form"],
            "Ai Tweaker REF mismatch")
    questions = security_questions(forms)
    names = english_names(en, {p["title"] for p in (tweaker, security)} | {q["prompt"] for q in questions.values()})
    require((names[security["title"]], names[tweaker["title"]]) == ("Security", "Ai Tweaker"), "Unexpected page titles")
    rows = {u16(spf, r+12): r for r in security["controls"] if u16(spf, r+12)}
    require(rows.keys() == questions.keys() == {0x17, 0x18, 0x271e, 0x271f}, "Security IFR and page directory differ")
    controls = []
    for qid, row in sorted(rows.items()):
        q = questions[qid]
        require(u32(spf, row+40) == q["ifr_offset"], "Wrong IFR for native question")
        controls.append({"qid": hex(qid), "label": names[q["prompt"]], "native_type": u16(spf, row+20),
                         "hii_callback": bool(q["flags"] & 4), "suppressed_by_true": q["suppressed_by_true"]})
    stock_bytes = (setup, spf, browser)
    variable_markers = [CREDENTIAL_GUID.bytes_le, CREDENTIAL_NAME.encode(), CREDENTIAL_NAME.encode("utf-16-le")]
    require(not any(key in buf for buf in stock_bytes for key in variable_markers), "Independent credential identified")
    pe = Image(browser)
    registry = pe.relative(0x22839, "0fb705")
    require(pe.relative(0x22850, "488d15") == registry, "Control registry mismatch")
    handlers = {}
    for i in range(15):
        kind, _, _, callback, _ = struct.unpack("<5Q", pe.read(registry+40*i, 40))
        if kind in (1, 13, 14):
            handlers[str(kind)] = hex(callback)
    require(handlers == {"1": "0x22d2c", "13": "0x230c4", "14": "0x22e64"}, "Unexpected control bindings")
    return {"fid_project": "A5710", "version": version, "archive_members": members, "zip_cfg_fields": sorted(cfg),
            "zip_sha256": zip_sha, "cap_bytes": len(cap), "cap_sha256": cap_sha,
            "issuer_signature_valid": sig["issuer_signature_on_signing_modulus_valid"],
            "firmware_signature_valid": sig["firmware_signature_valid"],
            "setup_sha256": digest(setup), "amitse_sha256": digest(browser), "amitse_setup_data_sha256": digest(spf),
            "formset": formset, "security": hex(security["form"]), "native_security_controls": len(security["controls"]),
            "keyed_security_controls": controls, "extension_opcodes": security_extension_opcodes(forms),
            "text_profiles": {"Setup": text_profile(setup), "AMITSE": text_profile(browser)},
            "tweaker_root_ref": {"qid": "0x3", "target": hex(tweaker["form"]),
            "hii_callback": bool(forms[ref_ifr+12] & 4)}, "native_callback_rvas_by_type": handlers,
            "credential_name_or_guid_in_three_components": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("packages", type=Path, nargs="+")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    images = sorted((inspect(p) for p in args.packages), key=lambda r: r["version"])
    args.report.write_bytes((json.dumps(images, indent=2) + "\n").encode())
    print("Verified A5710 packages:", ", ".join(r["version"] for r in images))

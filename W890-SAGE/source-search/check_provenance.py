"""Identify the historical W890 candidates from their bytes and release manifests."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile

from compare_factory import BROWSER, OFFICIAL, digest, occurrences, read_driver, require, setup_volume, text_profile


def firmware_identity(data):
    matches = []
    for at in occurrences(data, b"$FID"):
        if data[at+4:at+7] != b"\x04\x78\x00" or at+44 > len(data):
            continue
        name = data[at+7:at+24].split(b"\0", 1)[0]
        ver = data[at+38:at+40] + data[at+41:at+43]
        if re.fullmatch(rb"[A-Z0-9_]+", name) and ver.isdigit() and data[at+40] == data[at+43] == 0:
            matches.append((name.decode(), ver.decode()))
    require(len(matches) == 1, "Missing or ambiguous firmware identity")
    return matches[0]


def old_release(folder):
    firmware = json.loads((folder/"FIRMWARE-MANIFEST.json").read_bytes())
    components = json.loads((folder/"COMPONENTS-MANIFEST.json").read_bytes())
    bundle = json.loads((folder/"TEST-COMPONENTS-PACKAGE.json").read_bytes())
    boards = {"ProArt-Z790-CREATOR-WIFI", "W790-ACE", "W790E-SAGE-SE", "W890E-SAGE-SE", "Z790-HERO"}
    require(len(firmware) == len(boards) and {entry["board"] for entry in firmware} == boards,
            "Unexpected firmware manifest")
    require(bundle["asset"] == "BIOS-latest-test-components.zip", "Unexpected component package")
    component_path = folder/bundle["asset"]
    with component_path.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == bundle["sha256"] and
                component_path.stat().st_size == bundle["bytes"], "Component archive mismatch")
    with zipfile.ZipFile(component_path) as package:
        require(json.loads(package.read("COMPONENTS-MANIFEST.json")) == components, "Component manifests differ")
        for entry in components:
            data = package.read(entry["path"])
            require(len(data) == entry["bytes"] and digest(data) == entry["sha256"], "Component readback mismatch")
        source_count = sum(not e.is_dir() and e.filename.startswith("sources/") for e in package.infolist())
        require(source_count == bundle["previously_approved_source_files"], "Unexpected source inventory")
    images = []
    for entry in sorted(firmware, key=lambda row: row["board"]):
        path = folder/(entry["board"]+"-latest-local-progress.zip")
        with zipfile.ZipFile(path) as package:
            expected = package.getinfo(entry["filename"])
            for info in package.infolist():
                if info != expected and not info.filename.lower().endswith((".cap", ".rom")):
                    continue
                data = package.read(info)
                sha = digest(data)
                if info == expected:
                    require(info.file_size == entry["bytes"] and sha == entry["sha256"], "Firmware manifest mismatch")
                board, version = firmware_identity(data)
                images.append({"archive": path.name, "member": info.filename, "project": board,
                               "version": version, "bytes": len(data), "sha256": sha})
    assets = sorted([component_path.name, "TEST-COMPONENTS-PACKAGE.json", "COMPONENTS-MANIFEST.json",
                     "FIRMWARE-MANIFEST.json"] + [r["board"]+"-latest-local-progress.zip" for r in firmware])
    require(len(assets) == len(set(assets)) == 9 and len(images) == 6, "Unexpected release contents")
    return {"tag": "local-bios-progress-20261115", "assets_checked": assets, "images": images,
            "component_archive_sha256": bundle["sha256"], "component_files_verified": len(components),
            "archived_source_files": source_count, "component_board_labels": sorted({r["board"] for r in components})}


def inspect_profile(header, target, reference):
    fields = ("text_crc32", "text_rva", "text_bytes", "entry_rva", "image_bytes")
    pattern = r'\},(\d+)U,(\d+)U,(\d+)U,(\d+)U,(\d+)U,"W890_SAGE_0603/(AMITSE|Setup)"'
    matches = re.findall(pattern, header.read_text(encoding="utf-8"))
    rows = {m[5]: dict(zip(fields, map(int, m[:5]))) for m in matches}
    require(len(matches) == 2 and set(rows) == {"Setup", "AMITSE"}, "Ambiguous legacy profile")
    details = {}
    for cap in (target, reference):
        project, version = firmware_identity(cap)
        require(version == "0603", "Unexpected reference version")
        setup, volume = setup_volume(cap)
        browser = read_driver(volume, BROWSER, 7, 0x10, "AMITSE")
        actual = {"Setup": text_profile(setup), "AMITSE": text_profile(browser)}
        details[project] = {"cap_sha256": digest(cap), "profiles": actual,
                            "matches_header": {name: actual[name] == rows[name] for name in rows}}
    require(details["A5709"]["cap_sha256"] == "c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1"
            and all(details["A5709"]["matches_header"].values()) and not any(details["A5710"]["matches_header"].values()),
            "Legacy board attribution differs")
    return {"legacy_profile": "W890_SAGE_0603", "declared": rows, "actual_stock_inputs": details}


def inspect_dump(folder, stock):
    _, expanded = setup_volume(stock)
    ranges = {}
    count = 0
    for path in folder.rglob("*.bin"):
        if path.stat().st_size < 4*1024**2:
            continue
        data = path.read_bytes()
        if b"$FID\x04\x78\x00A5710\x00" not in data:
            continue
        count += 1
        sha = digest(data)
        if sha in ranges:
            continue
        for name, parent in (("stock CAP", stock), ("decompressed stock FV image", expanded)):
            offset = parent.find(data)
            if offset >= 0:
                ranges[sha] = {"parent": name, "offset": hex(offset), "bytes": len(data)}
                break
        require(sha in ranges, "A5710 dump needs independent review")
    require(count > 0, "No board dump material examined")
    return {"board_identified_files": count, "exact_ranges_by_sha256": dict(sorted(ranges.items()))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("stock", "se-cap", "probe-header", "legacy-release", "report"):
        parser.add_argument("--"+name, type=Path, required=True)
    parser.add_argument("--dump", type=Path)
    args = parser.parse_args()
    with zipfile.ZipFile(args.stock) as package:
        [name] = [n for n in package.namelist() if n.lower().endswith(".cap")]
        stock = package.read(name)
    require(digest(stock) == OFFICIAL["0603"][1], "Wrong A5710 baseline")
    result = {"release": old_release(args.legacy_release),
              "diagnostic_probe": inspect_profile(args.probe_header, stock, args.se_cap.read_bytes())}
    if args.dump:
        result["parameter_project_dump"] = inspect_dump(args.dump, stock)
    args.report.write_bytes((json.dumps(result, indent=2) + "\n").encode())
    print("Verified release members and the two original PE fingerprints")

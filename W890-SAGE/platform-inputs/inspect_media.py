"""Identify VM disks, saved states, packaged QEMU firmware and the board's parameter snapshots."""
import argparse
from collections import Counter
import hashlib
import json
import lzma
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
from uuid import UUID

BOARD = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BOARD), str(BOARD / "native-startup")]
from fv_fixture import X64_CODE, fv_free, size24
from verify_baseline import METADATA, require, stock_cap

BASELINE = "63cb18b44b39e2b532c87934fce7604c66c8c23f"
SLUG = "asus-pro-ws-w890-sage"
CAP_SHA = METADATA["firmware"]["cap_sha256"]
INSTALLER_SHA512 = ("5bcf9eed634e8575a37b74f445af41a2fe4106da512d0c30c368301d4c105037"
                    "fdfab40a5287367a28a957624cddebbc8c07e16c88ab6634f554cdf3d16bf543")
NV_VOLUME = UUID("fff12b8d-7696-4c8b-a985-2747075b4f50").bytes_le
SAVED = set((".qcow .qcow2 .qed .vdi .vhd .avhd .vhdx .avhdx .vmdk .vmem .vmsn .vmsd "
             ".vmss .vmx .vmxf .vbox .sav .ova .ovf .vmrs .vmgs .vmcx .vmstate .save "
             ".snap .snapshot .checkpoint .ckpt .vma .nvram .libvirt .pvs").split())
MEDIA = {".fd", ".rom", ".pflash", ".flash", ".img", ".raw", ".iso", ".spi", ".bios"}
HEADER_FILES = MEDIA | SAVED | {".bin", ".cap", ".dat", ".state", ".mem", ""}


def digest(path, algorithm="sha256"):
    with path.open("rb") as src:
        return hashlib.file_digest(src, algorithm).hexdigest()


def qemu_distribution(project, work, seven):
    tools = project / "local/BIOS-build-inputs/tools"
    package = tools / "uefi-vm-downloads/qemu-w64-setup-20260811.exe"
    require(digest(package, "sha512") == INSTALLER_SHA512, "Unexpected offline QEMU distribution")
    if not seven:
        if os.name == "nt":
            from inputs import seven_zip
            seven = seven_zip()
        else:
            seven = shutil.which("7zz") or shutil.which("7z")
    require(seven, "Supply an offline 7-Zip executable with --seven-zip")
    listing = subprocess.check_output([str(seven), "l", "-slt", str(package)])
    names = [line[7:].decode(errors="replace").replace("\\", "/") for line in listing.splitlines()
             if line.startswith(b"Path = ")][1:]
    with tempfile.TemporaryDirectory(dir=work) as folder:
        subprocess.run([str(seven), "x", "-y", "-o" + folder, str(package), "share/*.fd", "share/*.rom", "share/*.img"],
                       check=True, stdout=subprocess.DEVNULL)
        firmware = {p.name: digest(p) for p in sorted((Path(folder) / "share").glob("*.fd"))}
        other_images = {p.name: digest(p) for p in sorted((Path(folder) / "share").iterdir())
                        if p.is_file() and p.suffix.lower() in {".rom", ".img"}}
    require(set(firmware) == {Path(n).name for n in names if n.lower().endswith(".fd")},
            "Packaged firmware directory differs from the installer listing")
    require(firmware.get("edk2-x86_64-code.fd") == X64_CODE, "Unexpected plain x64 firmware")
    for name in ("edk2-x86_64-code.fd", "edk2-i386-vars.fd"):
        require(firmware[name] == digest(tools / "qemu-11.1.0/share" / name), "Loose input differs from package")
    return {"installer_sha512": INSTALLER_SHA512, "firmware": firmware, "additional_roms_and_images": other_images,
            "names_containing_w890": sum("w890" in n.lower() for n in names),
            "saved_state_or_platform_descriptor_names": sum(Path(n).suffix.lower() in SAVED | {".fdf", ".dsc"}
                                                           for n in names)}


def saved_format(head, tail):
    for sig, kind in ((b"QFI\xfb", "qcow"), (b"QEVM", "qemu-migration"),
                      (b"LibvirtQemudSave", "libvirt-save"), (b"LibvirtQemudPart", "libvirt-partial"),
                      (b"vhdxfile", "vhdx"), (b"KDMV", "vmdk"),
                      (b"# Disk DescriptorFile", "vmdk-descriptor"), (b"QED\0", "qed")):
        if head.startswith(sig):
            return kind
    if head[64:68] == bytes.fromhex("7f10dabe"):
        return "vdi"
    if head.startswith(b"conectix") or tail.startswith(b"conectix"):
        return "vhd"
    return None


def is_var_store(head, size):
    if head[16:32] != NV_VOLUME or head[40:44] != b"_FVH" or len(head) < 56:
        return False
    length = struct.unpack_from("<H", head, 48)[0]
    return (56 <= length <= len(head) and length % 2 == 0 and
            struct.unpack_from("<Q", head, 32)[0] == size and
            sum(struct.unpack_from("<" + "H" * (length // 2), head)) % 65536 == 0)


def classify(path, size, firmware):
    ext = path.suffix.lower()
    with path.open("rb") as src:
        head = src.read(512)
        tail = b""
        if size >= 512:
            src.seek(-512, 2)
            tail = src.read(512)
        signature = saved_format(head, tail)
        if signature:
            return "saved_format/" + signature
        if ext in SAVED and not (ext == ".nvram" and is_var_store(head, size)):
            return "state_or_config_name/" + ext[1:]
        if ext in {".fd", ".rom", ".img"}:
            match = firmware.get(digest(path))
            if match:
                return match
        if ext in {".fd", ".nvram", ".pflash"} and is_var_store(head, size):
            return "whole_file_is_nv_variable_fv"
        if ext in {".img", ".iso"} and head[510:512] == b"\x55\xaa" and (
                head[54:62] in (b"FAT12   ", b"FAT16   ") or head[82:90] == b"FAT32   "):
            return "fat_disk"
        if ext == ".iso":
            src.seek(16 * 2048 + 1)
            if src.read(5) == b"CD001":
                return "iso9660_disc"
        if ext in MEDIA:
            return "other_flat_media/" + ext[1:]
    return None


def scan_area(base, excluded, firmware, details):
    counts = Counter()
    kinds = Counter()
    def failed(error):
        counts["read_errors"] += 1
        details.append({"path": str(error.filename), "status": type(error).__name__})
    require(base.is_dir(), "Named inventory root is unavailable: " + str(base))
    for name, dirs, files in os.walk(base, onerror=failed, followlinks=False):
        folder = Path(name)
        keep = []
        for dn in sorted(dirs):
            child = folder / dn
            if dn in {".git", "__pycache__"} or child in excluded:
                continue
            try:
                attrs = child.lstat()
                if child.is_symlink() or getattr(attrs, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    counts["reparse_entries_skipped"] += 1
                else:
                    keep.append(dn)
            except OSError as err:
                failed(err)
        dirs[:] = keep
        for fn in sorted(files):
            p = folder / fn
            ext = p.suffix.lower()
            if ext in {".dsc", ".fdf", ".dec", ".inf"}:
                counts["build_descriptor_name_matches"] += 1
                details.append({"path": str(p), "kind": "build_descriptor_name"})
            if ext not in HEADER_FILES:
                continue
            try:
                attrs = p.lstat()
                if not stat.S_ISREG(attrs.st_mode) or getattr(attrs, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    counts["reparse_entries_skipped"] += 1
                    continue
                counts["headers_read"] += 1
                kind = classify(p, attrs.st_size, firmware)
                if kind:
                    kinds[kind] += 1
                    details.append({"path": str(p), "kind": kind, "bytes": attrs.st_size})
            except OSError as err:
                failed(err)
    return {"counts": dict(sorted(counts.items())), "identified": dict(sorted(kinds.items()))}


def parameter_snapshots(params):
    folder = params / "work" / SLUG / "parameter-evidence"
    rows = []
    for f in sorted((folder / "snapshots").glob("*.json")):
        data = f.read_bytes()
        obj = json.loads(data)
        sha = hashlib.sha256(data).hexdigest()
        require(f.stem == sha and obj["board_slug"] == SLUG and obj["cap_sha256"] == CAP_SHA and
                obj["role"] in {f"S{i:02}" for i in range(4,10)} and isinstance(obj["records"], list),
                "Unexpected parameter snapshot")
        require((folder / "current" / (obj["role"] + ".json")).read_bytes() == data, "Snapshot differs from current record")
        rows.append({"role": obj["role"], "records": len(obj["records"]), "sha256": sha})
    require(sorted(r["role"] for r in rows) == [f"S{i:02}" for i in range(4,10)], "Incomplete S04–S09 inventory")
    return sorted(rows, key=lambda r: r["role"])


def factory_pcd(params):
    # Reuse 63cb18b's board and section checks. Only inspect static factory inputs.
    sys.path.insert(0, str(BOARD / "native-startup/providers"))
    from stock import main_fv, u16, u32
    from pcd import pcd_sections
    cap = stock_cap(params / "bios_raw" / SLUG / METADATA["firmware"]["cap_name"])
    pei, dxe = pcd_sections(cap, main_fv(cap))
    data = pei[0x19]
    desc = u32(data, u32(data, 0x28) + (0x20-1) * 4)
    initialized, trailing_zeroes = u32(data, 0x14), u32(data, 0x24)
    offset = desc & 0xfffff
    require(u16(data, 0x44) == 383 and desc == 0x08006f98 and
            initialized <= offset <= initialized + trailing_zeroes - 8, "Unexpected factory PCD schema")
    return {"peim_pe_sha256": hashlib.sha256(pei[0x10]).hexdigest(),
            "peim_raw_section_sha256": hashlib.sha256(data).hexdigest(),
            "dxe_pe_sha256": hashlib.sha256(dxe[0x10]).hexdigest(),
            "dxe_raw_section_sha256": hashlib.sha256(dxe[0x19]).hexdigest(),
            "local_tokens": u16(data, 0x44), "local_0x20_descriptor": hex(desc),
            "local_0x20_initial_storage": "8 bytes in the zero-initialized range"}


def published_tree(history):
    paths = subprocess.check_output(["git", "-C", str(history), "ls-tree", "-r", "--name-only", "-z",
                                     BASELINE, "--", "W890-SAGE"]).decode().rstrip("\0").split("\0")
    require(paths and all(p.startswith("W890-SAGE/") for p in paths), "Missing baseline board subtree")
    return {"commit": BASELINE, "files": len(paths),
            "saved_state_or_flat_image_names": sum(Path(p).suffix.lower() in SAVED | MEDIA for p in paths),
            "dsc_fdf_names": sum(Path(p).suffix.lower() in {".dsc", ".fdf"} for p in paths)}


def pcd_file(inner, start, guid):
    free, _ = fv_free(inner, start)
    pos = (start + struct.unpack_from("<H", inner, start + 48)[0] + 7) & ~7
    while pos < free:
        size = size24(inner, pos + 20)
        if inner[pos:pos + 16] == UUID(guid).bytes_le:
            image = db = None
            i = pos + 24
            while i < pos + size:
                n = size24(inner, i)
                require(4 <= n <= pos + size - i, "Invalid PCD section size")
                data = inner[i + 4:i + n]
                if inner[i + 3] in (0x10, 0x12):
                    image = data
                if inner[i + 3] == 0x19 and data[:16] == UUID("3c7d193c-682c-4c14-a68f-552dea4f437e").bytes_le:
                    db = data
                i = (i + n + 3) & ~3
            require(image and db and len(db) >= 80 and struct.unpack_from("<I", db, 16)[0] == 7,
                    "Expected a PCD image and v7 database")
            return image, db
        pos = (pos + size + 7) & ~7
    raise ValueError("PCD file not found in the expected OVMF volume")


def ovmf_layout(path):
    # The reference OVMF and its project derivatives use the same outer FV/section layout.
    size = path.stat().st_size
    require(size == 3653632, "Different firmware size")
    code = path.read_bytes()
    sec = 0x78 + 24
    end = 0x78 + size24(code, 0x78 + 20)
    require(code[sec + 3] == 2 and code[sec + 4:sec + 20] ==
            UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf").bytes_le and
            struct.unpack_from("<H", code, sec + 20)[0] == 24 and end <= size, "Different firmware layout")
    dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=64 << 20)
    inner = dec.decompress(code[sec + 24:end], max_length=32 << 20)
    require(dec.eof and not dec.unused_data, "Invalid or oversized OVMF section")
    result = {}
    preceding = 0
    for stage, pos, guid in (("PEI", 0x80, "9b3ada4f-ae56-4c24-8dea-f03b7558ae50"),
                             ("DXE", 0xe0090, "80cf7257-87ab-47f9-a3fe-d50b76d89541")):
        image, db = pcd_file(inner, pos, guid)
        count = struct.unpack_from("<H", db, 68)[0]
        table = struct.unpack_from("<I", db, 40)[0]
        require(table + count * 4 <= len(db), "Invalid local PCD token table")
        result[stage] = {"local_tokens": count, "image_sha256": hashlib.sha256(image).hexdigest(),
                         "database_sha256": hashlib.sha256(db).hexdigest()}
        index = 0x20 - preceding - 1
        if 0 <= index < count:
            descriptor = struct.unpack_from("<I", db, table + index * 4)[0]
            result["local_0x20"] = {"stage": stage, "descriptor": hex(descriptor),
                                    "datum_type_nibble": (descriptor >> 24) & 15}
        preceding += count
    require("local_0x20" in result, "Token not defined")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=Path.cwd())
    parser.add_argument("--parameters", type=Path)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--seven-zip", type=Path)
    parser.add_argument("--history", type=Path, help="Local Git checkout containing the published 63cb18b tree")
    parser.add_argument("--candidate-code", type=Path, action="append", default=[],
                        help="Also inspect a local candidate CODE file. Other layouts need manual review.")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--local-details", type=Path, help="Optional private list of local candidate paths")
    args = parser.parse_args()
    project = args.project.resolve()
    params = (args.parameters or project.parent / "BIOS-Parametrorum-Praedefinitorum").resolve()
    work = (args.work or project / ".tmp-codex/W890-SAGE-inputs03/media").resolve()
    work.mkdir(parents=True, exist_ok=True)
    temp = work / "tmp"
    temp.mkdir(exist_ok=True)
    for var in ("TEMP", "TMP", "TMPDIR"):
        os.environ[var] = str(temp)
    distribution = qemu_distribution(project, temp, args.seven_zip)
    known = {h: "packaged_qemu_flash" for h in distribution["firmware"].values()}
    known.update({h: "packaged_qemu_rom_or_image" for h in distribution["additional_roms_and_images"].values()})
    areas = {name: project / "local" / name for name in
             ("BIOS", "BIOS-build-inputs", "BIOS-firmware", "BIOS-private-current-evidence", "tracks")}
    areas.update({"parameters/" + part: params / part / SLUG for part in ("boards","bios_raw","work","out")})
    areas["other_project_caches_at_inspection"] = project / ".tmp-codex"
    details = []
    excluded = {work, project / ".tmp-codex/W890-SAGE-inputs03",
                project / "local/tracks/W890-SAGE/platform-inputs"}
    observations = {key: scan_area(folder, excluded, known, details) for key, folder in areas.items()}
    candidates = {project / "local/BIOS-build-inputs/tools/qemu-11.1.0/share/edk2-x86_64-code.fd",
                  *args.candidate_code, *(Path(x["path"]) for x in details if x.get("kind") == "other_flat_media/fd")}
    profiles = {}
    for candidate in sorted(candidates):
        checksum = digest(candidate)
        if checksum not in profiles:
            try:
                profiles[checksum] = ovmf_layout(candidate)
            except (ValueError, lzma.LZMAError, struct.error):
                profiles[checksum] = {"inspection": "Other layout; manual review required"}
    require(profiles[X64_CODE].get("local_0x20", {}).get("datum_type_nibble") == 4, "Invalid OVMF control")
    result = {"board": METADATA["model"], "version": METADATA["version"], "baseline_commit": BASELINE,
              "cap_sha256": CAP_SHA, "qemu_distribution": distribution, "media": observations,
              "parameter_snapshots": parameter_snapshots(params), "factory_pcd": factory_pcd(params),
              "published_board_tree": published_tree(args.history) if args.history else None,
              "pcd_in_test_code_files_by_sha256": dict(sorted(profiles.items())),
              "method": {"filename_extensions_examined": sorted(HEADER_FILES),
                         "scope": "Current regular files in the listed roots. Inspect header/footer and filenames; skip .git, links and this round's output. Archive directories are covered by audit_archives.py. Flat-media classification alone does not establish board compatibility."}}
    if args.local_details:
        args.local_details.write_bytes((json.dumps(details, indent=2) + "\n").encode())
    result_bytes = (json.dumps(result, indent=2) + "\n").encode()
    if args.report:
        args.report.write_bytes(result_bytes)
    else:
        sys.stdout.buffer.write(result_bytes)
    require(not any(r["counts"].get("read_errors") for r in observations.values()),
            "Some input files could not be read; consult the report before drawing conclusions")


if __name__ == "__main__":
    main()

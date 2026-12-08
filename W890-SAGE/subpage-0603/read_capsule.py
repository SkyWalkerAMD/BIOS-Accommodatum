"""Read a complete A5710 0603 Security subpage review image back through two independent parsers."""
import argparse
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
import struct
import subprocess
import tempfile
from uuid import UUID
from zipfile import ZipFile

from build_subpage import BOARD, EFI, FFS, HERE, PE, SPF
from native.verify_native import BROWSER, BROWSER_SHA, DEFAULT_INPUT, expand_guided, u16, u24, u32
from verify_baseline import METADATA, digest, require, stock_cap
from verify_review import EXTRACTOR_EXE, EXTRACTOR_ZIP, fingerprint, fv_header, read_sections, signature_status

OUTER = 0x1841000
VOLUME_END = OUTER + 0x630000
CONTAINER = UUID("9e21fd93-9c72-4c15-8c4b-e77f1db2d792")
SETUP = UUID("899407d7-99fe-43d8-9a21-79ec328cac21")
PAGES = UUID("fe612b72-203c-47b1-8560-a66d946eb371")
AMITSE = UUID(BROWSER)
DRIVER = UUID("aa0c22a7-52bb-4d69-8eef-f5f79e3e7c20")
HII_DATABASE = UUID("ef9fc172-a1b2-4693-b327-6d32fc416042")
HII_STRING = UUID("0fd96974-23aa-4cdc-b9cb-98d17750322a")
BROWSER_FILE = "A5710-0603-AMITSE.pe"


def aligned(value):
    return (value + 7) & ~7


@dataclass(frozen=True)
class File:
    guid: UUID
    offset: int
    data: bytes

    @property
    def next_offset(self):
        return aligned(self.offset + len(self.data))


def walk(volume):
    """Walk validated PI standard FFS headers, preserving the full file including its header."""
    header = fv_header(volume)
    header_size = u16(volume, 48)
    require(header_size == 72 and u32(volume, 56) * u32(volume, 60) == len(volume)
            and bytes(volume[64:72]) == bytes(8), "A5710 FV block map")
    pos = aligned(header_size)
    files = []
    while pos < len(volume) and volume[pos:pos+24] != b"\xff"*24:
        h = volume[pos:pos+24]
        require(len(h) == 24 and h[19] == 0 and h[23] == 0xf8
                and h[17] == 0xaa, "Unexpected A5710 FFS state, attributes or fixed data checksum")
        require((sum(h) - h[17] - h[23]) % 256 == 0, "Invalid FFS header checksum")
        size = u24(h, 20)
        end = pos + size
        following = aligned(end)
        require(24 <= size < 0xffffff and following <= len(volume), "FFS extends beyond FV")
        require(volume[end:following] == b"\xff"*(following-end), "Non-erased FFS alignment")
        files.append(File(UUID(bytes_le=h[:16]), pos, volume[pos:end]))
        pos = following
    require(files and volume[pos:] == b"\xff"*(len(volume)-pos), "Unaccounted data at end of FV")
    return files, header


def one(files, guid):
    matches = [item for item in files if item.guid == guid]
    require(len(matches) == 1, "Missing or duplicate FFS " + str(guid))
    return matches[0]


def same_identity(before, after):
    return before[:16] == after[:16] and before[17:20] == after[17:20] and before[23] == after[23]


def native_extract(candidate, archive, work):
    require(digest(archive.read_bytes()) == EXTRACTOR_ZIP, "Wrong UEFIExtract NE A75 archive")
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp)
        tool = folder / "UEFIExtract.exe"
        with ZipFile(archive) as package:
            executable = package.read(tool.name)
        require(digest(executable) == EXTRACTOR_EXE, "Wrong UEFIExtract executable")
        tool.write_bytes(executable)
        names = ("Setup", "SPF", "AMITSE", "Subpage")
        guids = [str(g).upper() for g in (SETUP, PAGES, AMITSE, DRIVER)]
        env = os.environ.copy()
        env.update(dict.fromkeys(("TMP", "TEMP", "TMPDIR"), str(folder)))
        process = subprocess.run([tool, candidate.resolve(), *guids, "-o", *names,
                                  "-m", *("body",)*4, "-t", "10", "18", "10", "10"],
                                 cwd=folder, env=env, capture_output=True)
        paths = [folder / name / "body.bin" for name in names]
        missing = [name for name, path in zip(names, paths, strict=True) if not path.is_file()]
        require(process.returncode == 0,
                f"UEFIExtract exited with {process.returncode}; absent outputs: {', '.join(missing)}")
        require(set(folder.rglob("body.bin")) == set(paths), "Unexpected raw extraction output count")
        return {name: path.read_bytes() for name, path in zip((PE, SPF, BROWSER_FILE, EFI), paths, strict=True)}


def inner_layout(before, after, extracts):
    old_stream = expand_guided(before[24:])
    new_stream = expand_guided(after[24:])
    require(old_stream[:16] == new_stream[:16] and u32(new_stream, 12) == len(new_stream)-8
            and len(old_stream) == len(new_stream), "Nested FV section boundaries")
    old_fv, new_fv = old_stream[16:], new_stream[16:]
    old, _ = walk(old_fv)
    new, header = walk(new_fv)
    require(old_fv[:u16(old_fv, 48)] == new_fv[:u16(new_fv, 48)] and len(old) == 497
            and [f.guid for f in old] == [f.guid for f in new], "Original 497 inner FFS order or FV header differs")
    differences = {}
    for source, result in zip(old, new, strict=True):
        if source.data == result.data:
            continue
        guid = source.guid
        require(guid in (SETUP, PAGES) and guid not in differences and same_identity(source.data, result.data),
                "Unexpected changed inner FFS " + str(guid))
        original = read_sections(source.data, guid == PAGES)
        actual = read_sections(result.data, guid == PAGES)
        target = 0x10 if guid == SETUP else 0x18
        require(list(original) == list(actual) and
                all(original[k] == actual[k] for k in actual if k != target), "Unexpected changed companion section")
        expected = extracts[PE] if guid == SETUP else PAGES.bytes_le + extracts[SPF]
        require(actual[target] == expected, "Raw walk and UEFIExtract disagree on " + str(guid))
        differences[guid] = {"old_offset": hex(source.offset), "offset": hex(result.offset),
                             "stock": fingerprint(source.data), "final": fingerprint(result.data),
                             "changed_section_type": hex(target)}
    require(set(differences) == {SETUP, PAGES}, "Both paired menu resources must differ")
    browser = read_sections(one(new, AMITSE).data, True)[0x10]
    require(browser == extracts[BROWSER_FILE] and digest(browser) == BROWSER_SHA,
            "The original AMITSE must be identical in both parsers")
    return {"volume": header, "files": len(new), "original_ffs_byte_identical": len(new)-len(differences),
            "original_ffs_order_preserved": True, "free_bytes": len(new_fv)-new[-1].next_offset,
            "changed_files": {str(g): data for g, data in differences.items()}}


def physical_layout(stock, final, extracts):
    old_view, new_view = memoryview(stock), memoryview(final)
    require(old_view[:OUTER] == new_view[:OUTER] and old_view[VOLUME_END:] == new_view[VOLUME_END:],
            "Bytes outside the selected physical FV changed")
    old_fv, new_fv = stock[OUTER:VOLUME_END], final[OUTER:VOLUME_END]
    old, _ = walk(old_fv)
    new, header = walk(new_fv)
    a, b = one(old, CONTAINER), one(new, CONTAINER)
    require(a.offset == b.offset and same_identity(a.data, b.data) and a.data[18] == 0x0b,
            "Original parent identity or location changed")
    child = one(new, DRIVER)
    require(not any(f.guid == DRIVER for f in old) and child.data[18] == 0x07 and
            child.offset == old[-1].next_offset and new[-1] == child,
            "Child DXE is outside the original erased tail")
    boundary = a.next_offset
    require(new_fv[:a.offset] == old_fv[:a.offset] and new_fv[boundary:child.offset] == old_fv[boundary:child.offset]
            and new_fv[child.next_offset:] == old_fv[child.next_offset:], "Bytes outside the two declared slots changed")
    originals = {f.offset: f for f in old if f != a}
    require({f.offset: f for f in new if f.offset in originals} == originals, "Original outer FFS moved or changed")
    extras = [f for f in new if f.offset not in originals and f not in (b, child)]
    require(len(extras) == 1, "Unexpected outer FFS other than the child and parent pad")
    pad = extras[0]
    require(pad.offset == b.next_offset and pad.offset + len(pad.data) == boundary and pad.data[18] == 0xf0
            and pad.data[24:] == b"\xff"*(len(pad.data)-24), "Invalid parent slot padding")
    sections = read_sections(child.data, False)
    depex = b"\x02" + HII_DATABASE.bytes_le + b"\x02" + HII_STRING.bytes_le + b"\x03\x08"
    require(list(sections) == [0x13, 0x10] and sections[0x13] == depex,
            "Invalid child DXE DEPEX or section layout")
    require(sections[0x10] == extracts[EFI], "Child PE differs between UEFIExtract and physical FFS")
    extracts[FFS] = child.data
    inner = inner_layout(a.data, b.data, extracts)
    return {"outer": header, "physical_fv_start": hex(OUTER), "physical_fv_end_exclusive": hex(VOLUME_END),
            "original_outer_ffs": len(old), "final_outer_ffs": len(new),
            "original_outer_ffs_byte_and_offset_identical_except_parent": len(originals),
            "original_outer_offsets_preserved": True, "all_bytes_outside_two_slots_equal": True,
            "parent_slot": {"start": hex(OUTER+a.offset), "end_exclusive": hex(OUTER+boundary),
                            "pad_bytes": len(pad.data)},
            "child_dxe": {"guid": str(DRIVER), "cap_offset": hex(OUTER+child.offset), **fingerprint(child.data),
                          "aligned_end_exclusive": hex(OUTER+child.next_offset), "header_checksum_valid": True,
                          "data_checksum_attribute": False, "fixed_checksum_byte": "0xaa",
                          "dependency": "HII Database AND HII String", "depex_hex": depex.hex(),
                          "required_protocols": [str(HII_DATABASE), str(HII_STRING)],
                          "pe32_section_matches_uefiextract": True},
            "free_tail_bytes": len(new_fv)-child.next_offset, "inner": inner}


def verify(stock_path, candidate, extractor, expected, work):
    stock = stock_cap(stock_path)
    final = candidate.read_bytes()
    require(len(final) == len(stock) and final.count(b"$FID") == 1, "CAP size or FID count")
    fid = final.index(b"$FID")
    require(final[fid+7:fid+13] == b"A5710\0" and final[fid+32:fid+44] == b"05\x0035\x0006\x0003\x00"
            and b"Pro WS W890-SAGE\0" in final, "Board or version mismatch")
    extracts = native_extract(candidate, extractor, work)
    layout = physical_layout(stock, final, extracts)
    for name in (PE, SPF, EFI, FFS):
        require(extracts[name] == (expected/name).read_bytes(), "Extracted bytes differ from the build: " + name)
    signature = signature_status(stock, final)
    final_fingerprint = fingerprint(final)
    with candidate.open("rb") as stream:
        require(hashlib.file_digest(stream, "sha256").hexdigest() == final_fingerprint["sha256"],
                "CAP changed during independent extraction")
    return extracts, {"board": METADATA["model"], "project": "A5710", "bios": "0603", "file": candidate.name,
                      "purpose": "offline native Security subpage review", "flashback_candidate": False,
                      "stock_cap": fingerprint(stock), "review_cap": final_fingerprint, "signature": signature,
                      "independent_extractor": {"name": "UEFIExtract NE A75", "archive_sha256": EXTRACTOR_ZIP,
                                                "exe_sha256": EXTRACTOR_EXE},
                      "extracted": {name: fingerprint(data) for name, data in extracts.items()},
                      "build_files_byte_identical": [PE, SPF, EFI, FFS], "factory_amitse_byte_identical": True,
                      "volumes": layout}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=DEFAULT_INPUT)
    for flag in ("cap", "extractor-zip", "out", "report"):
        parser.add_argument("--" + flag, type=Path, required=True)
    parser.add_argument("--expected", type=Path, default=HERE, help="Directory of the separate component build")
    project = next((p for p in BOARD.parents if (p/".git").exists()), Path.cwd())
    parser.add_argument("--work", type=Path, default=project/".tmp-codex"/"W890-SAGE"/"capsuleread-4afb670")
    args = parser.parse_args()
    require(args.out.resolve() != args.expected.resolve(), "Readback and independent build directories must differ")
    extracts, report = verify(args.stock, args.cap, args.extractor_zip, args.expected, args.work)
    args.out.mkdir(parents=True, exist_ok=True)
    for name, data in extracts.items():
        (args.out/name).write_bytes(data)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_bytes((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print(report["review_cap"]["sha256"], "four build files match the final CAP; factory payload signature invalid")


if __name__ == "__main__":
    main()

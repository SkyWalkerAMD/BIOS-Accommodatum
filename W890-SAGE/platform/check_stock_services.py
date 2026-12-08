"""Run two original W890-SAGE support files through the normal PI dispatcher in OVMF."""
import argparse
import json
import lzma
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile
from uuid import UUID

BOARD = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BOARD), str(BOARD / "qa")]
from build import link_app, sha
from qemu_console import VirtualConsole
from verify_baseline import METADATA, digest, require, stock_cap

# Fixed FFS and PE identities of both original drivers, in dependency order.
DRIVERS = (
    ("fe9af6aa-17f9-4a67-b009-e37579385de5", 0x181e118,
     "19262570fe26127af7513529baa0778b81a89f2a818275849c10860c35d465d3"),
    ("56d60ee4-5ccf-485c-bbbb-fedae2b24146", 0x18203c8,
     "08976ac2896c362c4d86203ebdd0bb3fb036c175a0abb092ac76d99cf16e0f57"),
)


def make_volume(cap, include_browser):
    meta = METADATA["setup"]
    start = meta["guided_section_cap_offset"]
    raw = lzma.decompress(cap[start + 24:start + meta["guided_section_bytes"]], format=lzma.FORMAT_ALONE)
    size = 4 * 1024 * 1024 if include_browser else 65536
    header = bytearray(72)
    header[16:32] = UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le
    struct.pack_into("<Q4sIHHHBBII", header, 32, size, b"_FVH", 0x0004feff, 72, 0, 0, 0, 2,
                     size // 4096, 4096)
    struct.pack_into("<H", header, 50, -sum(struct.unpack("<36H", header)) & 0xffff)
    image = bytearray(header)
    files = []
    for guid, pos, expected in DRIVERS:
        length = int.from_bytes(raw[pos + 20:pos + 23], "little")
        ffs = raw[pos:pos + length]
        require(ffs[:16] == UUID(guid).bytes_le and ffs[18] == 7 and ffs[27] == 0x13, "Stock FFS identity")
        dep_length = int.from_bytes(ffs[24:27], "little")
        dep = ffs[28:24 + dep_length]
        p = (24 + dep_length + 3) & ~3
        pe_length = int.from_bytes(ffs[p:p + 3], "little")
        require(ffs[p + 3] == 0x10 and digest(ffs[p + 4:p + pe_length]) == expected, "Stock PE identity")
        files.append({"guid": guid, "ffs_sha256": digest(ffs), "pe_sha256": expected, "depex_sha256": digest(dep)})
        image.extend(ffs)
        image.extend(b"\xff" * (-len(image) % 8))
    if include_browser:
        # Keep the matching factory Setup, AMITSE and its page data together,
        # including their original headers, compression and dependencies.
        for guid, filetype in (("fe612b72-203c-47b1-8560-a66d946eb371", 2),
                               ("b1da0adf-4f77-4070-a88e-bffe1c60529a", 7),
                               (meta["ffs_guid"], 7)):
            key = UUID(guid).bytes_le
            pos = raw.find(key)
            matches = []
            while pos >= 0:
                hdr = raw[pos:pos + 24]
                if len(hdr) == 24 and hdr[18] == filetype and hdr[23] == 0xf8:
                    require((sum(hdr) - hdr[17] - hdr[23]) % 256 == 0, "Invalid factory FFS header")
                    length = int.from_bytes(hdr[20:23], "little")
                    require(length >= 24 and pos + length <= len(raw), "Invalid factory FFS length")
                    matches.append(raw[pos:pos + length])
                pos = raw.find(key, pos + 1)
            require(len(matches) == 1, "Expected one stock FFS " + guid)
            files.append({"guid": guid, "ffs_sha256": digest(matches[0])})
            image.extend(matches[0])
            image.extend(b"\xff" * (-len(image) % 8))
    require(len(image) <= size, "Diagnostic volume full")
    return bytes(image).ljust(size, b"\xff"), files


def check(args):
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    volume, files = make_volume(stock_cap(args.firmware), args.include_browser)
    volume_path = work / "stock_services.fv"
    volume_path.write_bytes(volume)
    assembly = ('.section .rdata,"dr"\n.balign 8\n.globl stock_volume\nstock_volume:\n.incbin ' +
                json.dumps(volume_path.as_posix(), ensure_ascii=False) + '\n.text\n')
    header = (f"extern const unsigned char stock_volume[{len(volume)}];\n" +
              "__asm__(" + json.dumps(assembly, ensure_ascii=False) + ");\n")
    (work / "stock_services.h").write_bytes(header.encode("utf-8"))
    probe = link_app(args.zig.resolve(), work, [BOARD / "ui/vm.c", BOARD / "platform/stock_volume.c"],
                     "W890-StockServices-VM.efi")
    with tempfile.TemporaryDirectory(dir=work) as directory:
        directory = Path(directory)
        variables = directory / "vars.fd"
        shutil.copyfile(args.vars_template, variables)
        with VirtualConsole(args.qemu.resolve(), args.code.resolve(), variables, probe, directory / "guest") as vm:
            vm.wait("W890_BEFORE_DISPATCH", 60)
            try:
                vm.wait("W890_VOLUME_DONE", 25)
            except AssertionError:
                # Preserve an observable guest failure as a result, never as a pass.
                pass
        log = vm.debug.read_bytes()
    markers = [m.decode() for m in re.findall(rb"(?m)^W890_[A-Z_]+(?=\r?$)", log)]
    ordered = [s for s in markers if s in ("W890_ABSENT", "W890_PRESENT", "W890_QUERY_ERROR")]
    completed = "W890_VOLUME_DONE" in markers and len(ordered) == 4
    drivers_seen = [row["guid"] for row in files if
                    re.search(rb"(?im)^Loading driver\s+" + row["guid"].encode(), log)]
    driver = None
    failed = []
    for entry in log.splitlines():
        loaded = re.match(rb"Loading driver ([0-9A-Fa-f-]{36})$", entry)
        if loaded:
            driver = loaded.group(1).decode().lower()
        if driver in drivers_seen:
            error = re.match(rb"Error: Image at [0-9A-Fa-f]+ start failed: ([A-Za-z ]+)$", entry)
            if error:
                failed.append({"guid": driver, "status": error.group(1).decode()})
    exception = re.search(rb"(?i)X64 Exception Type\s*-\s*([0-9A-F]+)", log)
    return {"stock_cap_sha256": METADATA["firmware"]["cap_sha256"], "stock_ffs": files,
            "scratch_volume_sha256": digest(volume), "ovmf_code_sha256": sha(args.code),
            "stock_browser_included": args.include_browser, "driver_load_messages": drivers_seen,
            "stock_driver_start_errors": failed, "wait_for_dispatch_seconds": 25,
            "guest_exception_type": exception.group(1).decode() if exception else None,
            "ordered_protocol_guids": ["83e72b1e-6842-407c-96c3-6bdee8255034", "fd480a76-b134-4ef7-adfe-b0e054639807"],
            "dispatcher_completed": completed, "both_services_present_after": ordered[-2:] == ["W890_PRESENT"] * 2 if completed else None,
            "guest_markers": markers, "scope": "byte-identical stock FFS files and original DEPEX, guest-only PI dispatch"}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    for name in ("zig", "firmware", "qemu", "code", "vars-template", "work"):
        ap.add_argument("--" + name, type=Path, required=True)
    ap.add_argument("--include-browser", action="store_true", help="also offer stock Setup, AMITSE and page data")
    args = ap.parse_args()
    output = json.dumps(check(args), indent=2) + "\n"
    (args.work / "stock-services.json").write_bytes(output.encode())
    print(output, end="")

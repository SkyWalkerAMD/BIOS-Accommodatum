"""Check whether this OVMF guest meets the exact stock Setup DXE dispatch expression."""
import argparse
import hashlib
import json
import lzma
from pathlib import Path
import re
import shutil
import struct
import sys
from uuid import UUID

BOARD = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(BOARD), str(BOARD / "qa")]
from build import link_app, sha
from qemu_console import VirtualConsole
from verify_baseline import METADATA, require, stock_cap, unpack_setup


def dependencies(cap):
    pe = unpack_setup(cap)
    s = METADATA["setup"]
    pos = s["guided_section_cap_offset"]
    end = pos + s["guided_section_bytes"]
    expanded = lzma.decompress(cap[pos + 24:end], format=lzma.FORMAT_ALONE)
    pos = s["pe_offset_in_expanded"]
    # Validate the enclosing FFS/file type, section order and full Setup image.
    start = pos - 196
    require(UUID(bytes_le=expanded[start:start + 16]) == UUID(s["ffs_guid"]) and
            expanded[start + 18] == 7, "Unrecognized Setup DXE FFS")
    section = start + 24
    count = int.from_bytes(expanded[section:section + 3], "little")
    require(expanded[section + 3] == 0x13, "Expected a DXE DEPEX section")
    pe_start = (section + count + 3) & ~3
    require(pe_start + 4 == pos and expanded[pe_start + 3] == 0x10 and
            expanded[pos:pos + len(pe)] == pe, "DEPEX belongs to another image")
    expr = expanded[section + 4:section + count]
    guids = []
    cur = 0
    while cur < len(expr) and expr[cur] == 2:
        guids.append(UUID(bytes_le=expr[cur + 1:cur + 17]))
        cur += 17
    require(len(guids) == 9 and expr[cur:] == bytes([3]) * 8 + bytes([8]),
            "Expected nine PUSH operations combined by AND, followed by END")
    return guids, hashlib.sha256(expr).hexdigest()


def check(args):
    work = args.work.resolve()
    work.mkdir(parents=True, exist_ok=True)
    guids, expr_hash = dependencies(stock_cap(args.firmware))
    rows = []
    for guid in guids:
        a, b, c = struct.unpack_from("<IHH", guid.bytes_le)
        tail = ",".join(hex(i) for i in guid.bytes[8:])
        rows.append(f"{{{hex(a)}, {hex(b)}, {hex(c)}, {{{tail}}}}}")
    (work / "setup_depex.h").write_bytes(
        ("static W890_GUID protocols[] = {\n" + ",\n".join(rows) + "\n};\n").encode("ascii"))
    probe = link_app(args.zig.resolve(), work, [BOARD / "ui/vm.c", BOARD / "platform/probe.c"],
                     "W890-StockSetup-Dependencies-VM.efi")
    # A new run gets a new store and ESP. Re-running is safe in the same workspace.
    import tempfile
    with tempfile.TemporaryDirectory(dir=work) as run:
        run = Path(run)
        variables = run / "vars.fd"
        shutil.copyfile(args.vars_template, variables)
        with VirtualConsole(args.qemu.resolve(), args.code.resolve(), variables, probe, run / "guest") as vm:
            vm.wait("W890_PROBE_DONE", timeout=60)
        log = vm.debug.read_bytes()
    observations = re.findall(rb"W890_DEP_([0-9])_(FOUND|ABSENT)", log)
    require([int(i) for i, _ in observations] == list(range(len(guids))), "Incomplete guest observation")
    protocols = [{"guid": str(guids[int(i)]), "installed": value == b"FOUND"} for i, value in observations]
    return {"model": METADATA["model"], "version": METADATA["version"],
            "stock_cap_sha256": METADATA["firmware"]["cap_sha256"],
            "stock_setup_pe_sha256": METADATA["setup"]["pe_sha256"], "depex_sha256": expr_hash,
            "probe_efi_sha256": sha(probe), "ovmf_code_sha256": sha(args.code),
            "stock_setup_dxe_can_dispatch_in_test_vm": all(row["installed"] for row in protocols),
            "protocols": protocols, "scope": "LocateProtocol in OVMF; unmodified stock Setup DXE prerequisites"}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    for flag in ("zig", "firmware", "qemu", "code", "vars-template", "work"):
        ap.add_argument("--" + flag, type=Path, required=True)
    args = ap.parse_args()
    result = check(args)
    text = json.dumps(result, indent=2) + "\n"
    (args.work / "native-dispatch.json").write_bytes(text.encode())
    print(text, end="")

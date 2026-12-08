"""Independently cold-boot the IA32 HOB reader with and without the stock PEIM."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile


HERE = Path(__file__).resolve().parent
STARTUP = HERE.parent
BOARD = STARTUP.parent
sys.path[:0] = [str(BOARD), str(STARTUP), str(BOARD / "qa")]
from build_probes import build_image
from fv_fixture import IA32_CODE, INITIAL_HOB_SHA, PRODUCER_FFS, extend_ovmf, original_peim
from qemu_console import VirtualConsole
from verify_baseline import stock_cap

ZERO_HOBS = (
    ("W890_IA32_ZERO_3C15", "3c1526ff-d33e-4ba8-970d-4b9f289250a5", 0x121),
    ("W890_IA32_ZERO_7080", "7080648f-430e-430c-bc7a-6625d4583b74", 0xa68),
    ("W890_IA32_ZERO_AC45", "ac45d3d6-a36e-43a6-ad17-0a45bb47bed6", 0x15c),
)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def audit(args):
    work = args.work.resolve()
    work.mkdir(exist_ok=True, parents=True)
    run = Path(tempfile.mkdtemp(prefix="reader-", dir=work))
    tmp = run / "tmp"
    tmp.mkdir()
    for key in ("TMP", "TEMP", "TMPDIR"):
        os.environ[key] = str(tmp)
    app = build_image(args.zig.resolve(), run / "build", STARTUP / "hob_reader.c",
                      "W890-HobReader-IA32.efi", ia32=True)
    raw = app.read_bytes()
    pe = struct.unpack_from("<I", raw, 60)[0]
    require(raw[pe:pe + 4] == b"PE\0\0" and struct.unpack_from("<H", raw, pe + 4)[0] == 0x14c and
            struct.unpack_from("<H", raw, pe + 24 + 68)[0] == 10, "Expected IA32 EFI application")
    base = args.code_ia32.read_bytes()
    require(digest(base) == IA32_CODE, "Unexpected original IA32 OVMF CODE")
    cap = stock_cap(args.firmware)
    peim = original_peim(cap)
    rows = []
    for case, expected in (("unmodified_ovmf", "W890_IA32_HOB_ABSENT"),
                           ("stock_producer_in_ovmf", "W890_IA32_HOB_ONCE")):
        folder = run / case
        folder.mkdir()
        code = args.code_ia32.resolve()
        has_hob = case == "stock_producer_in_ovmf"
        if has_hob:
            code = folder / "guest-code.fd"
            code.write_bytes(extend_ovmf(base, ia32=True, pei_files=[peim]))
        varsfile = folder / "vars.fd"
        shutil.copyfile(args.vars_template, varsfile)
        guest = VirtualConsole(args.qemu.resolve(), code, varsfile, app, folder / "guest")
        ia32 = guest.app_copy.with_name("BOOTIA32.EFI")
        guest.app_copy.rename(ia32)
        with guest:
            guest.wait(expected, timeout=40)
            guest.wait("W890_IA32_DONE", timeout=12)
        trace = guest.debug.read_bytes()
        require(guest.process.returncode == 0 and digest(ia32.read_bytes()) == digest(raw),
                "QEMU exit or ESP readback mismatch")
        require(b"BOOTIA32.EFI" in trace, "Missing original IA32 removable-media load record")
        matches = re.findall(rb"(?m)^W890_HOB_DATA ([0-9a-f]+)\r?$", trace)
        require(len(matches) == int(has_hob), "Unexpected number of exported public payloads")
        payload = bytes.fromhex(matches[0].decode("ascii")) if matches else b""
        if has_hob:
            require(len(payload) == 0x390 and digest(payload) == INITIAL_HOB_SHA,
                    "Unexpected initial producer payload")
        zero_records = []
        for marker, guid, size in ZERO_HOBS:
            count = len(re.findall(rb"(?m)^" + marker.encode() + rb"\r?$", trace))
            require(count == int(has_hob), "Unexpected measurement for " + guid)
            if count:
                zero_records.append({"guid": guid, "effective_bytes": size, "observation": "unique and all zero",
                                     "sha256_derived_from_zero_check": digest(bytes(size))})
        rows.append({"case": case, "qemu_exit": guest.process.returncode, "observed": expected,
                     "code_sha256": digest(code.read_bytes()), "hob_count": len(matches),
                     "public_bytes": len(payload), "payload_sha256": digest(payload) if payload else None,
                     "zero_hobs": zero_records})
    return {"status": "passed", "stock_cap_sha256": digest(cap), "stock_peim_ffs_sha256": PRODUCER_FFS,
            "reader": {"file": app.name, "type": "IA32 EFI application", "bytes": len(raw),
                       "sha256": digest(raw)}, "network_devices": 0, "hardware_tested": False,
            "ovmf_vars_template_sha256": digest(args.vars_template.read_bytes()), "runs": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("zig", "qemu", "code-ia32", "vars-template", "firmware", "work", "report"):
        parser.add_argument("--" + arg, type=Path, required=True)
    args = parser.parse_args()
    result = audit(args)
    args.report.write_bytes((json.dumps(result, indent=2) + "\n").encode())
    print("PASS: empty IA32 control, exact 912-byte producer payload and three zero-only observations")

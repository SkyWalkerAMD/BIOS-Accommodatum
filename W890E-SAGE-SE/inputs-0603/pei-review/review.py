"""Cross-check HOB GUID membership in UEFIExtract leaf bodies from the stock 0603 capsule."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from uuid import UUID


HERE = Path(__file__).resolve().parent
BOARD = HERE.parents[1]
PROJECT = next((p for p in (BOARD, *BOARD.parents) if (p / ".git").exists()), BOARD)
GUID = UUID("7650a0f2-0d91-4b0c-923b-bdcf22d16435")
EXTRACTOR = "e372554c8ec1c8f1ad123d739072eb699cf011d12d2d71954bcdb63c79812fb0"
CATALOG = "9e7a3e9d92847e97bfccd02425c21b5e417f217a433555ac01345779ddb2ce18"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def info(folder):
    metadata = (folder / "info.txt").read_text(encoding="utf-8", errors="replace")
    return dict(re.findall(r"^(Subtype|File GUID): ([^\r\n]+)", metadata, re.M))


def scan(dump):
    matches = []
    creation_bodies = {}
    leaves = 0
    for path in dump.rglob("body.bin"):
        leaves += 1
        body = path.read_bytes()
        count = body.count(GUID.bytes_le)
        if not count:
            continue
        for parent in path.parents:
            if parent == dump.parent:
                raise ValueError("Expected an FFS owner for matching leaf")
            owner = info(parent)
            if "File GUID" in owner:
                break
        row = {"ffs": owner["File GUID"].lower(), "file_type": owner["Subtype"],
               "section": info(path.parent)["Subtype"], "image_sha256": sha(body),
               "guid_literals": count}
        if b"SiDataInitPreMem\x00" in body:
            row["embedded_ascii"] = "SiDataInitPreMem"
        if row["ffs"] == "c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f":
            start = {"TE image": 0x482, "PE32 image": 0x733}[row["section"]]
            creation_bodies[row["section"]] = body[start:start + 118]
        matches.append(row)
    first, second = creation_bodies["TE image"], creation_bodies["PE32 image"]
    if len(first) != 118 or len(second) != 118:
        raise ValueError("Incomplete PEIM routine")
    different = [i for i, (a, b) in enumerate(zip(first, second)) if a != b]
    # The GUID address (MOV ESI) and four CALL destinations are image-specific.
    for operand in (5, 0x2c, 0x4d, 0x60, 0x6b):
        opcode = 0xbe if operand == 5 else 0xe8
        if first[operand - 1] != opcode or second[operand - 1] != opcode:
            raise ValueError("Unexpected instruction at differing operand")
    permitted = {i for start in (5, 0x2c, 0x4d, 0x60, 0x6b) for i in range(start, start + 4)}
    if len(different) != 10 or not set(different) <= permitted:
        raise ValueError("PEIM conditional creation bodies differ beyond address operands")
    comparison = {"compared_bytes": len(first), "identical_bytes": len(first) - len(different),
                  "changed_bytes_in_address_operands": len(different)}
    return leaves, sorted(matches, key=lambda row: (row["ffs"], row["section"])), comparison


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capsule", type=Path)
    parser.add_argument("--extractor", type=Path, required=True)
    parser.add_argument("--catalog", type=Path, help="Local UEFITool NE alpha 69 executable with embedded CSV")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    source = next(path for path in (BOARD / "verify-stock.py", BOARD / "0603-menu/verify-stock.py")
                  if path.is_file())
    spec = importlib.util.spec_from_file_location("stock_readback", source)
    stock = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stock)
    extractor = args.extractor.resolve()
    if sha(extractor.read_bytes()) != EXTRACTOR:
        raise ValueError("Unexpected UEFIExtract build")
    scratch = PROJECT / ".tmp-codex/w890e-inputs0603/independent"
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as directory:
        work = Path(directory)
        image = work / "stock.cap"
        image.write_bytes(stock.read_cap(args.capsule))
        env = dict(os.environ, TEMP=directory, TMP=directory, TMPDIR=directory)
        subprocess.run([str(extractor), image.name, "dump"], cwd=work, env=env,
                       stdout=subprocess.DEVNULL, check=True)
        leaves, matches, comparison = scan(work / "stock.cap.dump")
    if leaves != 2343 or len(matches) != 6:
        raise ValueError("Unexpected leaf inventory")
    result = {"stock_cap_sha256": stock.CAP_SHA, "extractor_sha256": EXTRACTOR, "hob_guid": str(GUID),
              "body_files_scanned": leaves, "matching_images": matches,
              "c7d9baf4_conditional_creation_body_comparison": comparison, "pei_execution_observed": False}
    if args.catalog:
        database = args.catalog.read_bytes()
        if sha(database) != CATALOG:
            raise ValueError("Unexpected UEFITool NE alpha 69 build")
        guids = {row["ffs"] for row in matches} | {
            str(GUID), "71202eee-5f53-40d9-ab3d-9e0c26d96657",
            "fd480a76-b134-4ef7-adfe-b0e054639807", "83e72b1e-6842-407c-96c3-6bdee8255034"}
        names = {}
        for guid in sorted(guids):
            row = re.search(rb"(?:^|[\r\n])" + guid.upper().encode() + rb",([^\r\n\x00]+)[\r\n]", database)
            names[guid] = row[1].decode() if row else None
        result["offline_tool_catalog"] = {"sha256": CATALOG, "guid_labels": names}
    encoded = json.dumps(result, indent=2) + "\n"
    if args.report:
        args.report.write_bytes(encoded.encode())
    else:
        print(encoded, end="")


if __name__ == "__main__":
    main()

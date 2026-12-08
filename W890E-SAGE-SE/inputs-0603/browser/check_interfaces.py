"""Read the stock SE 0603 PE images and the existing 1d685fe observation log."""
import argparse
import hashlib
import importlib.util
import json
import lzma
from pathlib import Path
import struct
import sys
from uuid import UUID
import zipfile


# The local UEFI reference headers are independently checked by inventory.py.
STANDARD = {
    "EFI_FORM_BROWSER2_PROTOCOL": "b9d4c360-bcfb-4f9b-9298-53c136982258",
    "EFI_HII_CONFIG_ACCESS_PROTOCOL": "330d4706-f2a0-4e4f-a369-b66fa8d54385",
    "EFI_HII_DATABASE_PROTOCOL": "ef9fc172-a1b2-4693-b327-6d32fc416042",
}
OBSERVATIONS_SHA = "89d4cb3cc0aa30f721b44361b5ff53527ad3f1ba257f74eeb8818ec8e4993cba"


def load_baseline(board):
    for parent in (board / "0603-menu", board):
        script = parent / "verify-stock.py"
        if script.is_file():
            spec = importlib.util.spec_from_file_location("w890_stock", script)
            reader = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(reader)
            return reader
    raise ValueError("The board's baseline verify-stock.py is required")


def last_snapshot(run):
    events = run["events"]
    snapshots = [i for i, e in enumerate(events) if e["op"] == "snapshot"]
    start, = [i for i, e in enumerate(events) if (e["op"], e["subject"]) == ("pi-start-begin", "amitse")]
    last = snapshots[-1]
    if last >= start:
        raise ValueError("Unexpected observation order")
    counts = {event["subject"]: int(event["value"], 16) for event in events[last:start]
              if event["op"] in ("browser2-count", "hii-count")}
    if counts != run["last_browser_and_hii_counts"]:
        raise ValueError("Summary counts differ from the original events")
    return {
        "run": run["run"],
        "last_snapshot": events[last]["subject"],
        "last_snapshot_event_ordinal": last + 1,
        "stock_amitse_start_event_ordinal": start + 1,
        "last_snapshot_counts": counts,
        "snapshots_after_amitse_start": sum(i > start for i in snapshots),
        "send_form_called_by_probe": run["send_form_called"],
    }


def inspect(board, firmware):
    stock = load_baseline(board)
    setup, amitse = stock.stock_drivers(firmware)
    report_path = board / "native-0603" / "results" / "native-results.json"
    data = report_path.read_bytes()
    if hashlib.sha256(data).hexdigest() != OBSERVATIONS_SHA:
        raise ValueError("Expected the unchanged 1d685fe native-results.json from its SHA-256 manifest")
    report = json.loads(data)
    if report["stock_cap_sha256"] != stock.CAP_SHA:
        raise ValueError("Stock CAP identity differs from the observation")
    return {
        "board": report["board"], "version": "0603", "cap_sha256": stock.CAP_SHA,
        "guid_literal_occurrences_in_stock_pe": {
            name: {"guid": guid, "setup": setup.count(UUID(guid).bytes_le),
                   "amitse": amitse.count(UUID(guid).bytes_le)} for name, guid in STANDARD.items()
        },
        "prior_observation_sha256": OBSERVATIONS_SHA,
        "prior_observations": [last_snapshot(run) for run in report["runs"]
                               if run["run"] in ("browser", "combined")],
    }


def emit(data, check):
    if check:
        if json.loads(check.read_text(encoding="utf-8-sig")) != data:
            raise ValueError("Recorded evidence differs from this readback")
        print("PASS")
    else:
        sys.stdout.buffer.write((json.dumps(data, indent=2) + "\n").encode("ascii"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path, help="stock 0603 CAP or ZIP")
    parser.add_argument("--check", type=Path, help="compare with a recorded JSON output")
    args = parser.parse_args()
    try:
        emit(inspect(Path(__file__).resolve().parents[2], args.firmware), args.check)
    except (OSError, ValueError, KeyError, IndexError, struct.error, zipfile.BadZipFile, lzma.LZMAError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()

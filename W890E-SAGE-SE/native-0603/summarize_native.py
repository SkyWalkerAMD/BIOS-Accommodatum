"""Check the phases, raw status events and artifact hashes of the published OVMF observation."""
import argparse
import hashlib
import json
from pathlib import Path


NOT_FOUND = 0x800000000000000E
BOARD_HOB = "7650a0f2-0d91-4b0c-923b-bdcf22d16435"


def require(condition, text):
    if not condition:
        raise ValueError(text)


def values(run, operation, subject):
    return [int(row["value"], 16) for row in run["events"]
            if row["op"] == operation and row["subject"] == subject]


def file_digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def examine(report, static):
    data = json.loads(report.read_bytes())
    inventory = json.loads(static.read_bytes())
    require(data["stock_cap_sha256"] == inventory["cap_sha256"], "CAP identity differs")
    require(data["stock_ffs_sha256"] == {k: v["sha256"] for k, v in inventory["files"].items()},
            "Firmware file identity differs from stock readback")
    runs = {r["run"]: r for r in data["runs"]}
    require(len(data["runs"]) == len(runs) == 5, "Expected five independent OVMF runs")
    for row in runs.values():
        require(file_digest(report.parent / row["artifact"]) == row["guest_efi_sha256"], "Guest EFI differs")
        shot = row["timeout_screen"]
        if shot:
            require(file_digest(report.parent / shot["artifact"]) == shot["sha256"], "Screenshot differs")
        require(not row["send_form_called"] and "setup" not in row["pi_reported_start_begin"],
                "Setup execution has changed; inspect the new observation")
    provider = runs["provider-entry"]
    require(values(provider, "config-table-present", "PI-HOB-list") == [1]
            and values(provider, "guid-extension-hob-count", BOARD_HOB) == [0],
            "Board handoff inventory differs")
    require(values(provider, "provider-depex", "EFI-PCD") == [0]
            and values(provider, "provider-resident-before", "platform_topology") == [0]
            and values(provider, "provider-interface-before", "83e72b1e") == [NOT_FOUND]
            and values(provider, "load-image", "platform_topology") == [0]
            and values(provider, "start-image-return", "platform_topology") == [NOT_FOUND],
            "Original provider entry status differs")
    require(values(runs["support"], "dispatch-return", "topology") == [0]
            and values(runs["support"], "pi-start-end", "platform_topology") == [1]
            and values(runs["support"], "dispatch-return", "registers") == [NOT_FOUND],
            "PI dispatch sequence differs")
    setup = runs["setup"]
    declared = inventory["files"]["setup"]["depex"]["required"]
    missing = []
    for dep in declared:
        status = set(values(setup, "locate-setup-dep", dep["guid"]))
        require(status in ({0}, {NOT_FOUND}), f"Missing or inconsistent lookup for {dep['guid']}")
        if status == {NOT_FOUND}:
            missing.append(dep["guid"])
    publishers = {inventory["files"][name]["provider_evidence"]["published_guid_operand"]
                  for name in ("platform_topology", "platform_registers")}
    require(len(declared) == 9 and set(missing) == publishers, "Setup dependencies differ")
    require(values(setup, "load-image-only", "setup") == [0]
            and values(setup, "image-hii-resource-bytes", "Setup") == [1779284]
            and values(setup, "dispatch-return", "base") == [NOT_FOUND], "Setup observation differs")
    attempts = []
    for key in ("browser", "combined"):
        row = runs[key]
        counts = row["last_browser_and_hii_counts"]
        require(row["exit"] == "host-deadline" and row["host_deadline_seconds"] > 0
                and values(row, "pi-start-begin", "amitse") == [1]
                and not values(row, "pi-start-end", "amitse")
                and not values(row, "dispatch-return", "browser")
                and row["passive_cpu_samples"] == ["amitse"] * 3, "AMITSE observation differs")
        require(counts["Setup-lists"] == counts["Setup-callback-owners"] == counts["amitse-send-form-owner"] == 0,
                "Native browser or HII owner has appeared")
        attempts.append({"mode": key, "host_deadline_seconds": row["host_deadline_seconds"],
                         "samples_in_stock_amitse": len(row["passive_cpu_samples"]),
                         "dispatch_return_observed": False, "screen_sha256": row["timeout_screen"]["sha256"]})
    return {
        "board": data["board"], "version": data["version"], "cap_sha256": data["stock_cap_sha256"],
        "topology_hob": BOARD_HOB, "topology_hob_matches": 0,
        "original_topology_start_image": f"0x{NOT_FOUND:016x} (EFI_NOT_FOUND)",
        "setup_depex_present": len(declared) - len(missing), "setup_depex_total": len(declared),
        "setup_missing_protocols": missing, "original_setup_image_hii_resource_bytes": 1779284,
        "setup_entry_observed": False, "last_snapshot_native_setup_hii_lists": 0,
        "last_snapshot_native_setup_callback_owners": 0, "native_send_form_called_by_probe": False,
        "native_browser_attempts": attempts, "native_menu_acceptance": "not reached",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="native-results.json beside the resulting EFI and PNG files")
    parser.add_argument("--check", type=Path, help="compare to a saved summary")
    parser.add_argument("--report", dest="output", type=Path, help="write a summary as UTF-8 JSON")
    args = parser.parse_args()
    result = examine(args.report, Path(__file__).resolve().parent / "dependencies/readback.json")
    if args.check:
        require(result == json.loads(args.check.read_bytes()), "Observed outcomes differ from the saved summary")
    if args.output:
        args.output.write_bytes((json.dumps(result, indent=2) + "\n").encode("utf-8"))
    else:
        print(json.dumps(result, indent=2))

"""Read the native runner's post-dispatch logs and cross-check its bounded observations."""

import argparse
import hashlib
import json
from pathlib import Path
import re


DATA = "fe9af6aa-17f9-4a67-b009-e37579385de5"
SECOND = "56d60ee4-5ccf-485c-bbbb-fedae2b24146"
BROWSER = "b1da0adf-4f77-4070-a88e-bffe1c60529a"
CASE_IMAGES = {
    "no-board-hobs": [DATA], "stock-data-dxe": [DATA],
    "both-stock-providers": [DATA, SECOND], "with-stock-setup": [DATA, SECOND],
    "with-stock-browser": [DATA, BROWSER],
}
RETURNS = {SECOND: {"0x1d43", "0x144e"}, BROWSER: {"0x7653", "0x69a6"}}


def check(ok, message):
    if not ok:
        raise ValueError(message)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def review(work, browser_report, reader_report):
    record = json.loads((work / "chain-result.json").read_bytes())
    browser = json.loads(browser_report.read_bytes())
    reader = json.loads(reader_report.read_bytes())
    parsed = list(CASE_IMAGES)
    check([row["name"] for row in record["dxe"]] == parsed, "Expected all five native DXE cases")
    check(reader["reader"]["sha256"] == record["own_diagnostic_images"]["W890-HobReader-IA32.efi"]["sha256"],
          "The integrated run used a different IA32 reader")
    handoff = (work / "initial-public-hobs.bin").read_bytes()
    segments = reader["runs"][1]["zero_hobs"]
    check(len(handoff) == record["transferred_significant_bytes"] == 4213 and
          digest(handoff) == record["transfer_sha256"] and digest(handoff[:912]) == reader["runs"][1]["payload_sha256"],
          "Integrated hand-off identity mismatch")
    ix = 912
    for segment in segments:
        size = segment["effective_bytes"]
        value = handoff[ix:ix + size]
        check(value == bytes(size) and digest(value) == segment["sha256_derived_from_zero_check"],
              "Replayed effective zero segment differs from the IA32 witness")
        ix += size
    check(ix == len(handoff), "Trailing bytes in the public hand-off")

    results = []
    for case in record["dxe"]:
        name = case["name"]
        raw = (work / name / "debug.local.log").read_bytes().decode("latin1")
        parts = re.split(r"(?m)^W890_VOLUME_ACCEPTED\r?$", raw)
        check(len(parts) == 2, "Ambiguous volume-submission boundary")
        tail = parts[1]
        loads = [guid.lower() for guid in re.findall(r"(?mi)^Loading driver ([a-f0-9-]{36})\r?$", tail)]
        stock = [g for g in loads if g in {item["guid"] for item in record["stock_ffs"]}]
        check(stock == CASE_IMAGES[name] == [row["guid"] for row in case["driver_loader"]],
              "Factory image load records differ for " + name)
        masks = re.findall(r"(?m)^W890_NATIVE_DEPEX_([01]{9})\r?$", tail)
        check(masks == case["setup_depex_snapshots"] and masks == ([] if name == "no-board-hobs" else ["110111111"]),
              "Unexpected dependencies for " + name)
        notifications = re.findall(r"(?m)^(W890_NATIVE_[A-Z0-9_]+_LOCATED)\r?$", tail)
        check(notifications == case["protocol_notifications"], "Protocol notifier disagreement")
        forms = "W890_NATIVE_HII_FORMSET_ADDED" in tail
        complete = bool(re.search(r"(?m)^W890_VOLUME_DONE\r?$", tail))
        check(forms == case["setup_formset_registered_during_observation"] and not forms and
              complete == case["dispatch_returned"], "HII or dispatch return mismatch")
        errors = re.findall(r"(?m)^Error: Image at [0-9a-fA-F]+ start failed: ([A-Za-z ]+)\r?$", tail)
        check(errors == (["Not Found"] if name == "no-board-hobs" else []), "Unexpected driver status")
        # This OVMF emits 'ASSERT /.../file.c(line): ...' without a module in brackets.
        assertions = re.findall(r"(?m)^ASSERT [^\r\n]*[/\\]([^/\\\s]+\.c)\((\d+)\):\s*([^\r\n]+)", tail)
        sample = case["cpu_sample"]
        callers = []
        if complete:
            check(not assertions and not case["assertion"] and not sample, "Unexpected asserted completed case")
        else:
            expected = ("Service.c", "413", "(GetSize == DxePcdGetSize (TokenNumber + 1)) || (GetSize == 0)")
            check(assertions == [expected] and case["assertion"]["expression"] == expected[2],
                  "Unconfirmed native dispatch stop")
            callers = [row for row in sample["factory_return_addresses_on_stack"]
                       if row["image"] in RETURNS and set(row["verified_return_rvas"]) == RETURNS[row["image"]]]
            check(sample["pc_in_ovmf_pcd_rva"] is not None and [row["image"] for row in callers] == [stock[-1]],
                  "Missing bounded OVMF CPU or factory caller evidence")
        results.append({"case": name, "factory_loader_guids": stock, "returned_errors": errors,
                        "dispatch_returned": complete, "protocol_notifications": notifications,
                        "setup_dependency_mask": masks, "setup_forms_registered": forms,
                        "ovmf_pcd_size_assert": bool(assertions),
                        "qmp_pcd_rva": sample["pc_in_ovmf_pcd_rva"] if sample else None,
                        "qmp_factory_callers": callers})

    default, aligned = browser["runs"]
    check(all(browser["observed_conditions"].values()), "Browser control observations changed")
    check(all(r["frames_unchanged_across_keyboard"] and r["stock_amitse_loaded"] and
              r["form_browser2_installed_before_stock_dispatch_by"] == "OVMF SetupBrowser.efi" for r in (default, aligned)),
          "Missing browser or keyboard observation")
    return {"status": "passed", "model": record["model"], "version": record["version"],
            "stock_cap_sha256": record["stock_cap_sha256"], "qemu": record["qemu_version"],
            "x64_pei_handoff_bytes": len(handoff), "handoff_sha256": digest(handoff),
            "dxe_observations": results,
            "stock_browser_controls": {
                "default_samples_in_native_timer": sum(s["pc_in_original_timer_wait"] for s in default["samples"]),
                "aligned_samples_in_ovmf_pcd": sum(s["pc_in_ovmf_pcd_rva"] is not None for s in aligned["samples"]),
                "samples_per_mapping": len(default["samples"]), "stock_amitse_pe_sha256": browser["startup"]["stock_pe_sha256"],
                "aligned_assertion": aligned["ovmf_pcd_assertion"], "keyboard_frames_unchanged": True,
                "preexisting_form_browser2_owner": "OVMF SetupBrowser.efi"},
            "factory_setup_ui_observed": False, "physical_board_tested": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("chain-work", "browser-report", "reader-report", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    result = review(args.chain_work, args.browser_report, args.reader_report)
    args.output.write_bytes((json.dumps(result, indent=2) + "\n").encode())
    print("PASS: two IA32 witnesses, five native DXE cases and two Q35 browser controls")

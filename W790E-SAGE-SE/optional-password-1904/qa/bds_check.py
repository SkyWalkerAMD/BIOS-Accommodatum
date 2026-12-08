"""Boot the 1904 mixed Q35 harness through the board's BDS entry and record its boundary."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from capsule_check import FEATURE, VALIDATION, digest, fw, require


def events(run, label):
    return [int(row.split()[1], 16) for row in run["events"] if row.startswith(label + " ")]


def rapl_code(setup):
    # From MOV ECX,606h through IDIV R12D, inclusive.
    size = 0x36ef - 0x36a5
    start = fw.map_rva(setup, 0x36a5, size)
    code = setup[start:start+size]
    require(code[:7] == bytes.fromhex("b9 06 06 00 00 0f 32") and code[-3:] == bytes.fromhex("41 f7 fc"),
            "expected original Setup RAPL read and division")
    return code


def main():
    root = Path.cwd()
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cap", type=Path, default=FEATURE/"candidate/PWW790SG.CAP")
    ap.add_argument("--component-record", type=Path, default=FEATURE/"readback.json")
    ap.add_argument("--stock", type=Path, default=root/"local/BIOS-build-inputs/required-build-baselines.zip")
    ap.add_argument("--report", type=Path, default=Path(__file__).with_name("bds-result.json"))
    args = ap.parse_args()
    platform = VALIDATION/"platform-1904"
    frozen_data = (platform/"evidence/mixed-max.json").read_bytes()
    frozen = json.loads(frozen_data)["run"]
    record = json.loads(args.component_record.read_bytes())
    cap = args.cap.read_bytes()
    require(digest(cap) == record["sha256"], "CAP differs from component record")
    setup = fw.modules(cap, stock=True)["Setup"]
    require(digest(setup) == record["components"]["Setup"]["sha256"], "Setup PE differs from component record")
    code = rapl_code(setup)
    require(code == rapl_code(fw.modules(fw.read_image(args.stock, stock=True), stock=True)["Setup"]),
            "candidate RAPL instructions differ from official 1904")

    scratch = root/".tmp-codex/W790E-SAGE-SE/optional-bds"
    require(os.name != "nt" or scratch.resolve().drive.lower() != "c:", "use the non-system project drive")
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="boot-", dir=scratch) as tmp:
        env = dict(os.environ, TEMP=tmp, TMP=tmp, TMPDIR=tmp, PYTHONDONTWRITEBYTECODE="1")
        subprocess.run([sys.executable, "-B", platform/"mixed.py", "--setup", "--review", args.cap,
                        "--component-record", args.component_record, "--stock", args.stock,
                        "--work", tmp], env=env, check=True)
        result_path, = Path(tmp).glob("run-*/result.json")
        evidence = json.loads(result_path.read_bytes())
        run = evidence["run"]
        initial = digest((result_path.parent/"template-vars.fd").read_bytes())
        require(evidence["review_image_sha256"] == record["sha256"] and initial == evidence["template_vars_sha256"],
                "QEMU input or dedicated VARS template mismatch")

    observed = run["drivers"]["Setup"]["observed_rvas"]
    rapl_reads = events(run, "VM_RAPL_POWER_UNIT")
    same_stop = (run["exception"] == frozen["exception"] and run["stop"] == frozen["stop"] and
                 rapl_reads == events(frozen, "VM_RAPL_POWER_UNIT") and
                 all(observed[key] and frozen["drivers"]["Setup"]["observed_rvas"][key] for key in ("0x36aa", "0x36ec")))
    report = {
        "board": evidence["board"], "version": evidence["version"], "cap_sha256": record["sha256"],
        "stock_sha256": evidence["stock_cap_sha256"], "candidate_components": record["components"],
        "environment": {"machine": "Q35 TCG, mixed OVMF/1904 --setup", "cpu": run["cpu"],
                        "vcpus": 1, "memory_mib": 512, "initial_vars_sha256": initial,
                        "initial_credential": "absent", "private_writable_vars": True},
        "operator": "UEFI observer invokes the stock BDS architectural entry. QMP sends F2 only.",
        "keyboard_f2_sent": run["keyboard_f2_sent"], "original_bds_entry": events(run, "ORIGINAL_BDS_ENTRY"),
        "real_setup_config_access": events(run, "REAL_SETUP_CONFIG_ACCESS"),
        "security_form_0x271e_published": events(run, "SECURITY_FORM_IN_PACKAGE"),
        "management_actions_at_initial_publication": events(run, "MANAGEMENT_ACTIONS_IN_SECURITY"),
        "qmp_setup_installer_readback": run["setup_install_readback"],
        "candidate_setup_callback_rva": record["setup_callback_rva"], "candidate_setup_route_rva": record["setup_route_rva"],
        "setup_translated_rvas": observed, "rapl_power_unit_msr_0x606": rapl_reads,
        "factory_identical_setup_code": {"rva_start": "0x36a5", "rva_end_exclusive": "0x36ef", "sha256": digest(code)},
        "stop": run["stop"], "exception": run["exception"], "frozen_mixed_max_report_sha256": digest(frozen_data),
        "matches_frozen_rapl_boundary": same_stop, "native_keyboard_password_flow": "unexercised",
        "physical_flashback_and_boot": "untested"}
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(record["sha256"], run["stop"], run["exception"], flush=True)


if __name__ == "__main__":
    main()

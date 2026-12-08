"""Check a fresh VM01 run and independently read the last guest pflash."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys
from uuid import UUID


COMMIT = "22d8cb853620367259d5acf8d5f91cfc5b15415b"
UI = "691d10bb30d9997c9c3e09e8de948335849c9a9a986e1e93a7070850e2fedb0f"
QA = "f31ff0d45211e03a94d4d01c285cde9fd65c728a421eed24e460b88bb48637a4"
STOCK = "405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e"
SE = "c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1"
COUNTS = [6, 6, 7, 5, 5, 5, 3]
STORE_GUID = UUID("aaf32c78-947b-439a-a180-2e144ec37792")
CREDENTIAL_GUID = UUID("f8cc3901-9791-5bd2-b99b-12f68c6b2168")
SAMPLE_GUID = UUID("f28fd585-e1c0-47b9-8b0f-17cc2a803652")
GROUPS = [
    "empty-state, enrollment and discard",
    "three real OVMF write rejections under injected attributes",
    "old credential after failed save, F10 and authorized change",
    "cross-boot old/new credentials, child entry and rejected clear",
    "second resident changes credentials and revokes stale UI grant",
    "rotated credential across boot and authorized clear",
    "cleared state and saved field across another boot",
]
SOURCES = {
    "check_boards.py": "d3b39dab3071ca160c7ffcb56c2a0c8f2c92d30158f42744a05c245f364a735a",
    "ovmf_records.py": "a6a7d3f3b880968fa0c32dbab962038a10dfc63a4a269200dc83c175e63ff643",
    "qemu_console.py": "55573d55c789746b2e7a25c27894ccecad0146af4d8faadd00cac76eb8245324",
    "run_vm.py": "d7fe0116c5857284835fc6cb15c211acee44930d5c04a73c7b03ec54a5bfeffe",
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def dig(data):
    return hashlib.sha256(data).hexdigest()


def active_value(flash, name, guid, bytes_expected):
    # Independent of VM01's sequential parser. Locate the exact UTF-16 key
    # inside the healthy variable-store FV, then validate its surrounding
    # authenticated-format header, active state, namespace and payload bounds.
    check(flash[40:44] == b"_FVH", "Missing variable firmware volume")
    base = struct.unpack_from("<H", flash, 48)[0]
    check(flash[base:base + 16] == STORE_GUID.bytes_le, "Unknown EDK II variable format")
    check(flash[base + 20:base + 22] == b"\x5a\xfe", "Unhealthy variable store")
    end = base + struct.unpack_from("<I", flash, base + 16)[0]
    check(base + 28 <= end <= struct.unpack_from("<Q", flash, 32)[0] <= len(flash), "Store range")
    encoded = (name + "\0").encode("utf-16-le")
    cursor = base + 28
    active = []
    while (pos := flash.find(encoded, cursor, end)) >= 0:
        cursor = pos + len(encoded)
        header = pos - 60
        if header < base + 28 or header % 4 or flash[header:header + 2] != b"\xaa\x55":
            continue
        if flash[header + 44:pos] != guid.bytes_le or flash[header + 2] != 0x3f:
            continue
        namesize, size = struct.unpack_from("<II", flash, header + 36)
        attrs = struct.unpack_from("<I", flash, header + 4)[0]
        check((namesize, size, attrs) == (len(encoded), bytes_expected, 3) and
              cursor + size <= end, "Malformed active record: " + name)
        active.append(flash[cursor:cursor + size])
    check(len(active) == 1, "Expected exactly one active record: " + name)
    return active[0]


def summarize(vm01, board_report, vm_report, runs):
    board = json.loads(board_report.read_bytes())
    vm = json.loads(vm_report.read_bytes())
    check(board["passed"] and len(board["cases"]) == 3, "Board fixture rerun incomplete")
    identities = (("stock_zip", "4a09919476a7bc8502dc49602751814b986a53697a15a60dfd1581ead5c0c346"),
                  ("stock_cap", STOCK), ("different_model_se_cap", SE))
    inputs = []
    for case, (kind, digest) in zip(board["cases"], identities):
        expected = kind != "different_model_se_cap"
        check(case["case"] == kind and case["sha256"] == digest and
              case["observed"]["accepted"] is expected and case["exit_code"] == (0 if expected else 1),
              "Wrong baseline case: " + kind)
        if expected:
            check(case["observed"]["cap_sha256"] == STOCK, "Canonical stock capsule differs")
        else:
            check(case["bytes"] == 67112960 and "CAP SHA-256" in case["observed"]["error"],
                  "SE refusal must identify the same-sized capsule by digest")
        inputs.append({"input": case["input"], "bytes": case["bytes"], "sha256": digest,
                       "accepted": expected, "exit_code": case["exit_code"]})
    for source, wanted in SOURCES.items():
        text = (vm01 / "qa" / source).read_bytes().replace(b"\r\n", b"\n")
        check(dig(text) == wanted, "Wrong published VM01 source: " + source)
    files = []
    for identity, field in ((UI, "artifact"), (QA, "write_failure_probe")):
        art = vm[field]
        name = art["file"]
        check(Path(name).name == name, "Invalid EFI name")
        raw = (vm01 / "artifacts" / name).read_bytes()
        check(dig(raw) == art["sha256"] == identity and len(raw) == art["bytes"], "Wrong EFI identity")
        files.append({"file": name, "bytes": len(raw), "sha256": identity})
    check(vm["status"] == "passed" and vm["cold_boots"] == len(vm["boots"]) == 7 and
          vm["test_credentials_absent_from_console_and_debug_logs"], "Incomplete VM01 run")
    chain = []
    previous = vm["initial_vars_sha256"]
    for n, (boot, count, label) in enumerate(zip(vm["boots"], COUNTS, GROUPS), 1):
        probe = n in (2, 5)
        check(boot["process"] == n and boot["qemu_exit_code"] == 0 and len(boot["checks"]) == count and
              boot["pflash_before_sha256"] == previous and boot["efi_sha256"] == (QA if probe else UI),
              "Broken process, image, group or pflash chain at boot " + str(n))
        previous = boot["pflash_after_sha256"]
        chain.append({"boot": n, "efi": "qa" if probe else "ui", "checks": count,
                      "scope": label, "vars_after_sha256": previous})
    flash = None
    for path in runs.glob("ovmf-*/vars.fd"):
        candidate = path.read_bytes()
        if dig(candidate) == previous:
            flash = candidate
            break
    check(flash is not None, "Could not find the final pflash named by the rerun")
    cred = active_value(flash, "W890SageAiTweakerCredential", CREDENTIAL_GUID, 128)
    sample = active_value(flash, "W890SageUiSample", SAMPLE_GUID, 1)
    check(cred[:8] == b"W890SPW1" and struct.unpack_from("<HHIIIQ", cred, 8) == (1, 128, 0, 0, 0, 4)
          and cred[32:96] == bytes(64) and hashlib.sha256(cred[:96]).digest() == cred[96:],
          "Last boot did not retain the authorized clear")
    check(sample == b"\x01", "Last boot did not retain the F10 field")
    return {
        "status": "passed", "board": "ASUS Pro WS W890-SAGE", "firmware_version": "0603",
        "tested_release_commit": COMMIT, "artifacts": files, "original_inputs": inputs,
        "environment": {"python": sys.version.split()[0], "qemu": vm["qemu"], "qemu_sha256": vm["qemu_sha256"],
                        "ovmf_code_sha256": vm["firmware_sha256"], "vars_template_sha256": vm["initial_vars_sha256"],
                        "accelerator": "TCG", "network_devices": 0},
        "cold_boots": 7, "passed_groups": sum(COUNTS), "boot_chain": chain,
        "pflash_reader": {"format": "EDK II authenticated-format store headers, VAR_ADDED",
                          "final_vars_sha256": previous,
                          "credential": {"name": "W890SageAiTweakerCredential", "guid": str(CREDENTIAL_GUID),
                                         "attrs": 3, "bytes": 128, "generation": 4, "mode": "disabled",
                                         "salt_and_verifier_zero": True, "record_checksum_valid": True},
                          "saved_field": {"name": "W890SageUiSample", "guid": str(SAMPLE_GUID),
                                          "attrs": 3, "bytes": 1, "value": 1}},
        "oem_browser_executed_by_vm01": False, "physical_board_tested": False,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("vm01", "board-report", "vm-report", "runs", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    report = summarize(args.vm01, args.board_report, args.vm_report, args.runs)
    args.output.write_bytes((json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    print("PASS: 7 cold boots, 37 groups, 3 real firmware cases, final pflash read independently")

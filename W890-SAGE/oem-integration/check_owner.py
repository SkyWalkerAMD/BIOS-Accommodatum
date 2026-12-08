"""Cold-boot a test owner linked to the supplied OEM library, using real OVMF variable services."""
import argparse
import json
from pathlib import Path
import re
import secrets
import shutil
import struct
import sys
import tempfile

from build_oem import BOARD, HERE, compile_flags, compiler_environment, c_profile, digest
from build_oem import profile_from_setup, require, stock_cap, tool, unpack_setup

sys.path.insert(0, str(BOARD / "qa"))
from ovmf_records import active_variables, verify_disabled, verify_enabled
from qemu_console import VirtualConsole

GROUPS = [
    "EMPTY OWNER SECURITY STOCK_PASSWORDS ACTION_PHASE ROLE CONFIRM ROLE_LOST ENROLL WRONG UNLOCK SUBTREE "
    "UNTAGGED EDIT LEAVE SUBMIT RELOCK RETURN_SECURITY ENABLED_SNAPSHOT CHANGE_ORIGIN CHANGE_USER CHANGE_ROLE_LOST "
    "WRONG_CHANGE CHANGE_MISMATCH "
    "CHANGE_CANCEL CHANGE_REJECTED_WRITE ROTATE STALE_SUBMIT REOPEN_RECORD REOPEN_OLD REOPEN_NEW",
    "COLD_OLD MODAL_EXIT COLD_ROOT_NEW COLD_NEW STAGE OTHER_READER EXIT_DISCARD SECURITY_AGAIN WRONG_CLEAR USER_CLEAR CLEAR LIVE_RECHECK",
    "COLD_CLEAR",
]


def run(args):
    zig, work = args.zig.resolve(), args.work.resolve()
    env = compiler_environment(zig, work)
    profile = profile_from_setup(unpack_setup(stock_cap(args.stock)))
    (work / "sage_profile.h").write_bytes(c_profile(profile).encode("ascii"))
    lib = args.library.resolve()
    lib_hash = digest(lib.read_bytes())
    for source in (HERE / "test_owner.c", BOARD / "ui/vm.c"):
        tool(zig, "clang", [*compile_flags(zig, work), "-c", source.name, "-o", work / (source.stem+".obj")],
             source.parent, env)
    # The test entry, keyboard, markers and synthetic owner are separate objects.
    # The production policy, gate and credential objects all come from the delivery archive.
    binary = work / "TestOwner.efi"
    tool(zig, "lld-link", ["/subsystem:efi_application", "/entry:efi_main", "/nodefaultlib", "/machine:x64",
                           "/dynamicbase", "/fixed:no", "/nxcompat", "/timestamp:0", "/out:"+str(binary),
                           "test_owner.obj", "vm.obj", lib], work, env)
    data = binary.read_bytes()
    pe, = struct.unpack_from("<I", data, 0x3c)
    require(data[pe:pe+4] == b"PE\0\0" and struct.unpack_from("<H", data, pe+4)[0] == 0x8664 and
            struct.unpack_from("<H", data, pe+24+68)[0] == 10 and
            struct.unpack_from("<II", data, pe+24+120) == (0, 0), "Test owner EFI linkage")
    old, new = secrets.token_hex(8), secrets.token_hex(8)
    require(old != new, "Synthetic test inputs collided")
    code, blank = args.code.resolve(), args.vars_template.resolve()
    boots = []
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        scratch = Path(temporary)
        variables = scratch / "vars.fd"
        shutil.copyfile(blank, variables)
        for number, groups in enumerate(GROUPS, 1):
            directory = scratch / str(number)
            with VirtualConsole(args.qemu.resolve(), code, variables, binary, directory) as guest:
                require(guest.app_copy.read_bytes() == data, "Boot medium differs from the linked image")
                if number <= 2:
                    guest.wait("QA_INPUT_OLD")
                    guest.password(old)
                    guest.wait("QA_INPUT_NEW")
                    guest.password(new)
                for check in groups.split():
                    marker = guest.wait_any("QA_PASS_" + check, "QA_LIB_FAILED")
                    if marker == "QA_LIB_FAILED":
                        break
                else:
                    marker = guest.wait_any("QA_LIB_OK", "QA_LIB_FAILED")
                log = guest.debug.read_bytes()
                require(marker == "QA_LIB_OK", "Owner checks failed: " +
                        ", ".join(x.decode() for x in re.findall(rb"(?m)^QA_FAIL_[A-Z_]+", log)))
            require([i.decode() for i in re.findall(rb"(?m)^QA_PASS_([A-Z_]+)\r?$", log)] == groups.split(),
                    "Unexpected owner test sequence")
            messages = log + guest.serial.read_bytes()
            require(all(secret.encode() not in messages for secret in (old, new)), "Credential appeared in log")
            values = active_variables(variables)
            if number == 1:
                verify_enabled(values, new, 2)
            else:
                verify_disabled(values, 3)
            boots.append({"cold_boot": number, "checks": groups.split(), "nv_generation": 2 if number == 1 else 3,
                          "nv_mode": "enabled" if number == 1 else "disabled", "independent_nv_readback": True})
    require(digest(lib.read_bytes()) == lib_hash, "Library changed while testing")
    changes = []
    for marker, status, writes, dialogs, role_checks in (
            ("CHANGE_USER", "AP_DENIED", 0, 0, 1), ("CHANGE_ROLE_LOST", "AP_DENIED", 0, 3, 2),
            ("WRONG_CHANGE", "AP_DENIED", 0, 3, 2), ("CHANGE_MISMATCH", "AP_BAD_ARGUMENT", 0, 3, 1),
            ("CHANGE_CANCEL", "AP_CANCELLED", 0, 2, 1), ("CHANGE_REJECTED_WRITE", "AP_STORAGE_FAILED", 1, 3, 2),
            ("ROTATE", "AP_OK", 1, 3, 2)):
        changed = marker == "ROTATE"
        runtime_status = None
        if writes:
            runtime_status = "EFI_SUCCESS" if changed else "EFI_INVALID_PARAMETER"
        changes.append({"verified_guest_marker": marker, "status": status,
                        "prompt_sequence": ["current", "new", "confirm"][:dialogs],
                        "fixture_role_queries": role_checks, "set_variable_calls": writes,
                        "ovmf_write_status": runtime_status,
                        "library_post_write_read_matches_direct_get": True if writes else None,
                        "direct_get_equals_original_128_bytes": not changed,
                        "fresh_visit_old_accepted": not changed, "fresh_visit_new_accepted": changed})
    return {"library_sha256": lib_hash, "test_owner_efi_sha256": digest(data),
            "code_sha256": digest(code.read_bytes()), "blank_vars_sha256": digest(blank.read_bytes()),
            "passed_checks": sum(len(group.split()) for group in GROUPS), "boots": boots,
            "enabled_change_cases": changes,
            "whole_browser_reentry": {"environment": "new test-owner instance and handle, same OVMF boot",
                                      "same_nv_record_reloaded": True, "retired_handle_rejected": True,
                                      "old_password_accepted": False, "new_password_accepted": True,
                                      "credential_read_on_new_grant": True},
            "second_cold_boot": {"tweaker_root": "0x2713", "old_rejected_at_root": True,
                                 "new_accepted_at_root_after_fresh_prompt_and_read": True,
                                 "new_accepted_on_direct_child_after_leaving_subtree": True},
            "commit_timing": "Successful write, immediate library readback and fresh authentication precede any F10 or exit",
            "write_fault": "For one valid candidate the test service sends attributes 4 to the real OVMF SetVariable",
            "runtime": "OVMF x64 with UEFI GetVariable, SetVariable and RNG; synthetic owner role and masked-dialog callbacks",
            "clock": "OVMF timer with a test-only advance after a rejected password",
            "oem_setup_executed": False, "hardware_tested": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("zig", "work", "library", "stock", "qemu", "code", "vars-template"):
        parser.add_argument("--"+key, type=Path, required=True)
    args = parser.parse_args()
    result = run(args)
    (args.work / "owner.json").write_bytes((json.dumps(result, indent=2) + "\n").encode())
    print("Passed", result["passed_checks"], "checks across", len(result["boots"]), "OVMF cold boots")

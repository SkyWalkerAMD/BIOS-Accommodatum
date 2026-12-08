"""Verify the published board files and the native and fixture observations."""

import hashlib
import json
from pathlib import Path


HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
MANIFEST = HERE / "SHA256SUMS.txt"
FOLDERS = ("platform-1904", "platform-2003", "platform-validation", "capsule-1904", "flashback-1904")
BASELINE_FILES = {
    "native-path-1904/1904-board-acceptance.pdf",
    "W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip",
}


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def report(name):
    return json.loads((BOARD / name).read_bytes())


def verify_files():
    files = {
        path.relative_to(BOARD).as_posix()
        for folder in FOLDERS
        for path in (BOARD / folder).rglob("*")
        if path.is_file() and path != MANIFEST and "__pycache__" not in path.parts
    } | BASELINE_FILES
    checked = set()
    for line in MANIFEST.read_text(encoding="ascii").splitlines():
        expected, name = line.split("  ", 1)
        require(name in files and name not in checked, f"Unexpected manifest entry {name}")
        with (BOARD / name).open("rb") as stream:
            actual = hashlib.file_digest(stream, "sha256").hexdigest()
        require(actual == expected, f"SHA-256 mismatch for {name}")
        checked.add(name)
    require(files == checked, f"Missing manifest entries {sorted(files - checked)}")
    return len(checked)


def verify_1904():
    original = report("platform-1904/evidence/x64.json")["runs"]["stock-browser"]
    require(original["amitse_global_ecam_qmp_readback"] == "0x80000000", "1904 Get64 readback")
    required_events = {
        "BOARD_HOB_MASK 0000000000000003",
        "SETUP_DEPENDENCY_MASK 00000000000003ff",
        "REAL_SETUP_CONFIG_ACCESS 0000000000000001",
        "SECURITY_FORM_IN_PACKAGE 0000000000000001",
        "MANAGEMENT_ACTIONS_IN_SECURITY 0000000000000000",
    }
    for variant, cpu in (("mixed-max", "max"), ("mixed-sapphire", "SapphireRapids-v4")):
        run = report(f"platform-1904/evidence/{variant}.json")["run"]
        require(run["cpu"] == cpu and run["keyboard_f2_sent"], f"{variant} CPU or keyboard")
        require(required_events <= set(run["events"]), f"{variant} protocol or form notification")
        require(all(run["setup_install_readback"].values()), f"{variant} Setup ownership")
        require(run["exception"]["image_rva"] == [["Setup", "0x36ec"]] and
                "#DE" in run["exception"]["type"], f"{variant} observed stop")

    regression = report("platform-1904/evidence/regression/result.json")
    require([boot["checks"] for boot in regression["boots"]] == [40, 102, 42, 54]
            and regression["total_checks"] == 238, "1904 four-boot regression")
    stored = report("platform-1904/evidence/regression/vars.json")
    states = [(snap["state"], snap["generation"]) for snap in stored["snapshots"]]
    require(states == [("enabled", 2), ("cleared", 3), ("enabled", 4), ("enabled", 4)]
            and stored["re_enrolled_record_identical_after_boots_3_and_4"], "1904 cold VARS readback")


def verify_1904_rebuild():
    build = report("capsule-1904/build-result.json")
    layers = build["root_and_firmware_signatures"]
    require(build["status"] == "INTERNAL-UNSIGNED" and build["published_review_byte_equal"] and
            build["changed_rom_areas"] == [13] and build["review_bytes"] == 67112960 and
            all(value["valid"] for value in layers["stock"].values()) and
            layers["review"]["certificate_signature"]["valid"] and not layers["review"]["firmware_signature"]["valid"],
            "1904 unsigned rebuild and signatures")
    require(build["independent_readback"]["AMITSESetupData_equal_to_stock"] and
            set(build["independent_readback"]["PE_equal_to_build"]) == {"Setup", "AMITSE", "Provider"},
            "independent extraction of the rebuilt image")
    menu = report("platform-1904/evidence/menu-update.json")
    run = menu["run"]
    events = run["events"]
    masks = [int(e.split()[1], 16) for e in events if e.startswith("MANAGEMENT_ACTIONS_IN_SECURITY ")]
    required = {"SAME_HANDLE_ADD_PACK": 1, "PROVIDER_COMMITTED_SAME_HANDLE": 1, "SAME_CONFIG_ACCESS": 1,
                "ORIGINAL_PASSWORD_QUESTIONS": 2, "ONLY_ADDED_IFR_BYTES": 30, "LANGUAGES_WITH_BOTH_ACTION_TITLES": 10,
                "UNOWNED_ACTIONS_DENIED": 2, "NATIVE_MENU_VERIFIED": 1}
    require(menu["review_image_sha256"] == build["review_sha256"] and masks == [0, 3] and
            run["stop"] == "QEMU exit 33" and not run["exception"] and
            all(f"{label} {value:016x}" in events for label, value in required.items()), "native package lifecycle")
    result = report("capsule-1904/regression/result.json")
    stored = report("capsule-1904/regression/vars.json")
    require(result["review_image_sha256"] == build["review_sha256"] and
            result["frozen_provider_sha256"] == build["rebuilt_PE_byte_equal_to_readback"]["Provider"]["sha256"] and
            result["executed_qemu_processes"] == 4 and result["total_checks"] == 238, "regression image identity")
    previous = stored["initial_template_sha256"]
    for i, (checks, state, generation) in enumerate(((40,"enabled",2),(102,"cleared",3),(42,"enabled",4),(54,"enabled",4))):
        boot = result["boots"][i]
        snapshot = stored["snapshots"][i]
        log = BOARD / f"capsule-1904/regression/boot{i + 1}.log"
        require(boot["checks"] == checks and boot["qemu_exit"] == 33 and boot["vars_before_sha256"] == previous and
                boot["vars_after_sha256"] == snapshot["vars_sha256"] and
                (snapshot["state"],snapshot["generation"]) == (state,generation) and
                hashlib.sha256(log.read_bytes()).hexdigest() == boot["guest_log_sha256"], f"regression boot {i + 1}")
        previous = snapshot["vars_sha256"]
    require(previous == result["final_vars_sha256"] and stored["re_enrolled_record_identical_after_boots_3_and_4"],
            "fourth cold boot retains the third boot credential")


def verify_2003():
    standard = report("platform-2003/result.json")
    ecam = standard["native"]["Get64"]["QMP_physical_memory_readback"]
    mixed = report("platform-2003/mixed-rom-result.json")["mixed"]
    require(int(ecam, 16) == int(mixed["AMITSE_native_store_QMP_readback"], 16) == 0x80000000,
            "2003 original Get64 readback")
    require("33381f15-15ed-467a-a6c9-cc1b86cad8d8" in mixed["actual_protocol_notifications"],
            "2003 original backup service notification")
    final = mixed["actual_guest_services"]["services.after_credential_consumer"]
    require(final["services.setup_missing"] == final["services.passwordsupport_missing"] == 0
            and final["services.SetupHii"] == final["services.SetupConfigAccess"] == 0,
            "2003 native dependencies and Setup boundary")
    credential = standard["credential"]
    boots = credential["boots"]
    require([boot["assertions_including_package_bounds"] for boot in boots] == [55, 52]
            and not credential["native_Security_keypress"], "2003 two-boot fixture")
    for boot in boots:
        checks = set(boot["successful_checks"])
        require({"stock.admin_action", "stock.user_action", "stock.admin_password", "stock.user_password",
                 "test.A_rejected", "test.B_accepted", "stock.native_store_after"} <= checks,
                "2003 original controls or fixture credentials")
    require("test.authorized_change_A_to_B" in boots[0]["successful_checks"] and
            "test.cold_starts_locked" in boots[1]["successful_checks"], "2003 password change and cold start")


if __name__ == "__main__":
    count = verify_files()
    verify_1904()
    verify_1904_rebuild()
    verify_2003()
    print(f"PASS {count} SHA-256 values, 1904 rebuild and signature controls, native same-handle HII update, "
          "238 regression checks, 2003 native protocol registration and 107 fixture checks")

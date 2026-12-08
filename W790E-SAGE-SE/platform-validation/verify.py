"""Verify the published board files and the native and fixture observations."""

import hashlib
import json
from pathlib import Path
import struct
import sys
from uuid import UUID


HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
MANIFEST = HERE / "SHA256SUMS.txt"
FEATURE = "optional-password-1904"
FOLDERS = ("platform-1904", "platform-2003", "platform-validation", "capsule-1904", "flashback-1904", FEATURE)
OPTIONAL_CAP = "681044b2aa68e9c7e03669aa77349f1031296d0fe38889a85fb46a46abd1b988"
OPTIONAL_BODY = "0595d003a54087002c1bee2dcd2c9a4244010b82b392f9d07641b1c8875ff630"
BASELINE_CAP = "b1223ca05cf9630382e5fc014457d3c6343aaf7d970b58e5769950200f65ac02"
STOCK_CAP = "aba26bf927de341f1859dd6b5f35645564d5aea104fb26bcc7b5a98bcd96b0b3"
BASELINE_FILES = {
    "native-path-1904/1904-board-acceptance.pdf",
    "W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip",
}


def require(condition, reason):
    if not condition:
        raise SystemExit(reason)


def report(name):
    return json.loads((BOARD / name).read_bytes())


def file_sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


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
        require(file_sha(BOARD / name) == expected, f"SHA-256 mismatch for {name}")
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


def valid_pss(cap, offset, digest):
    """Verify the board's RSA-2048/SHA-256 PSS block (RFC 8017, eight-byte salt)."""
    require(UUID(bytes_le=cap[offset:offset+16]) == UUID("51aa59de-fdf2-4ea3-bc63-875fb7842ee9"),
            "unexpected RSA digest identifier")
    modulus = int.from_bytes(cap[offset+16:offset+272], "big")
    signature = int.from_bytes(cap[offset+272:offset+528], "big")
    require(modulus.bit_length() == 2048 and modulus & 1, "unexpected RSA modulus")
    if signature >= modulus:
        return False
    encoded = pow(signature, 65537, modulus).to_bytes(256, "big")
    encoded_hash = encoded[-33:-1]
    mask = b"".join(hashlib.sha256(encoded_hash + i.to_bytes(4, "big")).digest() for i in range(7))
    db = bytearray(a ^ b for a, b in zip(encoded[:-33], mask))
    db[0] &= 0x7f
    return (encoded[-1] == 0xbc and encoded[0] < 0x80 and db[:-8] == bytes(214) + b"\x01" and
            encoded_hash == hashlib.sha256(bytes(8) + digest + db[-8:]).digest())


def optional_signatures(cap, signed_stock_digest):
    header, flags, declared, body, table = struct.unpack_from("<IIIHH", cap, 16)
    require(UUID(bytes_le=cap[:16]) == UUID("4a3ca68b-7723-48fb-803d-578cc1fec44d") and
            (header, flags, declared, body, table) == (4096, 0x10001, len(cap), 4096, 0x458), "1904 CAP header")
    area = struct.Struct("<QIIII")
    cursor = table
    regions = []
    content = hashlib.sha256()
    view = memoryview(cap)
    while cursor + area.size <= header:
        region = area.unpack_from(cap, cursor)
        cursor += area.size
        if not any(region):
            break
        address, start, size, _, attributes = region
        require(size > 0 and start + size <= len(cap) - body and address == 2**32 - (len(cap)-body) + start,
                "1904 signed ROM map bounds")
        regions.append((start, start + size))
        if attributes & 0x200:
            content.update(view[body+start:body+start+size])
    require(len(regions) == 22 and cursor == 0x680, "1904 ROM map count/terminator")
    ranges = sorted(regions)
    require([start for start, _ in ranges] + [len(cap)-body] == [0] + [end for _, end in ranges], "1904 ROM map coverage")
    content.update(view[table:cursor])
    # The unchanged content signature must first pass against the known signed factory digest.
    require(valid_pss(cap, 0x38, bytes.fromhex(signed_stock_digest)), "1904 original firmware signature positive control")
    return {"firmware_signature": valid_pss(cap, 0x38, content.digest()),
            "certificate_signature": valid_pss(cap, 0x248, hashlib.sha256(view[0x20:0x248]).digest())}


def optional_components(cap):
    sys.path.insert(0, str(BOARD / FEATURE))
    import build as recipe
    fw = recipe.fw

    def files(volume, base, wanted):
        at = base + fw.u16(volume, base+48)
        selected = {}
        for guid, body in fw.ffs(volume, base):
            end = at + 24 + len(body)
            if guid in wanted:
                require(guid not in selected, f"duplicate FFS {guid}")
                selected[guid] = volume[at:end]
            at = (end + 7) & ~7
        require(set(selected) == set(wanted), "missing FFS in final CAP")
        return selected

    container = recipe.probe.CONTAINER
    outer = files(cap, 0x3181000, [container, fw.GUIDS["Provider"]])
    guided, = [value for kind, value in fw.sections(outer[container][24:]) if kind == 2]
    menu_guid = recipe.rebuild.MENU_GUID
    inner = files(fw.unpack_lzma(guided), 16, [fw.GUIDS["Setup"], fw.GUIDS["AMITSE"], menu_guid])
    selected = outer | inner
    pe = {name: recipe.executable(selected[guid]) for name, guid in fw.GUIDS.items()}
    components = {name: {"bytes": len(data), "sha256": fw.sha(data)} for name, data in pe.items()}
    resources = {"Setup_HII": fw.sha(fw.resources(pe["Setup"])[0]), "AMITSESetupData": fw.sha(inner[menu_guid])}
    return components, resources


def verify_optional_image():
    cap = (BOARD / FEATURE / "candidate/PWW790SG.CAP").read_bytes()
    build = report(f"{FEATURE}/readback.json")
    independent = report(f"{FEATURE}/qa/capsule-result.json")
    require(len(cap) == build["bytes"] == independent["bytes"] == 67112960 and
            len(cap)-4096 == build["body_bytes"] == independent["body_bytes"] == 67108864 and
            hashlib.sha256(cap).hexdigest() == build["sha256"] == independent["sha256"] == OPTIONAL_CAP and
            hashlib.sha256(memoryview(cap)[4096:]).hexdigest() == build["body_sha256"] == independent["body_sha256"] == OPTIONAL_BODY,
            "optional-password final CAP or body")
    stock = report("capsule-1904/build-result.json")["root_and_firmware_signatures"]["stock"]
    signatures = optional_signatures(cap, stock["firmware_signature"]["message_digest"])
    require(signatures == {"firmware_signature": False, "certificate_signature": True} and
            build["signatures"] == independent["signatures"] == {"stock": {k: True for k in signatures}, "candidate": signatures} and
            build["stock_sha256"] == independent["recovery_sha256"] == STOCK_CAP and build["changed_rom_areas"] == [13] and
            independent["flashback_acceptance"] == independent["hardware_boot"] == "not tested" and build["hardware_tested"] is False,
            "optional-password content/certificate signatures or hardware scope")
    components, resources = optional_components(cap)
    require(components == build["components"] and set(independent["components"]) == set(components) and
            all(v == {k: independent["components"][name][k] for k in v} for name, v in components.items()) and
            resources == build["menu_resources"] == independent["menu_resources"], "actual final PE files and menu resources")
    require(file_sha(BOARD / FEATURE / "firmware.patch") == build["firmware_patch_sha256"], "optional-password firmware patch")
    return build


def optional_qa(name, digest_key="cap_sha256"):
    result = report(f"{FEATURE}/qa/{name}-result.json")
    require(result[digest_key] == OPTIONAL_CAP, f"{name} report is for a different CAP")
    return result


def verify_optional_menu(build):
    menu = report(f"{FEATURE}/menu-result.json")
    require(menu["status"] == "PASS" and menu["tested_cap_sha256"] == OPTIONAL_CAP and
            menu["body_sha256"] == OPTIONAL_BODY and menu["components"] == build["components"] and
            menu["menu_resources"] == build["menu_resources"], "final menu evidence image identity")
    expected = {"MANAGEMENT_ACTIONS_IN_SECURITY": [0, 3], "SAME_HANDLE_ADD_PACK": [1], "SAME_CONFIG_ACCESS": [1],
                "PROVIDER_COMMITTED_SAME_HANDLE": [1], "ORIGINAL_PASSWORD_QUESTIONS": [2], "ONLY_ADDED_IFR_BYTES": [30],
                "BOTH_ACTIONS_IN_FACTORY_ADMIN_SCOPE": [1], "FACTORY_USER_PASSWORD_TOP_LEVEL": [1],
                "LANGUAGES_WITH_BOTH_ACTION_TITLES": [10], "UNOWNED_ACTIONS_DENIED": [2], "NATIVE_MENU_VERIFIED": [1]}
    for name, displayed in (("absent", 0), ("enabled", 1)):
        case = menu["cases"][name]
        require(case["initial_credential"]["state"] == name and case["post_boot_credential_matches_input"] and
                case["events"]["DISPLAYED_PASSWORD_SET"] == [displayed] and
                all(case["events"][k] == v for k, v in expected.items()), f"final native Security form: {name}")
    bds = optional_qa("bds")
    require(bds["candidate_components"] == build["components"] and bds["real_setup_config_access"] == [1] and
            bds["management_actions_at_initial_publication"] == [0] and bds["matches_frozen_rapl_boundary"] and
            bds["frozen_mixed_max_report_sha256"] == file_sha(BOARD / "platform-1904/evidence/mixed-max.json") and
            bds["exception"]["image_rva"] == [["Setup", "0x36ec"]] and "#DE" in bds["exception"]["type"] and
            bds["native_keyboard_password_flow"] == "unexercised" and bds["physical_flashback_and_boot"] == "untested",
            "final BDS evidence and native keyboard boundary")


def verify_optional_regression(build):
    old = report("capsule-1904/regression/result.json")
    require(old["review_image_sha256"] == BASELINE_CAP and old["total_checks"] == 238, "baseline regression identity")
    lifecycle = optional_qa("lifecycle")
    require(lifecycle["result"] == "PASS" and lifecycle["components_from_final_CAP"] == build["components"] and
            lifecycle["patch_sha256"] == build["firmware_patch_sha256"] and lifecycle["previous_firmware_sha256"] == BASELINE_CAP and
            lifecycle["upgraded_record_byte_identical"] and lifecycle["executed_qemu_processes"] == 4 and
            lifecycle["hardware_tested"] is False and lifecycle["native_ASUS_browser_password_transaction"] is False,
            "final four-boot regression identity or scope")
    boots = lifecycle["boots"]
    expected = [(1, 218, "enabled", 2), (2, 66, "cleared", 3), (4, 34, "cleared", 3), (3, 42, "enabled", 2)]
    require([(b["boot"], b["checks"], b["final_record_state"], b["final_generation"]) for b in boots] == expected and
            sum(b["checks"] for b in boots) == lifecycle["total_checks"] == 360 and all(b["qemu_exit"] == 33 for b in boots),
            "final four-boot regression results")
    require(boots[0]["initial_vars_sha256"] == lifecycle["ovmf_blank_vars_sha256"] and
            boots[1]["initial_vars_sha256"] == boots[0]["final_vars_sha256"] and
            boots[2]["initial_vars_sha256"] == boots[1]["final_vars_sha256"] and
            boots[3]["initial_vars_sha256"] == lifecycle["previous_vars_sha256"] == old["boots"][0]["vars_after_sha256"],
            "fresh and previous firmware VARS chains")
    require({"enroll_A", "menu_wrong_B", "menu_accept_A", "tab_wrong_B", "tab_accept_A", "change_wrong_old", "change_mismatch",
             "change_cancel", "change_refused", "change_A_to_B", "session_reject_A", "session_accept_B"} <= set(boots[0]["keyboard_steps"]) and
            boots[1]["keyboard_steps"] == ["cold_reject_A", "cold_accept_B", "clear_wrong_A", "clear_B"] and
            boots[3]["keyboard_steps"] == ["upgrade_reject_A", "upgrade_accept_B"], "exercised synthetic keyboard steps")
    core = optional_qa("readback-core")
    boots = core["boots"]
    require(core["result"] == "PASS" and core["provider_sha256"] == build["components"]["Provider"]["sha256"] and
            core["hardware_tested"] is False and core["qemu_processes"] == 3 and
            [(b["boot"], len(b["checks"]), b["qemu_exit"]) for b in boots] == [(1, 25, 33), (2, 9, 33), (3, 5, 33)] and
            [b["private_vars_before_sha256"] for b in boots] == [core["initial_vars_sha256"]] +
            [b["private_vars_after_sha256"] for b in boots[:2]], "loaded final Provider: three-boot verification")
    qa_dir = BOARD / FEATURE / "qa"
    sources = lifecycle["guest_source_sha256"] | {"run.py": lifecycle["runner_sha256"],
               "readback_core.py": core["runner_sha256"], "readback_core.c": core["guest_source_sha256"]}
    validation = BOARD / "validation-20261208" if (BOARD / "validation-20261208").is_dir() else BOARD
    require(all(file_sha(qa_dir / name) == digest for name, digest in sources.items()) and
            file_sha(validation / "persistence/run.py") == lifecycle["qmp_transport_source_sha256"] and
            file_sha(validation / "persistence/lifecycle.c") == lifecycle["previous_guest_io_source_sha256"],
            "regression fixture source identity")


def verify_optional_reports(build):
    components = build["components"]
    hashes = {k: v["sha256"] for k, v in components.items()}
    provider = hashes["Provider"]
    default = optional_qa("default")
    status = optional_qa("status")
    storage = optional_qa("storage")
    qa_dir = BOARD / FEATURE / "qa"
    require(default["extracted_provider_sha256"] == status["extracted_provider_sha256"] == storage["provider_pe_sha256"] == provider and
            default["case_count"] == len(default["cases"]) == 11 and all(row["passed"] for row in default["cases"]) and
            sum(row["checks"] for row in default["cases"]) == default["assertion_count"] == 125 and
            status["status"] == "PASS" and status["passed"] == len(status["cases"]) == 23 and
            file_sha(qa_dir / "status_check.c") == status["fixture_c_sha256"] and
            file_sha(qa_dir / "status_check.py") == status["fixture_py_sha256"] and
            storage["cases_passed"] == len(storage["results"]) == 6 and all(row["passed"] for row in storage["results"]),
            "final Provider enrollment, status and storage fixtures")
    legacy = optional_qa("legacy")
    upgraded = legacy["results"]["final_provider_objects"]
    require(legacy["status"] == "PASS" and legacy["provider_sha256"] == provider and upgraded["missing_record"] == "open" and
            upgraded["legacy_enabled"] == {"mode": "locked", "A": "denied", "B": "accepted", "writes": 0} and
            upgraded["legacy_cleared"] == {"mode": "open", "writes": 0}, "legacy credential compatibility")
    pages = report(f"{FEATURE}/qa/page-dispatch-result.json")
    oem = optional_qa("oem")
    require(pages["candidate"]["sha256"] == OPTIONAL_CAP and pages["candidate"]["build_and_uefiextract_components"] == hashes and
            pages["passed"] and len(pages["results"]) == 12 and all(row["passed"] for row in pages["results"]) and
            oem["actual_pe_sha256"] == hashes and oem["original_bytes_restored_after_removing_actions_and_adjusting_two_lengths"],
            "final navigation and OEM policy fixtures")
    recovery = optional_qa("recovery", "candidate_sha256")
    repro = optional_qa("repro", "capsule_sha256")
    require(recovery["recovery_sha256"] == repro["stock_sha256"] == STOCK_CAP and recovery["separate_recovery_byte_equal_to_factory"] and
            recovery["public_comparison_cap_sha256"] == BASELINE_CAP and recovery["checksummed_password_records_in_CAP_or_changed_PEs"] == 0 and
            repro["result"] == "PASS" and repro["identical_all_capsule_bytes"] and repro["body_sha256"] == OPTIONAL_BODY and
            repro["PE_modules_byte_equal"] == components and repro["signatures"] == build["signatures"], "factory recovery and independent rebuild")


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
    optional = verify_optional_image()
    verify_optional_menu(optional)
    verify_optional_regression(optional)
    verify_optional_reports(optional)
    verify_2003()
    print(f"PASS {count} SHA-256 values. 1904 baseline passed 238 checks. Optional-password candidate CAP, body, "
          "three PE files and two menu resources verified. Certificate signature valid, firmware signature invalid. "
          "Same-handle HII update, 360 lifecycle checks and 39 loaded-Provider checks verified. "
          "Native ASUS keyboard and physical FlashBack pending. 2003 protocol registration and 107 fixture checks verified.")

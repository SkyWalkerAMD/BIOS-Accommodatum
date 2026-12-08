"""Drive the optional 1904 password through QMP on clean and upgraded OVMF VARS copies."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
FEATURE = HERE.parent
BOARD = FEATURE.parent
VALIDATION = BOARD / "validation-20261208" if (BOARD / "validation-20261208").is_dir() else BOARD


def module_at(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


transport = module_at("sage_ovmf_cycle", VALIDATION / "persistence/run.py")
nv = module_at("sage_ovmf_vars", VALIDATION / "verify_ovmf_vars.py")
recipe = module_at("sage_optional_build", FEATURE / "build.py")
require = transport.require
digest = transport.digest
file_hash = transport.file_hash
A, B, ENTER, ESC = transport.A, transport.B, transport.ENTER, transport.ESC
entries = transport.entries
STEPS = {
    1: [
        ("enroll_mismatch", entries(A, B, "")),
        ("enroll_cancel", entries(A) + ESC),
        ("enroll_A", entries(A, A, "")),
        ("menu_wrong_B", entries(B, "")),
        ("menu_accept_A", entries(A)),
        ("tab_wrong_B", entries(B, "")),
        ("tab_accept_A", entries(A)),
        ("favorites_accept_A", entries(A)),
        ("favorites_reject_B", entries(B, "")),
        ("change_wrong_old", entries(B, B, B, "")),
        ("after_wrong_A", entries(A)),
        ("change_mismatch", entries(A, B, A, "")),
        ("after_mismatch_A", entries(A)),
        ("change_cancel", entries(A, B) + ESC),
        ("after_cancel_A", entries(A)),
        ("change_refused", entries(A, B, B, "")),
        ("after_refused_A", entries(A)),
        ("change_A_to_B", entries(A, B, B, "")),
        ("session_reject_A", entries(A, "")),
        ("session_accept_B", entries(B)),
    ],
    2: [
        ("cold_reject_A", entries(A, "")),
        ("cold_accept_B", entries(B)),
        ("clear_wrong_A", entries(A) + "y" + ENTER),
        ("clear_B", entries(B) + "y" + ENTER),
    ],
    3: [("upgrade_reject_A", entries(A, "")), ("upgrade_accept_B", entries(B))],
    4: [],
}
FLAGS = {1: 9, 2: 1, 3: 1, 4: 9}
OBJECTS = ("provider", "password_core", "password_crypto", "cpu_entropy", "ui")
GUEST_SOURCES = ("flow.c", "navigation.c", "navigation.h")
GUARD_SOURCES = ("gate.c", "visit.inc", "gate.h", "policy_data.h")


def verified_components(cap, release):
    data = cap.read_bytes()
    require(len(data) == release["bytes"] and digest(data) == release["sha256"] and
            digest(memoryview(data)[4096:]) == release["body_sha256"], "unexpected final CAP")
    require(file_hash(FEATURE / "firmware.patch") == release["firmware_patch_sha256"], "firmware patch changed")
    ffs = recipe.probe.source_files(recipe.fw, data)
    parts = {name: recipe.executable(file) for name, file in ffs.items()}
    for name, component in parts.items():
        require({"bytes": len(component), "sha256": digest(component)} == release["components"][name],
                f"final {name} readback mismatch")
    return parts


def matching_build(path, cache, release, provider):
    if path:
        choices = [path.resolve()]
    else:
        receipts = (cache / "optional-1904").glob("*/run-*/provider/build/build.json")
        choices = sorted((receipt.parents[2] for receipt in receipts), reverse=True)
    for choice in choices:
        directory = choice / "provider/build"
        image = directory / "AiTweakerNativeProvider1904.UNSIGNED.review.efi"
        guard_receipt = choice / "guard/build/build.json"
        if not guard_receipt.is_file() or not image.is_file() or image.read_bytes() != provider:
            continue
        guard = json.loads(guard_receipt.read_bytes())
        if any(guard["modules"][name]["sha256"] != release["components"][name]["sha256"] for name in ("Setup", "AMITSE")):
            continue
        info = json.loads((directory / "build.json").read_bytes())
        require(info["efi_sha256"] == digest(provider), "Provider build receipt")
        for name, expected in info["objects"].items():
            require(file_hash(directory / name) == expected, "Provider object differs: " + name)
        for name, expected in info["sources"].items():
            require(file_hash(choice / "provider/source" / name) == expected, "Provider source differs: " + name)
        for name in ("Setup", "AMITSE"):
            row = guard["modules"][name]
            require(file_hash(choice / "guard" / row["path"]) == row["sha256"] == release["components"][name]["sha256"],
                    "guard output does not match " + name)
        for name, expected in guard["source_sha256"].items():
            require(file_hash(choice / "guard/source" / name) == expected, "guard source differs: " + name)
        return choice, info
    raise ValueError("Run optional-password-1904/build.py first or select its matching run with --build-work")


def block(text, first, following):
    begin = text.index(first)
    return text[begin:text.index(following, begin)]


def build_guest(zig, build, work, env, provider):
    staging = work / "staging"
    staging.mkdir()
    expected = ", ".join(f"0x{b:02x}" for b in bytes.fromhex(digest(provider)))
    (staging / "fixture.h").write_text(
        f"#define FINAL_PROVIDER_BYTES {len(provider)}u\n#define FINAL_PROVIDER_SHA256 {{{expected}}}\n",
        encoding="ascii")
    previous = (VALIDATION / "persistence/lifecycle.c").read_text(encoding="utf8")
    io = (block(previous, "typedef struct File File;", "static const uint8_t provider_hash[]") +
          block(previous, "static unsigned checks, ui_operation;", "int platform_session_owned(void)") +
          block(previous, "void audit(uint32_t", "static void cold_provider("))
    (staging / "fixture_io.inc").write_text(io, encoding="utf8")
    guard = build / "guard/source"
    text = (guard / "gate.c").read_text(encoding="utf8")
    (staging / "qa_gate_access.inc").write_text(
        block(text, "static uint32_t state(GATE_PROVIDER *p)", "static uint32_t crc32("), encoding="utf8")
    navigation = block(text, "ES EA gate_navigation(", "void EA gate_poll(")
    original = "((ES(EA *)(GUID *,uint16_t *,GUID *,uint16_t *))(gate_base()+0x11fbc))"
    require(navigation.count(original) == 1, "expected one call to the original ASUS navigation callback")
    (staging / "qa_gate_navigation.inc").write_text(
        navigation.replace(original, "qa_original_navigation"), encoding="utf8")
    callback = (block(text, "static int question_id(", "static int inert(") +
                block(text, "ES EA gate_callback(", "static int variable_name("))
    (staging / "qa_gate_callback.inc").write_text(callback, encoding="utf8")
    objects = []
    for name, includes in (("flow", build / "provider/source"), ("navigation", guard)):
        target = staging / (name + ".obj")
        subprocess.run([zig, "clang", "-target", "x86_64-unknown-windows-msvc", "-nostdinc",
                        "-isystem", zig.parent / "lib/include", "-I", includes, "-I", HERE, "-I", staging,
                        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-builtin",
                        "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-fshort-wchar",
                        "-c", HERE / (name + ".c"), "-o", target], check=True, cwd=work, env=env)
        objects.append(target)
    objects.extend(build / "provider/build" / (name + ".obj") for name in OBJECTS)
    app = staging / "BOOTX64.EFI"
    subprocess.run([zig, "lld-link", "/subsystem:efi_application", "/entry:efi_main", "/nodefaultlib",
                    "/machine:x64", "/dynamicbase", "/fixed:no", "/nxcompat", "/timestamp:0", "/out:" + str(app),
                    *objects], check=True, cwd=work, env=env)
    return app


def selected_hashes(root, names):
    return {name: file_hash(root / name) for name in names}


def simulation_env(work):
    temporary = work / "tmp"
    temporary.mkdir()
    return dict(os.environ, TEMP=str(temporary), TMP=str(temporary), TMPDIR=str(temporary),
                PYTHONDONTWRITEBYTECODE="1", PIP_CACHE_DIR=str(work/"pip-cache"),
                UV_CACHE_DIR=str(work/"uv-cache"), ZIG_GLOBAL_CACHE_DIR=str(work/"zig-global"),
                ZIG_LOCAL_CACHE_DIR=str(work/"zig-local"), XDG_CACHE_HOME=str(work/"xdg-cache"))


def run(args):
    cache = args.project_root.resolve() / ".tmp-codex/W790E-SAGE-SE"
    args.scratch = (args.scratch or cache / "optional-lifecycle").resolve()
    require(args.scratch.is_relative_to(cache) and args.scratch != cache and
            (os.name != "nt" or args.scratch.drive.upper() != "C:"), "choose a board-local F-drive test directory")
    args.scratch.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="run-", dir=args.scratch))
    print(f"QEMU workspace {work}", flush=True)
    env = simulation_env(work)
    tool = cache / "tools"
    zig = tool / "zig-x86_64-windows-0.14.1/zig.exe"
    args.qemu = tool / "qemu/qemu-system-x86_64.exe"
    args.ovmf_code = tool / "qemu/share/edk2-x86_64-code.fd"
    vars_path = tool / "qemu/share/edk2-i386-vars.fd"
    template = vars_path.read_bytes()
    require(file_hash(args.ovmf_code) == transport.OVMF_CODE and digest(template) == transport.OVMF_VARS and
            nv.active_record(template, template) is None, "clean OVMF inputs")

    release = json.loads((FEATURE / "readback.json").read_bytes())
    cap = (args.cap or FEATURE / "candidate/PWW790SG.CAP").resolve()
    parts = verified_components(cap, release)
    build, info = matching_build(args.build_work, cache, release, parts["Provider"])
    guest_sources = selected_hashes(HERE, GUEST_SOURCES)
    guard_sources = selected_hashes(build / "guard/source", GUARD_SOURCES)
    runner_sha = file_hash(Path(__file__))
    transport_sha = file_hash(VALIDATION / "persistence/run.py")
    app = build_guest(zig, build, work, env, parts["Provider"])
    disk = work / "boot.img"
    disk.write_bytes(transport.fat_image(app.read_bytes(), parts["Provider"]))
    disk_sha = file_hash(disk)

    baseline = BOARD / "capsule-1904/regression"
    old_run = json.loads((baseline / "result.json").read_bytes())
    old_vars = json.loads((baseline / "vars.json").read_bytes())
    previous_vars = old_vars["snapshots"][0]["vars_sha256"]
    previous_dir = cache / "cap1904-cold-vars"
    if args.previous_run:
        previous_dir = args.previous_run.resolve()
        rerun = json.loads((previous_dir / "result.json").read_bytes())
        for field in ("board", "firmware", "result", "total_checks", "executed_qemu_processes", "review_image_sha256",
                      "review_zip_sha256", "frozen_provider_sha256", "ovmf_code_sha256", "initial_vars_sha256",
                      "source_archive_sha256", "frozen_source_members_sha256", "fixture_source_sha256", "fixture_efi_sha256"):
            require(rerun[field] == old_run[field], "previous regression differs: " + field)
        require([(b["boot"], b["checks"]) for b in rerun["boots"]] == [(b["boot"], b["checks"]) for b in old_run["boots"]],
                "previous regression did not verify the same four boots")
        old_run = rerun
        previous_vars = old_run["boots"][0]["vars_after_sha256"]
    old = (args.upgrade_vars or previous_dir / "boot1-after.fd").resolve()
    old_image = old.read_bytes()
    old_record = nv.active_record(old_image, template)
    require(old_run["review_image_sha256"] == transport.IMAGE_HASH and
            file_hash(VALIDATION / "persistence/lifecycle.c") == old_run["fixture_source_sha256"] and
            digest(old_image) == previous_vars == old_run["boots"][0]["vars_after_sha256"] and
            nv.describe(old_record) == {"state":"enabled","generation":2}, "previous firmware credential source")

    fresh = work / "fresh-vars.fd"
    upgrade = work / "upgrade-vars.fd"
    fresh.write_bytes(template)
    upgrade.write_bytes(old_image)
    boots = []
    old_still_active = False
    prior = {}
    for phase, live in ((1, fresh), (2, fresh), (4, fresh), (3, upgrade)):
        initial = live.read_bytes()
        if live in prior:
            require(initial == prior[live], "VARS changed between independent QEMU processes")
        outcome = transport.qemu_boot(phase, args, live, disk, work, env, steps=STEPS[phase], expected_flags=FLAGS[phase])
        after = live.read_bytes()
        prior[live] = after
        snapshot = work / f"boot{phase}-after.fd"
        snapshot.write_bytes(after)
        record = nv.active_record(after, template)
        state = nv.describe(record)
        cleared = phase in (2, 4)
        require(state["state"] == ("cleared" if cleared else "enabled") and
                state["generation"] == (3 if cleared else 2), "wrong final credential state")
        if phase == 3:
            old_still_active = (old_record == record)
            require(old_still_active, "legacy credential record changed during authentication")
        if phase == 4:
            require(nv.active_record(initial, template) == record, "cleared credential changed during reboot")
        guest_lines = (work / outcome["guest_log"]).read_bytes()
        require(not any(value.encode() in guest_lines for value in (A, B)), "guest log contains a credential")
        outcome.update(initial_vars_sha256=digest(initial), final_vars_sha256=digest(after),
                       final_record_state=state["state"], final_generation=state["generation"],
                       var_store="separate legacy copy" if phase == 3 else "shared fresh copy")
        boots.append(outcome)
    require(file_hash(old) == digest(old_image) and file_hash(vars_path) == transport.OVMF_VARS and
            file_hash(args.ovmf_code) == transport.OVMF_CODE and file_hash(disk) == disk_sha, "read-only input changed")
    require(file_hash(cap) == release["sha256"], "final CAP changed during regression")
    require(guest_sources == selected_hashes(HERE, GUEST_SOURCES) and
            guard_sources == selected_hashes(build / "guard/source", GUARD_SOURCES) and
            runner_sha == file_hash(Path(__file__)) and transport_sha == file_hash(VALIDATION / "persistence/run.py"),
            "test inputs changed during regression")
    summary = {
        "board": release["board"], "version": release["version"], "result": "PASS",
        "cap_sha256": release["sha256"], "components_from_final_CAP": release["components"],
        "patch_sha256": release["firmware_patch_sha256"],
        "production_objects_linked_into_test_application": {s+".obj": info["objects"][s+".obj"] for s in OBJECTS},
        "production_guard_sources": guard_sources,
        "guest_generated_inputs": selected_hashes(work / "staging", ("fixture.h", "fixture_io.inc", "qa_gate_access.inc",
                                                                     "qa_gate_navigation.inc", "qa_gate_callback.inc")),
        "previous_guest_io_source_sha256": old_run["fixture_source_sha256"],
        "qmp_transport_source_sha256": transport_sha,
        "test_application_sha256": file_hash(app), "test_boot_image_sha256": disk_sha,
        "guest_source_sha256": guest_sources,
        "runner_sha256": runner_sha, "ovmf_code_sha256": transport.OVMF_CODE,
        "ovmf_blank_vars_sha256": transport.OVMF_VARS, "previous_firmware_sha256": transport.IMAGE_HASH,
        "previous_vars_sha256": digest(old_image), "upgraded_record_byte_identical": old_still_active,
        "executed_qemu_processes": len(boots), "total_checks": sum(b["checks"] for b in boots),
        "boots": boots,
        "actor": "QMP sends keys to a test application in OVMF. Actual ASUS keyboard operation is pending hardware.",
        "provider_from_CAP": "Each boot loads the exact DXE and verifies its protocol, cold state and unowned rejection.",
        "navigation_and_storage": "Test-owned page/session adapters exercise production access, visit, navigation and "
                                  "ConfigAccess password-action dispatch for 0xffe0 and 0xffe1. "
                                  "Only the original ASUS navigation callback is replaced inside the navigation function. "
                                  "The separately linked production objects use UEFI console input and real OVMF variable services.",
        "hardware_tested": False, "native_ASUS_browser_password_transaction": False,
    }
    encoded = (json.dumps(summary, indent=2)+"\n").encode("utf8")
    (work/"result.json").write_bytes(encoded)
    if args.record:
        artifact = args.record.resolve()
        artifact.parent.mkdir(parents=True, exist_ok=True)
        recipe.rebuild.atomic_write(artifact, encoded)
    print(f"PASS {summary['total_checks']} checks in four QEMU boots; report {work/'result.json'}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=Path.cwd())
    parser.add_argument("--build-work", type=Path)
    parser.add_argument("--cap", type=Path)
    parser.add_argument("--scratch", type=Path)
    parser.add_argument("--upgrade-vars", type=Path)
    parser.add_argument("--previous-run", type=Path, help="four-boot NATIVE12 result directory when regenerating the upgrade fixture")
    parser.add_argument("--record", type=Path, help="also save the result at this path")
    run(parser.parse_args())

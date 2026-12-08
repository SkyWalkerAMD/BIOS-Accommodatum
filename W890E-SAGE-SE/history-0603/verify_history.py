"""Verify the retained SE 0603 development module, archive and build records."""
import argparse
import hashlib
from importlib import import_module
import json
from pathlib import Path, PureWindowsPath
import shutil
import subprocess
import struct
import sys
import tempfile
from uuid import UUID
from zipfile import ZipFile

from inspect_image import FACTORY_SHA, sha


BOARD = Path(__file__).resolve().parent.parent
BASE = BOARD if (BOARD / "verify-stock.py").is_file() else BOARD / "0603-menu"
sys.path[:0] = [str(BASE), str(BOARD / "inputs-0603")]
stock = import_module("verify-stock")
from match_build import PeImage

PREFIX = "analysis/aitweaker_lock/lock_w890_sage/"
BUILD = PREFIX + "packaging05/aggregate_runs/20261108_043300/"
RUN = PREFIX + "packaging05/loader_runs/20261108_043414/"
LOADER = PREFIX + "packaging05/loader_build/W890-PE-Loader.PACKAGING-ONLY.efi"
LOADER_SHA = "29e4075e2928a4c332feaff14bc081abe571130f11fa3e07d4112074b5287c65"
MODULE_SHA = "81e5e3d2b340a67a28ce053b4a480eacc8c4840ff350cd4ec9d243829566b5e5"
COMPOSITION_SHA = "e4900fd48865d34a7dfc0c4fa568084836190766c9ae0539f46f352701bb0bb0"
HISTORICAL_CAP_SHA = "ff285c0d10fe75f5909f924c06e7062a9c3356814956fc764f631aa7c54b6c02"
ARCHIVE_SHA = "dc460c9deb7936632d72c36b23f386d178a0c3b9ba931b8059b00202d77a4e80"


def require(condition, why):
    if not condition:
        raise ValueError(why)


def hash_file(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def recover(context):
    loader = context.read(LOADER)
    require(sha(loader) == LOADER_SHA, "Unexpected historical OVMF loader")
    outer = PeImage(loader)
    profile = context.read(BUILD + "composition.json")
    require(sha(profile) == COMPOSITION_SHA, "Unexpected historical composition")
    composition = json.loads(profile)
    size = composition["merged_file_bytes"]
    require(size == 1_073_664 and composition["merged_sha256"] == MODULE_SHA, "Wrong merged PE target")
    matches = []
    for _, length, offset in outer.sections:
        section = loader[offset:offset + length]
        pos = section.find(b"MZ")
        while pos >= 0:
            if pos + size <= len(section) and sha(section[pos:pos + size]) == MODULE_SHA:
                matches.append(offset + pos)
            pos = section.find(b"MZ", pos + 2)
    require(matches == [3072], "Expected exactly one complete historical PE in the loader")
    start = matches[0]
    return loader[start:start + size], composition


def verify(context, factory):
    module, composition = recover(context)
    _, original = stock.stock_drivers(factory)
    require(sha(original) == composition["original_sha256"] == stock.TSE_SHA, "Different original AMITSE")
    build_bytes = context.read(BUILD + "build.json")
    require(sha(build_bytes) == composition["inputs"][1]["sha256"], "Unbound linker map")
    build = json.loads(build_bytes)
    for name, expected in build["sources"].items():
        path = PureWindowsPath(name).as_posix()
        require(path.startswith(PREFIX) and sha(context.read(path)) == expected,
                "Build source snapshot differs for " + path)
    require(len(build["sources"]) == 26, "Incomplete source snapshot")
    image = PeImage(module)
    orig = PeImage(original)
    image_offset = composition["extension_rva"]
    sym = {name: image_offset + rva for name, rva in build["map_symbols"].items()}
    for name in ("mp_callback", "mp_native_publish", "no_management_enter", "no_management_valid", "n05_check"):
        require(sym[name] == composition["exports"][name], "Source map and linked export disagree")
    name = "AiTweakerPasswordW890V1"
    guid = UUID("7aa1505b-ef11-4c41-9002-427f826903e6")
    require(image.read(sym["w890_credential_name"], len(name) * 2 + 2) == (name + "\0").encode("utf-16-le")
            and image.read(sym["w890_credential_guid"], 16) == guid.bytes_le, "Wrong credential binding")
    # Use the archived link map to resolve instructions read from the recovered
    # executable. Several paths use an indirect provider method.
    calls = [
        ("i05_services", 0xdfeb9, "w890_runtime_bind"), ("i05_services", 0xe0011, "mp_bind"),
        ("i05_services", 0xe003a, "install_callback"), ("mp_native_publish", 0xea154, "mp_publish"),
        ("mp_callback", 0xea687, "mp_call_provider"), ("no_management_enter", 0xe5312, "app_read"),
        ("no_management_enter", 0xe53d1, "management_control"), ("no_management_valid", 0xe5648, "app_read"),
        ("no_management_valid", 0xe565f, "page_identity"), ("w890_console_prompt", 0xede43, "w890_management_action"),
        ("w890_management_action", 0xf05df, "ap_set_password"), ("w890_management_action", 0xf063b, "ap_unlock"),
        ("w890_provider_request", 0xef0a9, "interact"), ("w890_provider_manage", 0xef0b9, "interact"),
        ("w890_persist_record", 0xebf43, "w890_read_record"), ("w890_persist_record", 0xec04a, "w890_read_record")]
    resolved = []
    addresses = sorted(set(sym.values()))
    for caller, site, target in calls:
        end = next(v for v in addresses if v > sym[caller])
        require(sym[caller] <= site < end and image.relative(site, image.read(site, 1).hex()) == sym[target]
                and image.read(site, 1) in (b"\xe8", b"\xe9"), f"Unexpected call from {caller} to {target}")
        resolved.append({"caller": caller, "rva": hex(site), "target": target})
    slot = sym["w890_provider"] + 40
    nt, = struct.unpack_from("<I", module, 60)
    base, = struct.unpack_from("<Q", module, nt + 48)
    require(image.relative(0xf4a4c, "ff15") == slot and
            struct.unpack("<Q", image.read(slot, 8))[0] == base + sym["w890_provider_request"],
            "Ai Tweaker navigation does not reach the credential provider")
    resolved.append({"caller": "n05_check", "rva": "0xf4a4c", "target": "w890_provider_request", "provider_slot": 40})
    # These ranges are the original platform comparison and the prompt through
    # result projection/notification in b7bd02e, read from the PE of this run.
    for start, end in ((0x4d80c, 0x4d953), (0x67964, 0x67da8)):
        require(image.read(start, end-start) == orig.read(start, end-start), "Original login path differs")
    old_fv = json.loads(context.read(BUILD + "fv_composition_test.json"))
    require(old_fv["original_capsule_sha256"] == FACTORY_SHA and old_fv["replacement_pe_sha256"] == sha(module)
            and old_fv["candidate_in_memory_sha256"] == HISTORICAL_CAP_SHA and not old_fv["candidate_saved"]
            and old_fv["original_update_signature_invalidated"], "Unexpected firmware composition record")
    old_boot = json.loads(context.read(RUN + "result.json"))
    require(old_boot["aggregate_sha256"] == sha(module) and old_boot["efi_sha256"] == LOADER_SHA
            and old_boot["checks"] == 8 and old_boot["exit_code"] == 33, "Loader record does not match")
    native_reviews = [n for n in context.namelist() if n.startswith(PREFIX) and n.endswith("/native-sample-review.json")]
    require(len(native_reviews) == 1, "Expected the single original Boot Override sample review")
    native = json.loads(context.read(native_reviews[0]))
    require(native["sample_status"] == "STABLE_DOUBLE_SAMPLE" and native["native_fields"]["Native.form"] == 0x2719
            and native["host_password_writes"] == native["firmware_writes"] == 0,
            "Historical physical sample differs")
    return module, {"model": "ASUS Pro WS W890E-SAGE SE", "board_id": "A5709", "version": "0603",
                    "factory_sha256": FACTORY_SHA, "original_amitse_sha256": stock.TSE_SHA,
                    "loader_sha256": LOADER_SHA, "embedded_pe_offset": 3072, "embedded_pe_bytes": len(module),
                    "embedded_pe_sha256": sha(module), "verified_source_snapshots": len(build["sources"]),
                    "verified_call_sites": resolved,
                    "independent_variable": name, "independent_variable_guid": str(guid),
                    "stock_login_code_ranges_byte_equal": True, "historical_in_memory_cap_sha256": HISTORICAL_CAP_SHA,
                    "historical_cap_saved_by_build": False, "historical_ovmf_load_unload_checks": 8,
                    "physical_sample": {"origin": "original BIOS Boot Override", "form": "0x2719",
                                        "password_writes": 0, "firmware_writes": 0},
                    "verified_native_admin_binding": False, "complete_native_password_menu_observed": False}


def replay_loader(context, qemu, scratch):
    sys.path.insert(0, str(BASE / "tests/ovmf"))
    from build_support import environment
    from run_ovmf import CODE_HASH, VARS_HASH, checked_file
    share = qemu.parent / "share"
    code, template = share / "edk2-x86_64-code.fd", share / "edk2-i386-vars.fd"
    checked_file(code, CODE_HASH)
    checked_file(template, VARS_HASH)
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        work = Path(tmp)
        esp = work / "esp"
        app = esp / "EFI/BOOT/BOOTX64.EFI"
        app.parent.mkdir(parents=True)
        app.write_bytes(context.read(LOADER))
        require(hash_file(app) == LOADER_SHA, "Wrong OVMF test program")
        variables = work / "VARS.fd"
        shutil.copyfile(template, variables)
        log = work / "debug.log"
        argv = [qemu, "-L", share, "-machine", "q35,accel=tcg", "-cpu", "max", "-m", "512", "-smp", "1",
                "-nic", "none", "-display", "none", "-serial", "none", "-monitor", "none", "-no-reboot",
                "-debugcon", f"file:{log}", "-global", "isa-debugcon.iobase=0x402",
                "-device", "isa-debug-exit,iobase=0xf4,iosize=0x4",
                "-drive", f"if=pflash,unit=0,readonly=on,format=raw,file={code}",
                "-drive", f"if=pflash,unit=1,format=raw,file={variables}",
                "-drive", f"if=none,id=esp,readonly=on,format=raw,file=fat:{esp}",
                "-device", "qemu-xhci", "-device", "usb-storage,drive=esp,removable=on,bootindex=1"]
        proc = subprocess.run(argv, cwd=work, env=environment(work), capture_output=True, timeout=120,
                              stdin=subprocess.DEVNULL, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        lines = log.read_text("ascii", errors="replace").splitlines() if log.exists() else []
        passes = [line[5:] for line in lines if line.startswith("PASS ")]
        require(proc.returncode == 33 and "W890_PACKAGING_LOADER_PASS" in lines and len(passes) == 8 and
                passes[:4] == passes[4:] and not any(line.startswith("FAIL ") for line in lines), "Loader replay failed")
    return {"ovmf_code_sha256": CODE_HASH, "checks": passes, "loads": 2, "unloads": 2,
            "aggregate_StartImage_calls": 0, "native_menu_password_operations": 0}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--stock", required=True, type=Path)
    parser.add_argument("--review-dir", type=Path, help="Extract the hash-verified AMITSE PE for local review")
    parser.add_argument("--qemu", type=Path, help="Replay the archived load-only test in OVMF on Windows x64")
    parser.add_argument("--emulator-dir", type=Path, help="Directory containing the local Unicorn Python package")
    parser.add_argument("--zig", type=Path, help="Build the Static05 selection change and run the Windows x64 cases")
    parser.add_argument("--historical-lzma", type=Path, help="Replay only the pinned historical CAP in RAM using its original liblzma-5.dll")
    parser.add_argument("--scratch", type=Path, help="Use an existing project .tmp-codex area for builds and OVMF")
    args = parser.parse_args()
    root = next(p for p in (BOARD, *BOARD.parents) if (p / ".git").exists())
    scratch = (args.scratch or root / ".tmp-codex/w890e-history-loader").resolve()
    require(".tmp-codex" in scratch.parts, "Build and VM files belong under the project .tmp-codex")
    if args.qemu or args.zig or args.historical_lzma:
        scratch.mkdir(exist_ok=True, parents=True)
    require(hash_file(args.archive) == ARCHIVE_SHA, "Unexpected development archive")
    with ZipFile(args.archive) as context:
        module, report = verify(context, args.stock)
        if args.emulator_dir:
            sys.path[:0] = [str(args.emulator_dir.resolve(strict=True)), str(BOARD / "native-0603/interface")]
            from inspect_forms import form_items
            from menu_readback import read_menu
            forms = next(stock.packages(stock.stock_packages(args.stock)))
            report["executable_menu_readback"] = read_menu(context, module, json.loads(context.read(BUILD + "composition.json")),
                                                           forms, stock.FORMSET.bytes_le, form_items)
        if args.qemu:
            report["loader_replay"] = replay_loader(context, args.qemu.resolve(strict=True), scratch)
        if args.zig:
            from check_selection import check
            report["selection_change"] = check(context, args.zig.resolve(strict=True), scratch)
        if args.historical_lzma:
            from container_readback import replay
            report["historical_container_readback"] = replay(context, module, args.stock, args.historical_lzma.resolve(strict=True), scratch)
    if args.review_dir:
        args.review_dir.mkdir(exist_ok=True, parents=True)
        target = args.review_dir / "AMITSE.Static05.DEVELOPMENT.pe"
        if target.exists():
            require(hash_file(target) == MODULE_SHA, "Existing review file differs")
        else:
            with target.open("xb") as stream:
                stream.write(module)
        require(hash_file(target) == MODULE_SHA, "Review PE file readback differs")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

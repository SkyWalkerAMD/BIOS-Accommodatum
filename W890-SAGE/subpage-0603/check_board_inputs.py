"""Exercise the A5710 subpage builder and complete-capsule packer with incompatible inputs."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import struct
import tempfile
from unittest.mock import patch
from uuid import UUID
import zipfile

import pefile

import build_capsule
import build_subpage as subpage
from native.verify_native import artifacts
from verify_menu import directory, pe_hii
from verify_resources import ffs_image


BOARD = Path(__file__).resolve().parent.parent
BASELINES = {
    "factory-0603": ("A5710", "0603", "405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e"),
    "different-board-0603": ("A5709", "0603", "c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1"),
    "factory-0507": ("A5710", "0507", "15fff3a05bfd00c24c545c6c5f2d5c99cb5b64c048339ec8012d504f6ed7c924"),
    "previous-menu-review-0603": ("A5710", "0603", "64ead0bce1220f0a67d7b0b87c0f0df90341652f9bff2ee9819195881029ad05"),
}
HII_NAME = "A5710-0603-Setup.hii"
SPF_NAME = "A5710-0603-AMITSESetupData.spf"


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def copy_raw_cap(path, dest):
    if path.suffix.lower() != ".zip":
        shutil.copyfile(path, dest)
        return
    with zipfile.ZipFile(path) as archive:
        member, = [item for item in archive.infolist() if item.filename.lower().endswith(".cap")]
        with archive.open(member) as source, dest.open("wb") as target:
            shutil.copyfileobj(source, target)


def fingerprint(raw):
    check(raw.count(b"$FID") == 1, "expected exactly one factory ID")
    at = raw.index(b"$FID")
    check(raw[at+12] == raw[at+40] == raw[at+43] == 0, "unterminated factory ID")
    return {"board": raw[at+7:at+12].decode("ascii"),
            "version": (raw[at+38:at+40] + raw[at+41:at+43]).decode("ascii"),
            "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def must_reject(call, destination, label, expected=None):
    check(not destination.exists(), label + " requires a fresh destination")
    try:
        call()
    except ValueError as error:
        if expected:
            check(str(error) == expected, label + " rejected for an unexpected reason: " + str(error))
        reason = str(error)
    else:
        raise AssertionError(label + " accepted an incompatible input")
    outputs = sorted(p.relative_to(destination).as_posix() for p in destination.rglob("*") if p.is_file())
    check(not outputs, label + " left output after refusal: " + str(outputs))
    return {"error": reason, "output_files": outputs}


def reject_before_assembly(stock, inputs, dest, label, expected=None):
    # Observe real assembly calls. A later failure such as insufficient FV space is not input rejection.
    with patch.object(build_capsule, "assemble", wraps=build_capsule.assemble) as assembler:
        result = must_reject(lambda: build_capsule.package(stock, inputs, dest), dest, label, expected)
        check(assembler.call_count == 0, label + " reached FV assembly")
    return {"assembly_calls": assembler.call_count, **result}


def substitute_question(original, kind):
    result = bytearray(original)
    if kind == "PE":
        # Locate the Security REF3 by its formset GUID in the qualified Setup PE.
        check(original.count(subpage.CHILD.bytes_le) == 1, "expected one Security REF3 target")
        start = original.index(subpage.CHILD.bytes_le) - 17
        check(original[start:start+2] == b"\x0f\x21", "bad Security REF3 extent")
        offset, expected = start + 6, subpage.LINK
    else:
        _, pages = directory(original)
        child_page, = [p for p in pages if p[1] == subpage.FORM]
        row, = child_page[3]
        offset, expected = row + 12, subpage.ACTION
    check(struct.unpack_from("<H", result, offset)[0] == expected, "incorrect control chosen for negative test")
    struct.pack_into("<H", result, offset, 0x70f5)
    check(subpage.CHILD.bytes_le in result and len(result) == len(original), "invalid negative control")
    return bytes(result)


def run(args, scratch, report):
    approved = scratch / "approved.CAP"
    copy_raw_cap(args.stock, approved)
    baseline = fingerprint(approved.read_bytes())
    check(tuple(baseline[k] for k in ("board", "version", "sha256")) == BASELINES["factory-0603"],
          "stock positive control is not the official A5710 0603 image")
    compile_work = scratch / "compiler"
    components = scratch / "components"
    subpage.build(approved, args.zig, args.vfr, compile_work, components)
    report["positive_control"] = {"stock": baseline, "components_written": sorted(p.name for p in components.iterdir())}
    stock_setup, stock_spf, _ = artifacts(approved)
    # Name every incoming test image like a FlashBack file. Its identity comes from its content.
    incoming = scratch / "A5710.CAP"
    stock_error = "CAP SHA-256 does not identify the approved Pro WS W890-SAGE 0603 baseline."
    for label, source in (("different-board-0603", args.other_board), ("factory-0507", args.older_stock),
                          ("previous-menu-review-0603", args.menu_review), ("tampered-0603", approved)):
        copy_raw_cap(source, incoming)
        if label == "tampered-0603":
            with incoming.open("r+b") as handle:
                handle.seek(0x1842000)
                previous = handle.read(1)
                check(len(previous) == 1, "test byte is outside the image")
                handle.seek(-1, 1)
                handle.write(bytes([previous[0] ^ 1]))
        info = fingerprint(incoming.read_bytes())
        if label in BASELINES:
            check(tuple(info[k] for k in ("board", "version", "sha256")) == BASELINES[label],
                  "incorrect fixture for " + label)
        else:
            check(info["sha256"] != baseline["sha256"] and info["board"] == "A5710" and info["version"] == "0603",
                  "tamper must preserve the factory board and BIOS version fields")
        component_out, cap_out = scratch / (label + "-stage"), scratch / (label + "-package")
        first_work = scratch / (label + "-compile")
        stage = must_reject(lambda: subpage.build(incoming, args.zig, args.vfr, first_work, component_out),
                            component_out, label + " component build", stock_error)
        check(not first_work.exists(), "invalid stock reached compiler initialization")
        packer = must_reject(lambda: build_capsule.package(incoming, components, cap_out), cap_out,
                             label + " complete capsule", stock_error)
        report["stock_inputs"][label] = {"id": info, "supplied_name": incoming.name,
                                         "component_build": stage, "capsule_build": packer}

    with pefile.PE(data=stock_setup) as pe:
        stock_hii = pe_hii(pe)
    for label, file, wrong in (("factory-HII-with-menu-SPF", HII_NAME, stock_hii),
                               ("menu-HII-with-factory-SPF", SPF_NAME, stock_spf)):
        menu = scratch / label
        menu.mkdir()
        for name in (HII_NAME, SPF_NAME):
            shutil.copyfile(subpage.MENU / name, menu / name)
        (menu / file).write_bytes(wrong)
        dest = scratch / (label + "-out")
        rejection = must_reject(lambda: subpage.build(approved, args.zig, args.vfr, compile_work, dest, menu), dest,
                                label, "Wrong A5710 native-menu-0603 inputs")
        report["menu_inputs"][label] = {"substituted_resource": file,
                                        "substituted_sha256": hashlib.sha256(wrong).hexdigest(), **rejection}

    try:
        positive_cap = build_capsule.package(approved, components, scratch / "positive-package")
    except ValueError as error:
        report["positive_control"]["packed_capsule"] = {"status": "rejected", "error": str(error)}
        raise
    with positive_cap.open("rb") as file:
        report["positive_control"]["packed_capsule"] = {
            "name": positive_cap.name, "bytes": positive_cap.stat().st_size,
            "sha256": hashlib.file_digest(file, "sha256").hexdigest(),
        }
    for label, name, kind in (("wrong-Security-REF-question", subpage.PE, "PE"),
                              ("wrong-child-SPF-question", subpage.SPF, "SPF")):
        inputs, dest = scratch / label, scratch / (label + "-out")
        shutil.copytree(components, inputs)
        bad = substitute_question((inputs / name).read_bytes(), kind)
        (inputs / name).write_bytes(bad)
        rejection = reject_before_assembly(approved, inputs, dest, label)
        report["capsule_components"][label] = {"modified_component": name,
                                               "substituted_sha256": hashlib.sha256(bad).hexdigest(), **rejection}

    label = "counter-PE-with-matching-FFS"
    inputs, dest = scratch / label, scratch / (label + "-out")
    shutil.copytree(components, inputs)
    policy = (inputs / subpage.EFI).read_bytes()
    probe = (inputs / subpage.PROBE).read_bytes()
    rng = UUID("3152bca5-eade-433d-862e-c01cdc291f44").bytes_le
    check(policy != probe and policy.count(rng) == 1 and rng not in probe, "expected distinct policy and counter")
    wrapped = subpage.driver_file(probe)
    # Independently parse the replacement FFS to verify its checksum, driver GUID, DEPEX and embedded PE.
    ffs_image(wrapped, probe).close()
    (inputs / subpage.EFI).write_bytes(probe)
    (inputs / subpage.FFS).write_bytes(wrapped)
    refusal = reject_before_assembly(approved, inputs, dest, label,
                                     "Expected the policy-linked DXE and its separate counter diagnostic")
    report["capsule_components"][label] = {
        "probe_source": subpage.PROBE,
        "substituted_sha256": {subpage.EFI: hashlib.sha256(probe).hexdigest(),
                               subpage.FFS: hashlib.sha256(wrapped).hexdigest()},
        "ffs_embeds_supplied_efi": True,
        "rng_guid_occurrences": {"policy": policy.count(rng), "counter": probe.count(rng)}, **refusal,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=subpage.DEFAULT_INPUT)
    parser.add_argument("--menu-review", type=Path, default=BOARD / "capsule-menu-0603" /
                        "A5710-0603-MENU-OFFLINE-REVIEW.CAP")
    for option in ("other-board", "older-stock", "zig", "vfr", "work", "report"):
        parser.add_argument("--" + option, type=Path, required=True)
    arguments = parser.parse_args()
    for key, value in vars(arguments).items():
        setattr(arguments, key, value.resolve())
    arguments.work.mkdir(parents=True, exist_ok=True)
    result = {"status": "incomplete", "stock_inputs": {}, "menu_inputs": {}, "capsule_components": {}}
    try:
        with tempfile.TemporaryDirectory(dir=arguments.work, prefix="test-") as temporary:
            run(arguments, Path(temporary), result)
    except (ValueError, AssertionError) as failure:
        result["failed_check"] = str(failure)
        raise
    else:
        result["status"] = "passed"
    finally:
        arguments.report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print("Verified four invalid capsules at both entry points, two menu pairs, two wrong questions and a paired counter EFI/FFS.")

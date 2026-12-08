"""Verify the A5709 Setup owner, role evidence and existing-enrollment handoff."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
BASE = BOARD if (BOARD / "verify-stock.py").is_file() else BOARD / "0603-menu"
CHANGE = BOARD / "native-change-0603"
sys.path[:0] = [str(CHANGE), str(BASE), str(BOARD / "inputs-0603"), str(BOARD / "inputs-0603/pei"),
                str(BOARD / "native-0603/interface"), str(CHANGE / "tests"), str(BASE / "tests/ovmf")]
import reproduce as component
import ovmf
import run_ovmf as enrollment
from build_support import environment, find_zig
from evidence import CHECK, read_evidence, stock
from stock_dispatch import build_stock_test


ROOT = next(p for p in (BOARD, *BOARD.parents) if (p / ".git").exists())
SCRATCH = ROOT / ".tmp-codex/w890e-0603-owner"
ENROLL_EFI = "03c980909a2440a53561a1c9aa04f14b4c9c3aa90639bab2c4d970c7e6d6d70d"
CHANGE_LIB = "a4fa486f94aeeb4f6855003cda4574ba2c3b4fc05041b56dfdc0c5a8a4de5566"


def credential_handoff(qemu, share, zig, work, env, lib, base_lib, package, setup, tse):
    code, template = share / "edk2-x86_64-code.fd", share / "edk2-i386-vars.fd"
    enrollment.checked_file(code, enrollment.CODE_HASH)
    enrollment.checked_file(template, enrollment.VARS_HASH)
    variables = work / "VARS.fd"
    shutil.copyfile(template, variables)
    esp = work / "enroll-esp"
    loader = esp / "EFI/BOOT/BOOTX64.EFI"
    loader.parent.mkdir(parents=True)
    carrier = BASE / "artifacts/W890MenuFlow.QEMU_ONLY.efi"
    enrollment.checked_file(carrier, ENROLL_EFI)
    shutil.copyfile(carrier, loader)
    (esp / "W890LAB.PKG").write_bytes(stock.package_profile(setup, tse)[0])
    for name, data, digest, size in [("SETUP", setup, stock.SETUP_SHA, 174073),
                                     ("AMITSE", tse, stock.TSE_SHA, 597466)]:
        pe = work / (name + ".pe")
        pe.write_bytes(data)
        enrollment.inert_text(pe, esp / (name + ".PRF"), digest, size)
    first = enrollment.boot(qemu, code, variables, esp, work, env, 0, 240)
    CHECK("Security ACTION sets the independent password" in first["checks"] and
          "power removed before real credential SetVariable" in first["checks"],
          "Original enrollment sequence did not reach its expected exit")
    change_esp = work / "change-esp"
    app = ovmf.build_guest(zig, work, env, lib, base_lib, package, change_esp / "EFI/BOOT",
                           from_enrollment=True)
    phases = [ovmf.boot(qemu, code, variables, change_esp, work, env, tag) for tag in ("change", "cold")]
    CHECK(first["vars_before_sha256"] == enrollment.VARS_HASH and
          first["vars_after_sha256"] == phases[0]["VARS_before"] != enrollment.VARS_HASH and
          phases[0]["VARS_after"] == phases[1]["VARS_before"] != phases[0]["VARS_before"],
          "Broken three-boot variable-store chain")
    enrollment.checked_file(template, enrollment.VARS_HASH)
    return {"enrollment_efi_sha256": ENROLL_EFI, "change_fixture_sha256": ovmf.digest(app),
            "store": "same private OVMF VARS file across three independent QEMU processes",
            "credential_seed_in_change_fixture": False,
            "enrollment": {"phase": "existing Security enrollment", "checks": first["checks"],
                           "VARS_before": first["vars_before_sha256"], "VARS_after": first["vars_after_sha256"]},
            "change_and_cold": phases, "assertions": len(first["checks"]) + sum(len(b["checks"]) for b in phases),
            "principal_and_page_source": "test program", "new_private_setvariable_calls": [1, 0]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=ROOT / "local/BIOS-firmware/W890E-SAGE-SE-latest-local-progress.zip")
    parser.add_argument("--zig", type=Path)
    parser.add_argument("--qemu", type=Path)
    parser.add_argument("--ovmf-dir", type=Path)
    parser.add_argument("--report", type=Path, default=SCRATCH / "readback.json")
    args = parser.parse_args()
    tools = ROOT / ".tmp-codex/W790E-SAGE-SE/tools"
    cached_zig = tools / "zig-x86_64-windows-0.14.1/zig.exe"
    zig = Path(args.zig or os.environ.get("W890E_ZIG") or
               (cached_zig if cached_zig.is_file() else find_zig())).resolve(strict=True)
    qemu = enrollment.resolve_tool(args.qemu, "W890E_QEMU", [tools / "qemu/qemu-system-x86_64.exe",
                                                             shutil.which("qemu-system-x86_64")])
    share = args.ovmf_dir or qemu.parent / "share"
    base_lib = BASE / "artifacts/W890MenuFlow0603.lib"
    lib = CHANGE / "artifacts/W890PasswordChange0603.lib"
    enrollment.checked_file(base_lib, component.BASE_SHA)
    enrollment.checked_file(lib, CHANGE_LIB)
    package = (CHANGE / "artifacts/W890SecurityChange0603.hii").read_bytes()
    setup, tse = stock.stock_drivers(args.stock)
    evidence = read_evidence(args.stock, package, setup, tse)
    prior = json.loads((CHANGE / "validation.json").read_bytes())
    CHECK(prior["owner_library_sha256"] == CHANGE_LIB and prior["base_library_sha256"] == component.BASE_SHA
          and prior["hii"]["hii_sha256"] == stock.sha(package) and prior["checks"] == 131
          and prior["ovmf"]["checked_assertions"] == 25, "Unexpected previous validation baseline")
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH, prefix="check-") as directory:
        work = Path(directory)
        env = environment(work)
        CHECK(subprocess.check_output([zig, "version"], env=env, cwd=work, text=True).strip() == "0.14.1",
              "Zig 0.14.1 is required")
        build_stock_test(setup, tse, work / "stock.S")
        dll = component.test_image(zig, work, env, lib, base_lib)
        roles = json.loads(subprocess.check_output([sys.executable, "-B", HERE / "role_cases.py", BASE,
                           CHANGE / "tests", dll, work / "synthetic.record"], cwd=work, env=env, text=True))
        handoff = credential_handoff(qemu, share, zig, work, env, lib, base_lib, package, setup, tse)
    report = {"baseline": "9bdd3f875901b05fbe82dfbbd42e364771e0d853", "model": "ASUS Pro WS W890E-SAGE SE",
              "version": "0603", "board_id": "A5709", "stock_readback": evidence,
              "inputs": {"owner_library_sha256": CHANGE_LIB, "menu_library_sha256": component.BASE_SHA,
                         "single_action_hii_sha256": stock.sha(package)},
              "inherited": {"host": 131, "ovmf": 25}, "owner_lifecycle_fixture": roles,
              "enroll_change_handoff": handoff, "physical_flashback": "not tested",
              "complete_asus_setup": "not run", "integrated_capsule": None}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_bytes((json.dumps(report, indent=2) + "\n").encode())
    print(f"PASS | {len(roles['checks'])} owner-fixture checks | {handoff['assertions']} checks across 3 "
          "chained OVMF boots | stock owner evidence verified")


if __name__ == "__main__":
    main()

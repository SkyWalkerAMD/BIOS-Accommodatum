"""Exercise the released VM UI over QMP and independently read OVMF's pflash."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time

from ovmf_records import CREDENTIAL, SAMPLE, active_variables, require, verify_disabled, verify_enabled
from qemu_console import VirtualConsole


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def expect(guest, *states):
    for state in states:
        guest.wait("W890_" + state)


def press(guest, key, *states):
    guest.key(key)
    expect(guest, *states)


def answer(guest, password, *states):
    guest.password(password)
    expect(guest, *states)


def open_tweaker(guest, password, sample):
    press(guest, "t", "UNLOCK")
    answer(guest, password, "OK", "SAMPLE_" + str(sample), "MENU_TWEAKER")


def submit_change(guest, current, replacement):
    press(guest, "p", "OLD")
    answer(guest, current, "NEW")
    answer(guest, replacement, "CONFIRM")
    guest.password(replacement)


def after_cooldown(guest, submit, retry_menu):
    # Under TCG a starved guest can take longer than five host seconds to
    # deliver five seconds of EFI timer callbacks. Observe the actual response
    # on every attempt, and only retry an explicit rate limit.
    deadline = time.monotonic() + 70
    time.sleep(5.5)
    while True:
        submit()
        status = guest.wait_any("W890_OK", "W890_RATE_LIMITED", "W890_DENIED",
                                "W890_CREDENTIAL_FAULT", "W890_CLOCK_FAILED")
        if status == "W890_OK":
            return
        require(status == "W890_RATE_LIMITED", "Valid credential unexpectedly rejected: " + status)
        expect(guest, retry_menu)
        require(time.monotonic() < deadline, "Guest cooldown did not expire within the test bound")
        time.sleep(1.5)


def open_after_denial(guest, password, sample, favorite=False):
    def submit():
        if favorite:
            press(guest, "v", "MENU_FAVORITES")
            press(guest, "d", "UNLOCK")
        else:
            press(guest, "t", "UNLOCK")
        guest.password(password)
    after_cooldown(guest, submit, "MENU_MAIN")
    expect(guest, "SAMPLE_" + str(sample), "MENU_CHILD" if favorite else "MENU_TWEAKER")


def run_suite(qemu, code, template, application, probe, work):
    work.mkdir(parents=True, exist_ok=True)
    run = Path(tempfile.mkdtemp(prefix="ovmf-", dir=work))
    temp = run / "tmp"
    temp.mkdir()
    for key in ("TEMP", "TMP", "TMPDIR"):
        os.environ[key] = str(temp)
    for key, directory in (
        ("CARGO_TARGET_DIR", "cargo-target"), ("CARGO_HOME", "cargo-home"),
        ("GOCACHE", "go-build"), ("GOMODCACHE", "go-mod"), ("GARBLE_CACHE", "garble-cache"),
        ("UV_CACHE_DIR", "uv-cache"), ("PIP_CACHE_DIR", "pip-cache"), ("npm_config_cache", "npm-cache"),
    ):
        os.environ[key] = str(run / directory)

    variables = run / "vars.fd"
    shutil.copyfile(template, variables)
    initial = active_variables(variables)
    require(CREDENTIAL not in initial and SAMPLE not in initial, "Expected clean VARS template")
    old, new, rejected, rotated = [secrets.token_hex(6) for _ in range(4)]
    require(len({old, new, rejected, rotated}) == 4, "QA credentials unexpectedly collided")
    app_sha = sha(application)
    probe_sha = sha(probe)
    report = {
        "status": "running", "model": "ASUS Pro WS W890-SAGE", "stock_version": "0603",
        "artifact": {"file": application.name, "type": "interactive VM EFI application",
                     "bytes": application.stat().st_size, "sha256": app_sha},
        "write_failure_probe": {"file": probe.name, "type": "QA-only EFI application",
                                "bytes": probe.stat().st_size, "sha256": probe_sha},
        "qemu": subprocess.check_output([str(qemu), "--version"], text=True).splitlines()[0],
        "qemu_sha256": sha(qemu), "machine": "q35,accel=tcg; max CPU; virtio-rng-pci; no NIC",
        "firmware_sha256": sha(code), "initial_vars_sha256": sha(template),
        "inputs": "QMP send-key with PS/2 scan codes and newly generated synthetic credentials",
        "storage": "one OVMF pflash image reused across separate QEMU processes",
        "boots": [],
        "scope": {"production_ui_in_ovmf": True, "oem_setup_executed": False,
                  "oem_administrator_user_runtime_tested": False, "hardware_tested": False},
    }
    previous_vars_sha = report["initial_vars_sha256"]

    def finish(number, guest, names):
        nonlocal previous_vars_sha
        image_hash = sha(guest.app_copy)
        require(image_hash == (probe_sha if number in (2, 5) else app_sha), "ESP binary readback mismatch")
        final_vars_sha = sha(variables)
        traces = [guest.debug.read_bytes(), guest.serial.read_bytes()]
        for stream in traces:
            for fixture in (old, new, rejected, rotated):
                require(fixture.encode("ascii") not in stream, "Synthetic input echoed in console trace")
        # Only publish status markers; the raw OVMF trace and VARS stay local.
        markers = re.findall(rb"(?m)^(?:W890|QA)_[A-Z_0-9]+(?=\r?$)", traces[0])
        require(markers, "No public VM trace markers")
        report["boots"].append({
            "process": number, "efi_sha256": image_hash, "checks": names,
            "markers": [m.decode("ascii") for m in markers],
            "pflash_before_sha256": previous_vars_sha, "pflash_after_sha256": final_vars_sha,
            "qemu_exit_code": guest.process.returncode,
        })
        require(guest.process.returncode == 0, "QEMU did not shut down cleanly")
        previous_vars_sha = final_vars_sha
        print(f"cold boot {number} passed ({len(names)} checks)", flush=True)

    def boot(number, target=application):
        print(f"starting cold boot {number}", flush=True)
        return VirtualConsole(qemu, code, variables, target, run / f"boot-{number}")

    # First boot: enroll and leave an edited field with Esc, without F10.
    with boot(1) as g:
        expect(g, "ENROLL_REQUIRED", "MENU_MAIN")
        press(g, "t", "ENROLL_REQUIRED", "MENU_MAIN")
        press(g, "v", "MENU_FAVORITES")
        press(g, "d", "ENROLL_REQUIRED", "MENU_MAIN")
        press(g, "a", "MENU_ADVANCED")
        press(g, "esc", "MENU_MAIN")
        press(g, "s", "MENU_SECURITY")
        press(g, "p", "NEW")
        answer(g, old, "CONFIRM")
        answer(g, rejected, "INVALID_INPUT", "MENU_SECURITY")
        press(g, "p", "NEW")
        answer(g, old, "CONFIRM")
        answer(g, old, "OK", "MENU_SECURITY")
        press(g, "esc", "MENU_MAIN")
        open_tweaker(g, old, 0)
        press(g, "e", "EDITED", "SAMPLE_1", "MENU_TWEAKER")
        press(g, "esc", "MENU_MAIN")
        press(g, "t", "UNLOCK")
        press(g, "esc", "CANCELLED", "MENU_MAIN")
    v = active_variables(variables)
    record1 = verify_enabled(v, old, 1)
    require(SAMPLE not in v, "Esc persisted an unsubmitted field")
    finish(1, g, ["absent credential blocks root and favorites child",
                  "Advanced and Security accessible before enrollment",
                  "mismatched confirmation rejected and enrollment still offered",
                  "first password persisted independently of F10",
                  "independent SHA-256 and PBKDF2 verifier generation 1",
                  "Esc discarded pending sample and re-entry required password"])

    # The QA build runs the same UI/forms/core and changes attributes only at
    # the write boundary. OVMF itself must reject the three real calls with
    # EFI_INVALID_PARAMETER. Readbacks, entropy and timer services are unmodified.
    with boot(2, probe) as g:
        expect(g, "OK", "MENU_MAIN")
        open_tweaker(g, old, 0)
        press(g, "e", "EDITED", "SAMPLE_1", "MENU_TWEAKER")
        g.key("f10")
        g.wait("QA_F10_WRITE_REJECTED")
        expect(g, "F10_FAILED", "SAMPLE_1", "MENU_TWEAKER")
        press(g, "esc", "MENU_MAIN")
        open_tweaker(g, old, 0)
        press(g, "s", "MENU_SECURITY")
        press(g, "p", "OLD")
        answer(g, old, "NEW")
        answer(g, rejected, "CONFIRM")
        g.password(rejected)
        g.wait("QA_CHANGE_WRITE_REJECTED")
        expect(g, "STORAGE_FAILED", "MENU_SECURITY")
        press(g, "c", "OLD")
        g.password(old)
        g.wait("QA_CLEAR_WRITE_REJECTED")
        expect(g, "STORAGE_FAILED", "MENU_SECURITY")
        press(g, "esc", "MENU_MAIN")
        open_tweaker(g, old, 0)
    v = active_variables(variables)
    require(verify_enabled(v, old, 1) == record1 and SAMPLE not in v,
            "Rejected writes altered the active credential or saved sample")
    require(b"QA_UNEXPECTED_WRITE" not in g.debug.read_bytes(), "Unexpected write in QA probe")
    finish(2, g, ["QMP F10 write rejected by OVMF SetVariable using injected invalid attributes",
                  "F10 failure retained pending edit; Esc restored previously committed value",
                  "failed password change returned storage error",
                  "failed clear returned storage error",
                  "entry still authenticates the old password after both failures",
                  "host independently compared all 128 active bytes and absence of the F10 sample"])

    with boot(3) as g:
        expect(g, "OK", "MENU_MAIN")
        press(g, "t", "UNLOCK")
        answer(g, rejected, "DENIED", "MENU_MAIN")
        press(g, "t", "UNLOCK")
        answer(g, old, "RATE_LIMITED", "MENU_MAIN")
        press(g, "a", "MENU_ADVANCED")
        press(g, "esc", "MENU_MAIN")
        open_after_denial(g, old, 0)
        press(g, "e", "EDITED", "SAMPLE_1", "MENU_TWEAKER")
        press(g, "f10", "F10_SAVED", "MENU_MAIN")
        press(g, "t", "UNLOCK")
        press(g, "esc", "CANCELLED", "MENU_MAIN")
        press(g, "s", "MENU_SECURITY")
        submit_change(g, rejected, new)
        expect(g, "DENIED", "MENU_SECURITY")
        after_cooldown(g, lambda: submit_change(g, old, new), "MENU_SECURITY")
        expect(g, "MENU_SECURITY")
    v = active_variables(variables)
    require(v.get(SAMPLE) == (3, b"\x01"), "F10 failed to commit one-byte sample")
    record2 = verify_enabled(v, new, 2)
    require(record1[32:64] != record2[32:64], "Password change reused the old salt")
    finish(3, g, ["rejected proposed password denied after cold boot",
                  "immediate re-entry remains rate-limited",
                  "original password valid after write failure",
                  "unprotected menu remains accessible during cooldown",
                  "physical F10 saved actual pflash sample and revoked grant",
                  "wrong current password rejected for change",
                  "authorized change persisted with fresh salt and independent PBKDF2 generation 2"])

    with boot(4) as g:
        expect(g, "OK", "MENU_MAIN")
        press(g, "t", "UNLOCK")
        answer(g, old, "DENIED", "MENU_MAIN")
        open_after_denial(g, new, 1, favorite=True)
        press(g, "esc", "SAMPLE_1", "MENU_TWEAKER")
        press(g, "r", "SAMPLE_1", "MENU_CHILD")
        press(g, "esc", "MENU_TWEAKER")
        press(g, "e", "EDITED", "SAMPLE_0", "MENU_TWEAKER")
        press(g, "esc", "MENU_MAIN")
        press(g, "s", "MENU_SECURITY")
        press(g, "c", "OLD")
        answer(g, old, "DENIED", "MENU_SECURITY")
    v = active_variables(variables)
    require(verify_enabled(v, new, 2) == record2, "Wrong old password changed the credential")
    require(v.get(SAMPLE) == (3, b"\x01"), "Discard changed previously saved sample")
    finish(4, g, ["old password denied on cold boot after change",
                  "favorites child requires new password", "grant continues within protected subtree",
                  "F10 value survives cold boot and an abandoned later edit",
                  "wrong password cannot clear; active credential bytes retained"])

    with boot(5, probe) as g:
        expect(g, "OK", "MENU_MAIN")
        open_tweaker(g, new, 1)
        press(g, "e", "EDITED", "SAMPLE_0", "MENU_TWEAKER")
        g.key("f9")
        g.wait("QA_SECOND_OWNER_OLD")
        g.password(new)
        g.wait("QA_SECOND_OWNER_NEW")
        g.password(rotated)
        g.wait("QA_SECOND_OWNER_COMMITTED")
        press(g, "e", "VISIT_REVOKED", "MENU_MAIN")
        press(g, "t", "CREDENTIAL_FAULT", "MENU_MAIN")
        press(g, "f10", "F10_SAVED", "MENU_MAIN")
    v = active_variables(variables)
    record3 = verify_enabled(v, rotated, 3)
    require(record3[32:64] != record2[32:64] and v.get(SAMPLE) == (3, b"\x01"),
            "Concurrent rotation or stale edit discard did not persist as expected")
    finish(5, g, ["new password still valid after unauthorised clear attempt",
                  "second resident instance authenticated and rotated the same active pflash credential",
                  "first instance revoked access at the next real keystroke and returned to Main",
                  "faulted instance denied reentry and F10 discarded stale pending edit",
                  "independent verifier confirms generation 3 and preserved saved field"])

    with boot(6) as g:
        expect(g, "OK", "MENU_MAIN")
        press(g, "t", "UNLOCK")
        answer(g, new, "DENIED", "MENU_MAIN")
        open_after_denial(g, rotated, 1)
        press(g, "s", "MENU_SECURITY")
        press(g, "c", "OLD")
        answer(g, rotated, "OK", "MENU_SECURITY")
        press(g, "esc", "MENU_MAIN")
        press(g, "t", "OK", "SAMPLE_1", "MENU_TWEAKER")
    cleared = verify_disabled(active_variables(variables), 4)
    finish(6, g, ["old password from before the second resident change rejected on cold boot",
                  "credential created by second resident works in unmodified release EFI",
                  "authorized clear persisted disabled generation 4",
                  "active verifier and salt zeroed in the disabled record",
                  "cleared menu permits entry"])

    with boot(7) as g:
        expect(g, "OK", "MENU_MAIN")
        press(g, "v", "MENU_FAVORITES")
        press(g, "d", "OK", "SAMPLE_1", "MENU_CHILD")
        press(g, "a", "MENU_ADVANCED")
        press(g, "f10", "F10_SAVED", "MENU_MAIN")
    v = active_variables(variables)
    require(verify_disabled(v, 4) == cleared and v.get(SAMPLE) == (3, b"\x01"),
            "Final variables differ from authorized saved state")
    finish(7, g, ["authorized clear survives another cold boot",
                  "cleared state permits direct child; Advanced remains accessible",
                  "F10 with no dirty sample preserves existing variables"])
    report["status"] = "passed"
    report["cold_boots"] = len(report["boots"])
    report["test_credentials_absent_from_console_and_debug_logs"] = True
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("qemu", "code", "vars-template", "application", "probe", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    result = run_suite(args.qemu.resolve(), args.code.resolve(), args.vars_template.resolve(),
                       args.application.resolve(), args.probe.resolve(), args.work.resolve())
    args.report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"PASS: {result['cold_boots']} separate QEMU processes", flush=True)


if __name__ == "__main__":
    main()

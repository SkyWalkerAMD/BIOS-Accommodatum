"""Reproduce factory browser startup or replay the measured IA32-to-X64 PEI hand-off."""
import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

from inputs import BOARD, HERE, resolve
sys.path[:0] = [str(BOARD / "qa"), str(BOARD / "platform"), str(HERE / "browser")]
from build_probes import build_all
from check_dispatch import dependencies
from check_stock_services import make_volume
from fv_fixture import (IA32_CODE, INITIAL_HOB_SHA, PRODUCER, X64_CODE, extend_ovmf, original_peim,
                        probe_ffs, sha, size24, verify)
from observe_startup import build_probe, observe, observe_stop, ovmf_pcd_range
from qemu_console import VirtualConsole, option_path
from verify_baseline import METADATA, stock_cap

VARS = "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e"
ZERO_PARTS = (("3C15", 0x121), ("7080", 0xa68), ("AC45", 0x15c))


def save(path, data):
    path.write_bytes((json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode())


def ia32_runs(args, cap, app):
    original = args.code_ia32.read_bytes()
    verify(sha(original) == IA32_CODE, "Unrecognized IA32 OVMF")
    producer = original_peim(cap)
    derived = args.work / "with-producer-ia32.fd"
    derived.write_bytes(extend_ovmf(original, ia32=True, pei_files=[producer]))
    runs = []
    handoff = None
    for positive, code in ((False, args.code_ia32), (True, derived)):
        with tempfile.TemporaryDirectory(dir=args.work) as folder:
            folder = Path(folder)
            variables = folder / "vars.fd"
            shutil.copyfile(args.vars_template, variables)
            guest = VirtualConsole(args.qemu, code, variables, app, folder / "guest")
            guest.app_copy.rename(guest.app_copy.with_name("BOOTIA32.EFI"))
            with guest:
                guest.wait("W890_IA32_DONE", timeout=50)
            log = guest.debug.read_bytes()
        markers = re.findall(rb"(?m)^W890_[A-Z0-9_]+(?=\r?$)", log)
        witness = b"W890_IA32_HOB_ONCE" if positive else b"W890_IA32_HOB_ABSENT"
        verify(markers.count(witness) == 1, "Inconsistent IA32 control or producer observation")
        data = re.findall(rb"(?m)^W890_HOB_DATA ([a-f0-9]+)\r?$", log)
        verify(len(data) == int(positive), "Unexpected data export")
        for name, _ in ZERO_PARTS:
            verify(markers.count(("W890_IA32_ZERO_" + name).encode()) == int(positive),
                   "Missing or unexpected initial zero segment " + name)
        if positive:
            data = bytes.fromhex(data[0].decode())
            verify(len(data) == 0x390 and sha(data) == INITIAL_HOB_SHA, "Unexpected IA32 initial data")
            # The reader encodes three observed all-zero segments without exporting PI padding.
            handoff = data + b"".join(bytes(n) for _, n in ZERO_PARTS)
        runs.append({"stock_producer_offered": positive, "code_sha256": sha(code.read_bytes()),
                     "original_peim_named_in_dispatch_log": PRODUCER.encode() in log.lower(),
                     "markers": [m.decode() for m in markers]})
    return runs, handoff


def selected_volume(volume, rows, selected):
    result = bytearray(volume[:72])
    offset = 72
    for i, row in enumerate(rows):
        size = size24(volume, offset + 20)
        data = volume[offset:offset + size]
        verify(size >= 24 and sha(data) == row["ffs_sha256"], "Factory FFS slice changed")
        if i in selected:
            result.extend(data)
            result.extend(b"\xff" * (-len(result) % 8))
        offset = (offset + size + 7) & ~7
    return bytes(result).ljust(len(volume), b"\xff")


def sample_pcd(vm, full_log, stock_log):
    """Publish only known module-relative addresses from the stopped guest."""
    region = ovmf_pcd_range(full_log)
    if not region:
        return None
    vm.qmp("stop")
    try:
        regs = vm.qmp("human-monitor-command", {"command-line": "info registers"})
        pc = int(re.search(r"\bRIP=([0-9a-f]+)", regs, re.I)[1], 16)
        sp = int(re.search(r"\bRSP=([0-9a-f]+)", regs, re.I)[1], 16)
        stack = vm.qmp("human-monitor-command", {"command-line": "x /160gx " + hex(sp)})
    finally:
        vm.qmp("cont")
    words = {int(x, 16) for x in re.findall(r"\s0x([0-9a-f]{16})", stack, re.I)}
    callers = {"56d60ee4-5ccf-485c-bbbb-fedae2b24146": (0x1d43,0x144e),
               "b1da0adf-4f77-4070-a88e-bffe1c60529a": (0x7653,0x69a6)}
    matches = []
    for guid, rvas in callers.items():
        section = re.search(r"(?ims)^Loading driver " + guid +
                            r"\r?$(?:(?!^Loading driver [\da-f]{8}-).)*?^Loading driver at 0x([\da-f]+)", stock_log)
        if section:
            base = int(section[1], 16)
            matches.append({"image": guid, "verified_return_rvas": [hex(x) for x in rvas if base + x in words]})
    return {"pc_in_ovmf_pcd_rva": hex(pc - region[0]) if region[0] <= pc < sum(region) else None,
            "factory_return_addresses_on_stack": matches}


def dxe_run(args, code, handoff, volume, rows, selected, name):
    study = args.work / name
    app = build_probe(args.zig, study, selected_volume(volume, rows, selected), True)
    with tempfile.TemporaryDirectory(dir=study) as run:
        run = Path(run)
        variables = run / "vars.fd"
        shutil.copyfile(args.vars_template, variables)
        guest = VirtualConsole(args.qemu, code, variables, app, run / "guest")
        if handoff:
            guest.command.extend(["-fw_cfg", "name=opt/org.skywalkeramd/w890-initial-hob,file=" +
                                  option_path(handoff)])
        with guest:
            guest.wait("W890_NATIVE_OBSERVER_READY", 50)
            guest.wait_any("W890_VOLUME_ACCEPTED", "W890_BROWSER_ABORTED", timeout=40)
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                log = guest.debug.read_bytes()
                after = log.partition(b"W890_VOLUME_ACCEPTED")[2]
                if b"W890_VOLUME_DONE" in after or b"\nASSERT " in after or b"Exception Type" in after:
                    break
                time.sleep(0.1)
            log = guest.debug.read_bytes()
            text = log.decode("latin1")
            after = text.partition("W890_VOLUME_ACCEPTED")[2]
            stopped = sample_pcd(guest, text, after) if "\nASSERT " in after else None
            if args.keep_logs:
                (study / "debug.local.log").write_bytes(log)
    seen = []
    current = None
    common_publisher = None
    targets = {rows[i]["guid"] for i in selected}
    for line in after.splitlines():
        load = re.fullmatch(r"Loading driver ([\da-fA-F-]{36})", line)
        if load:
            guid = load[1].lower()
            current = {"guid": guid, "entry_point_reported": False, "returned_error": None} if guid in targets else None
            if current:
                seen.append(current)
        elif current is not None:
            if re.match(r"Loading driver at 0x[\da-fA-F]+ EntryPoint=0x", line):
                current["entry_point_reported"] = True
            if line.startswith("InstallProtocolInterface: 76C8DFCE-9908-4FC2-982F-6C0302DC2F6C "):
                common_publisher = current["guid"]
            error = re.fullmatch(r"Error: Image at [\da-fA-F]+ start failed: ([A-Za-z ]+)", line)
            if error:
                current["returned_error"] = error[1]
    markers = re.findall(r"(?m)^W890_(?:NATIVE_|HANDOFF_|VOLUME_|DISPATCH_|AFTER_|BEFORE_)?[A-Z0-9_]+(?=\r?$)", text)
    markers = [m for m in markers if not m.startswith("W890_BROWSER_")]
    locates = [m for m in markers if m in ("W890_PRESENT","W890_ABSENT","W890_QUERY_ERROR")]
    finished = "W890_VOLUME_DONE" in markers
    verify(("W890_HANDOFF_REPLAYED" in markers) == bool(handoff), "Incorrect PEI hand-off control")
    verify("W890_VOLUME_ACCEPTED" in markers and "W890_NATIVE_OBSERVER_READY" in markers,
           "The guest failed to offer this case to the PI dispatcher")
    if finished:
        verify(len(locates) == 4, "Missing before/after LocateProtocol")
    assertion = re.search(r"(?m)^ASSERT [^\r\n]*[/\\]([^/\\\s]+\.c)\((\d+)\):\s*([^\r\n]+)", after)
    exc = re.search(r"X64 Exception Type\s*-\s*([\da-fA-F]+)", after)
    return {"name": name, "offered": [rows[i]["guid"] for i in sorted(selected)],
            "stock_volume_sha256": sha(selected_volume(volume, rows, selected)),
            "guest_app_sha256": sha(app.read_bytes()), "driver_loader": seen, "events": markers,
            "dispatch_returned": finished, "post_dispatch_locate": locates[-2:] if finished else None,
            "protocol_notifications": [m for m in markers if m.endswith("_LOCATED")],
            "setup_depex_snapshots": [m.split("_")[-1] for m in markers if m.startswith("W890_NATIVE_DEPEX_")],
            "setup_formset_registered_during_observation": "W890_NATIVE_HII_FORMSET_ADDED" in markers,
            "observed_76c8dfce_installer": common_publisher, "cpu_sample": stopped,
            "assertion": {"file": assertion[1], "line": int(assertion[2]),
                          "expression": assertion[3]} if assertion else None,
            "exception_type": exc[1] if exc else None, "dispatch_observation_limit_seconds": 25}


def chain(args):
    cap = stock_cap(args.firmware)
    verify(sha(args.code.read_bytes()) == X64_CODE and sha(args.vars_template.read_bytes()) == VARS,
           "Unexpected OVMF x64 CODE or blank VARS")
    guids, expression = dependencies(cap)
    published = json.loads((BOARD / "results/native-dispatch.json").read_bytes())
    verify([str(g) for g in guids] == [d["guid"] for d in published["protocols"]] and
           expression == published["depex_sha256"], "Observer dependency order differs from factory Setup")
    images = build_all(args.zig, args.work / "build")
    reader, transfer, listener = images
    ia32, data = ia32_runs(args, cap, reader)
    handoff = args.work / "initial-public-hobs.bin"
    handoff.write_bytes(data)
    code = args.work / "with-observers-x64.fd"
    code.write_bytes(extend_ovmf(args.code.read_bytes(), ia32=False,
        pei_files=[probe_ffs(transfer.read_bytes(), pei=True)], dxe_files=[probe_ffs(listener.read_bytes(), pei=False)]))
    volume, rows = make_volume(cap, True)
    small, small_rows = make_volume(cap, False)
    cases = [
        (None, small, small_rows, {0,1}, "no-board-hobs"),
        (handoff, small, small_rows, {0}, "stock-data-dxe"),
        (handoff, small, small_rows, {0,1}, "both-stock-providers"),
        (handoff, volume, rows, {0,1,2,4}, "with-stock-setup"),
        (handoff, volume, rows, set(range(5)), "with-stock-browser")]
    results = []
    for case in cases:
        results.append(dxe_run(args, code, *case))
        save(args.work / "latest-cases.json", results)
    return {"evidence": "QEMU TCG, original IA32 PEIM and original X64 DXE files in separate guests",
            "base_commit": "22d8cb853620367259d5acf8d5f91cfc5b15415b", "model": METADATA["model"],
            "version": METADATA["version"], "stock_cap_sha256": sha(cap),
            "qemu_version": subprocess.check_output([args.qemu, "--version"], text=True).splitlines()[0],
            "ovmf_sha256": {"ia32": IA32_CODE, "x64": X64_CODE, "blank_vars": VARS, "x64_fixture": sha(code.read_bytes())},
            "own_diagnostic_images": {f.name: {"sha256": sha(f.read_bytes()), "bytes": f.stat().st_size} for f in images},
            "ia32": ia32, "transferred_significant_bytes": len(data), "transfer_sha256": sha(data),
            "stock_ffs": rows, "depex_guid_order": [str(x) for x in guids], "dxe": results,
            "tested_with_physical_hardware": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("stop","browser","chain"), nargs="?", default="stop")
    for key in ("firmware","zig","qemu-dir","code","code-ia32","vars-template","work","report"):
        parser.add_argument("--" + key, type=Path)
    parser.add_argument("--keep-logs", action="store_true", help="keep raw DXE debug logs inside the local work directory")
    args = resolve(parser.parse_args(), parser)
    verify(sha(args.code.read_bytes()) == X64_CODE and sha(args.vars_template.read_bytes()) == VARS,
           "Unrecognized OVMF code or VARS")
    result = {"stop": observe_stop, "browser": observe, "chain": chain}[args.mode](args)
    path = args.report or args.work / (args.mode + "-result.json")
    save(path, result)
    print(path)
    if args.mode == "browser":
        verify(all(result["observed_conditions"].values()), "The recorded browser control or stop changed")
    elif args.mode == "stop":
        case = result["run"]
        verify(case["emulated_pci_and_io"].get("pcd_token_20_size") == 4 and
               case["ovmf_pcd_assertion"] and case["ovmf_pcd_assertion"]["line"] == 413 and
               any(set(s["verified_call_return_rvas_found_on_stack"]) >= {"0x69a6", "0x7653"} and
                   s["pc_in_ovmf_pcd_rva"] for s in case["samples"]),
               "The original AMITSE stop changed; see the new report")
    else:
        negative, data_only, *blocked = result["dxe"]
        verify(negative["post_dispatch_locate"] == ["W890_ABSENT", "W890_ABSENT"] and
               negative["driver_loader"][0]["returned_error"] == "Not Found", "Missing original negative control")
        verify(data_only["post_dispatch_locate"] == ["W890_PRESENT", "W890_ABSENT"] and
               data_only["setup_depex_snapshots"] == ["110111111"], "Data-provider positive control changed")
        for case in blocked:
            sample = case["cpu_sample"] or {}
            verify(case["assertion"] and case["assertion"]["line"] == 413 and
                   sample.get("pc_in_ovmf_pcd_rva") and
                   any(len(s["verified_return_rvas"]) == 2 for s in sample["factory_return_addresses_on_stack"]) and
                   not case["dispatch_returned"] and not case["setup_formset_registered_during_observation"],
                   "The factory startup observation changed: " + case["name"])


if __name__ == "__main__":
    main()

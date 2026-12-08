"""Use independent cold boots, filtered TCG execution records and read-only physical RAM snapshots."""
import argparse
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

from inspect_readback import audit_images, parse_list, require, sha, stock_files


HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import run as experiment


# Stock 0603 PE32 RVAs. These are instruction addresses, independent of HOB size or content.
PATH = ((0x359, "PEIM entry"), (0x733, "producer entry"), (0x748, "target lookup missed"),
        (0x8ac, "CreateHob returned"), (0x8b8, "CreateHob success path"),
        (0x75c, "target payload initialization"))
FFS = "c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f"
NEEDED = "01f34d25-4de2-23ad-3ff3-36353ff323f1"
READY = "4dde9cda-8293-4f96-8218-63ea375ad18e"


def observed_load(log):
    """Bind the entry to this PEIM's own loader interval, independently of its address."""
    starts = list(re.finditer(r"^Loading PEIM (?:FILE_GUID: )?([0-9a-f-]{36})\s*$", log, re.I | re.M))
    hit = [i for i, row in enumerate(starts) if row[1].lower() == FFS]
    installed = r"^Install PPI:\s*{}\s*$"
    ready = list(re.finditer(installed.format(READY), log, re.I | re.M))
    if not hit:
        require(not ready, "Producer READY marker present without matching PEIM")
        return None
    require(len(hit) == len(ready) == 1 and hit[0] + 1 < len(starts), "Unexpected PEI scheduling sequence")
    start = starts[hit[0]]
    following = starts[hit[0] + 1].start()
    entry = re.search(r"^Loading PEIM at 0x([0-9a-f]+) EntryPoint=0x([0-9a-f]+)",
                      log[start.end():following], re.I | re.M)
    require(entry and re.search(installed.format(NEEDED), log[:start.start()], re.I | re.M) and
            start.end() + entry.end() < ready[0].start() < following,
            "Missing original dependency, original entry, ready PPI or subsequent PEIM")
    base, address = (int(v, 16) for v in entry.groups())
    require(address - base == PATH[0][0], "Load record disagrees with original 0603 entry RVA")
    return base


def host_list(read_physical, address, limit):
    """Locate the PI end marker without using the guest's reported count or used length."""
    require(0 <= address < 2**32 and address % 8 == 0 and 64 <= limit <= 2**32 - address,
            "Invalid reported memory-map interval")
    buffer = bytearray()

    def through(end):
        require(end <= min(limit, 32 * 1024**2), "HOB walk exceeded the mapped observation window")
        while len(buffer) < end:
            n = min(4096, limit - len(buffer))
            frame = read_physical(address + len(buffer), n)
            require(len(frame) == n, "Physical memory read returned an incomplete page")
            buffer.extend(frame)

    pos = 0
    while True:
        through(pos + 8)
        kind, size = struct.unpack_from("<HH", buffer, pos)
        require(size >= 8 and size % 8 == 0, "Invalid PI record size in stopped guest RAM")
        pos += size
        through(pos)
        if kind == 0xffff:
            return parse_list(buffer[:pos])


def tcg_path(trace, base, positive):
    """Decode only the guest PC column, discarding host TB pointers and unrelated records."""
    regs = {base + off: off for off, _ in PATH}
    selected = []
    with trace.open(encoding="ascii", errors="replace") as source:
        for line in source:
            pc = re.search(r"^Trace\s+\d+:.*?\[[0-9a-f]+/([0-9a-f]+)/", line, re.I)
            if pc and (at := int(pc[1], 16)) in regs:
                selected.append(regs[at])
    if not positive:
        require(not selected, "Control executed a monitored guest address")
        return [], 0
    wanted = [off for off, _ in PATH]
    require(selected.count(wanted[0]) == selected.count(wanted[1]) == 1 and selected[0] == wanted[0],
            "Original entry and target producer entry must each execute once")
    at = selected.index(wanted[1])
    require(selected[at:] == wanted[1:], "Observed target execution did not follow the original creation path")
    earlier = selected[1:at]
    require(earlier == [0x8ac, 0x8b8] * (len(earlier) // 2), "Unexpected monitored code before target path")
    return [hex(off) for off in selected[:1] + selected[at:]], len(earlier) // 2


def boot(args, code, reader, root, env, traced_base=None):
    root.mkdir()
    media = root / "media"
    dest = media / "EFI/BOOT/BOOTIA32.EFI"
    dest.parent.mkdir(parents=True)
    shutil.copyfile(reader, dest)
    variables = root / "blank.fd"
    shutil.copyfile(args.ovmf_dir / "edk2-i386-vars.fd", variables)
    require(sha(variables.read_bytes()) == experiment.VARS, "The new VARS is not the pinned blank template")
    debug, trace = root / "debug.log", root / "tcg.log"
    cmd = experiment.qemu_args(args.qemu, args.ovmf_dir, code, variables, media, debug, root / "serial.log")
    require("-fw_cfg" not in cmd and "-loadvm" not in cmd and cmd[cmd.index("-nic") + 1] == "none",
            "Unexpected external input, networking or prior VM state")
    config = {k: cmd[cmd.index(k) + 1] for k in ("-machine", "-cpu", "-m", "-smp", "-nic", "-display")}
    config["devices"] = [v for i, v in enumerate(cmd) if i > 0 and cmd[i - 1] == "-device"]
    if traced_base is not None:
        points = [hex(traced_base + off) for off, _ in PATH]
        cmd.extend(["-d", "exec,nochain", "-dfilter", ",".join(p + ".." + p for p in points), "-D", str(trace)])
    with (root / "stderr.log").open("wb") as err, subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=err, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as vm:
        try:
            end = time.monotonic() + args.timeout
            complete = rb"(?m)^SE32 DONE 00000000\r?$"
            while not (debug.is_file() and re.search(complete, debug.read_bytes())):
                require(vm.poll() is None, "QEMU terminated before successful measurement")
                if time.monotonic() > end:
                    raise TimeoutError("Timed out awaiting the IA32 reader")
                time.sleep(.08)
            experiment.monitor(vm, "qmp_capabilities")
            experiment.monitor(vm, "stop")
            require(experiment.monitor(vm, "query-status")["status"] == "paused", "QEMU did not pause")
            log = debug.read_text(encoding="ascii", errors="replace")
            base = observed_load(log)
            locations = re.findall(r"^SE32 LIST ([0-9a-f]{8}) ([0-9a-f]{8})$", log, re.M)
            require(len(locations) == 1, "Expected one HOB configuration table")
            addr, bound = map(lambda n: int(n, 16), locations[0])
            page = root / "qmp-page.bin"

            def read_physical(physical, size):
                experiment.monitor(vm, "pmemsave", {"val": physical, "size": size, "filename": str(page)})
                return page.read_bytes()

            count, extent, hits = host_list(read_physical, addr, bound)
            page.unlink()
            ends = re.findall(r"^SE32 END (\w+) (\w+) (\w+)$", log, re.M)
            require(len(ends) == 1 and tuple(int(n, 16) for n in ends[0]) == (count, extent, len(hits)),
                    "Guest HOB extent or count disagrees with independent physical RAM walk")
            reports = re.findall(r"^SE32 MATCH (\w+) (\w+) (\w+) ([a-f0-9]{64})$", log, re.M)
            require(len(reports) == len(hits), "Guest and host disagree on target count")
            for j, (row, hit) in enumerate(zip(reports, hits)):
                require(tuple(int(x, 16) for x in row[:3]) == (j, hit["hob_length"], hit["after_guid_header_bytes"]) and
                        row[3] == hit["after_guid_header_sha256"], "Host and guest disagree on measured target")
            experiment.monitor(vm, "quit")
            vm.wait(timeout=10)
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=10)
    require(vm.returncode == 0, "QEMU failed to exit normally")
    ordered, earlier = (None, None) if traced_base is None else tcg_path(trace, traced_base, base is not None)
    return base, config, {"load_and_ready_ppi": base is not None, "traced_target_path_rvas": ordered,
                  "shared_create_returns_before_target_producer": earlier,
                  "records_through_end": count, "bytes_through_end": extent, "target_count": len(hits),
                  "targets": hits, "guest_measurements_agree_with_physical_ram": True}


def compare_main(result, filename):
    raw = filename.read_bytes()
    main = json.loads(raw)
    require(main["stock_cap_sha256"] == result["stock_cap_sha256"] and
            main["reader"]["sha256"] == result["reader_sha256"] and
            main["qemu_exe_sha256"] == result["qemu_sha256"] and
            main["source_ia32_code_sha256"] == result["base_and_control_sha256"],
            "Main experiment used different inputs")
    runs = main["runs"]
    require(sorted(r["name"] for r in runs) == ["control-1", "control-2", "stock-1", "stock-2"],
            "Expected two complete pairs in the main report")
    for r in runs:
        positive = r["condition"] == "stock"
        own = result["cold_boots"]["positive" if positive else "control"]
        chain = r["hob_list"]
        require(r["template_vars_sha256"] == result["blank_vars_sha256"] and r["code_sha256"] ==
                result["positive_code_sha256" if positive else "base_and_control_sha256"], "Different pflash")
        require(chain["qmp_readback_agrees"] and chain["through_end"] and
                (chain["hob_count"], chain["through_end_bytes"], len(chain["matches"])) ==
                (own["records_through_end"], own["bytes_through_end"], own["target_count"]),
                "Different physical HOB list measurements")
        for m, q in zip(chain["matches"], own["targets"]):
            require((m["pi_hob_length"], m["post_header_bytes"], m["post_header_sha256"]) ==
                    (q["hob_length"], q["after_guid_header_bytes"], q["after_guid_header_sha256"]),
                    "Different target HOB measurements")
    return {"sha256": sha(raw), "matched_cold_boots": len(runs)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path)
    for arg in ("qemu", "zig", "ovmf-dir", "work", "report"):
        parser.add_argument("--" + arg, required=True, type=lambda p: Path(p).resolve())
    parser.add_argument("--compare", type=Path, help="also verify both pairs in the main ia32-results.json")
    parser.add_argument("--timeout", type=int, default=90)
    args = parser.parse_args()
    args.work.mkdir(parents=True, exist_ok=True)
    cap = experiment.stock_pei.stock.read_cap(args.firmware)
    manifest = json.loads((HERE.parents[1] / "inputs-0603/pei/readback.json").read_bytes())
    files, originals = stock_files(cap, manifest)
    require(sha(cap) == manifest["cap_sha256"], "Unexpected source CAP")
    basepath = args.ovmf_dir / "edk2-i386-code.fd"
    basecode = basepath.read_bytes()
    require(sha(basecode) == experiment.IA32_CODE, "Unrecognized IA32 OVMF")
    with tempfile.TemporaryDirectory(prefix="fresh-", dir=args.work, ignore_cleanup_errors=True) as tmp:
        work = Path(tmp)
        env = experiment.environment(work)
        reader = experiment.build_reader(args.zig, work / "build", env)
        positive = work / "stock-pe32.fd"
        positive.write_bytes(experiment.make_code(basecode, files["PE32"]))
        audit_images(basecode, basepath.read_bytes(), positive.read_bytes(), files)
        calibrated, cfg, first = boot(args, positive, reader, work / "calibration", env)
        require(calibrated is not None and first["target_count"] == 1, "No unique target in calibration guest")
        empty, control_cfg, control = boot(args, basepath, reader, work / "control", env, calibrated)
        actual, stock_cfg, observed = boot(args, positive, reader, work / "stock", env, calibrated)
        require(cfg == control_cfg == stock_cfg and empty is None and control["target_count"] == 0 and actual == calibrated and
                observed["targets"] == first["targets"] and observed["records_through_end"] == first["records_through_end"],
                "Independent cold boots disagree")
        result = {"board": "ASUS Pro WS W890E-SAGE SE", "version": "0603", "stock_cap_sha256": sha(cap),
                  "producer_ffs_guid": FFS, "stock_images": originals, "base_and_control_sha256": sha(basecode),
                  "blank_vars_sha256": experiment.VARS, "positive_code_sha256": sha(positive.read_bytes()),
                  "reader_sha256": sha(reader.read_bytes()), "qemu_sha256": sha(args.qemu.read_bytes()),
                  "reader_source_sha256": sha((HERE.parent / "reader.c").read_bytes()), "qemu_options": cfg,
                  "include_only_original_platform_pe32_ffs": True,
                  "trace_rva_meanings": {hex(off): label for off, label in PATH},
                  "cold_boots": {"calibration": first, "control": control, "positive": observed}}
    if args.compare:
        result["main_comparison"] = compare_main(result, args.compare)
    args.report.write_bytes((json.dumps(result, indent=2) + "\n").encode("utf-8"))
    print("PASS: original FFS, blank VARS, normal PEI dispatch, ordered TCG execution, independent RAM walk")


if __name__ == "__main__":
    main()

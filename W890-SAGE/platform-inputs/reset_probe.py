"""Cold-boot the descriptor-defined Pro WS W890-SAGE 0603 BIOS region on Q35/TCG."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import threading
import time
from uuid import UUID


BOARD = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BOARD))
from verify_baseline import METADATA, digest, require, stock_cap


REGION_SHA = "749ec613464329ae56d77becbd9f5583fa5699f6b50f188db121f2b33ed69eed"
FFS2 = UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3")
FFS3 = UUID("5473c07a-3dcb-4dca-bd6f-1e9689e7349a")
# SEC file bodies and extended FV names from this board's pinned capsule.
SEC_FILES = {
    "1638673d-efe6-400b-951f-abac2cb31c60": ("53ab1acd-edb1-4e3a-a2c7-978d721d179d",
        "357f6eeb2fc506f1d91dcafa6f361751bb160849546d4155fb7a05ca0949786b"),
    "8ad52b63-f7ec-48c5-b2cd-45db4f14044b": ("c2f9ae46-3437-4fef-9cb1-9a568b282fee",
        "147fe9c2e775755f0c13e002dea1424c6456974aad0721ac49fb098a5e5b89f7"),
    "52f1afb6-78a6-448f-8274-f370549ac5d0": ("5b94e419-c795-414d-a0d4-b80a877be5fe",
        "befeab4930d470a6b6b725e09d04c39e6b4f964aedc986d125ced63ca3248bfa"),
    "61c0f511-a691-4f54-974f-b9a42172ce53": ("1ba0062e-c779-4582-8566-336ae8f78f09",
        "36e2dc53db164d534a97360a06441b3adc0bf86e02c32e297228c627a8c664f6"),
}
TOP_FILE = "1ba0062e-c779-4582-8566-336ae8f78f09"
# QEMU trace filters select original SEC blocks for logging. They do not alter guest execution.
TRACE_RANGES = "0xffe1cddd..0xffe1cde9,0xffe1ce07..0xffe1ce1a,0xffe1cead..0xffe1ced1"
STATIC_INPUTS = (0xffe1f1c4, 0xffe1f1b8, 0xffe1f1f0)


def size24(buf, offset):
    return int.from_bytes(buf[offset:offset + 3], "little")


def bios_region(cap):
    require(str(UUID(bytes_le=cap[:16])) == "4a3ca68b-7723-48fb-803d-578cc1fec44d",
            "Unexpected W890-SAGE capsule GUID")
    cap_header = struct.unpack_from("<I", cap, 16)[0]
    spi = cap[cap_header:]
    require(cap_header == 4096 and len(spi) == 64 * 1024 * 1024 and spi[16:20] == bytes.fromhex("5aa5f00f"),
            "Unexpected Intel descriptor or flash image length")
    flmap0 = struct.unpack_from("<I", spi, 0x14)[0]
    region_table = ((flmap0 >> 16) & 0xff) << 4
    require(0 < region_table <= 4096 - 8, "Region table is outside the flash descriptor")
    flreg1 = struct.unpack_from("<I", spi, region_table + 4)[0]
    start = (flreg1 & 0x7fff) << 12
    stop = (((flreg1 >> 16) & 0x7fff) + 1) << 12
    require(start < stop == len(spi), "BIOS region does not end at the top of the SPI image")
    rom = spi[start:stop]
    require(digest(rom) == REGION_SHA, "Wrong W890-SAGE 0603 BIOS region")
    return rom, {"capsule_header_bytes": cap_header, "spi_bytes": len(spi),
                 "flmap0": hex(flmap0), "region_table_spi_offset": hex(region_table),
                 "flreg1": hex(flreg1), "spi_start": hex(start), "spi_end_exclusive": hex(stop),
                 "bytes": len(rom), "sha256": digest(rom)}


def sec_directory(rom):
    result = []
    cursor = 0
    while (signature := rom.find(b"_FVH", cursor)) >= 0:
        cursor = signature + 4
        fv = signature - 40
        if fv < 0 or fv + 56 > len(rom) or UUID(bytes_le=rom[fv+16:fv+32]) not in (FFS2, FFS3):
            continue
        extent = struct.unpack_from("<Q", rom, fv + 32)[0]
        header, ext = struct.unpack_from("<H2xH", rom, fv + 48)
        if not (56 <= header <= extent <= len(rom) - fv and header % 2 == 0 and
                header <= ext <= extent-20 and rom[fv+55] == 2):
            continue
        name = str(UUID(bytes_le=rom[fv+ext:fv+ext+16]))
        if name not in SEC_FILES:
            continue
        require(sum(struct.unpack_from(f"<{header//2}H", rom, fv)) & 0xffff == 0, "Invalid FV checksum")
        f = fv + ((header + 7) & ~7)
        while f + 24 <= fv + extent and rom[f:f+24] != b"\xff"*24:
            h = rom[f:f+24]
            size = size24(h, 20)
            require(24 <= size <= fv + extent - f, "Invalid FFS extent")
            if h[18] == 3:  # EFI_FV_FILETYPE_SECURITY_CORE
                identity, expected_hash = SEC_FILES[name]
                require(str(UUID(bytes_le=h[:16])) == identity and digest(rom[f:f+size]) == expected_hash
                        and (sum(h) - h[17] - h[23]) % 256 == 0, "Unexpected SEC FFS identity")
                sections = []
                pos = f + 24
                while pos < f + size:
                    length, kind = size24(rom, pos), rom[pos+3]
                    require(4 <= length <= f+size-pos, "Invalid SEC section")
                    if kind in (0x10, 0x12):
                        require(rom[pos+4:pos+6] == (b"MZ" if kind == 0x10 else b"VZ"), "Bad SEC executable")
                    sections.append({"type": {0x10: "PE32", 0x12: "TE", 0x19: "RAW"}.get(kind, hex(kind)),
                                     "rom_start": pos+4, "end_exclusive": pos+length})
                    pos = (pos + length + 3) & ~3
                result.append({"fv_guid": name, "fv_rom_offset": hex(fv), "ffs_guid": identity,
                               "ffs_rom_offset": hex(f), "ffs_sha256": expected_hash, "sections": sections})
            f = (f + size + 7) & ~7
    require(len(result) == len(SEC_FILES) and {item["fv_guid"] for item in result} == SEC_FILES.keys(),
            "Unexpected original SEC directory")
    return result


def qmp(proc, name, arguments=None):
    proc.stdin.write(json.dumps({"execute": name, "arguments": arguments or {}}) + "\n")
    proc.stdin.flush()
    for line in proc.stdout:
        reply = json.loads(line)
        if "return" in reply:
            return reply["return"]
        if "error" in reply:
            raise RuntimeError(f"QMP {name}: {reply['error']}")
    raise RuntimeError("QEMU closed its monitor")


def hmp(proc, line):
    return qmp(proc, "human-monitor-command", {"command-line": line})


def sample(proc, rom, directory, label):
    regs = hmp(proc, "info registers")
    ip = int(re.search(r"\b(?:EIP|RIP)=([0-9a-f]+)", regs, re.I).group(1), 16)
    cs = int(re.search(r"\bCS\s*=[0-9a-f]+\s+([0-9a-f]+)", regs, re.I).group(1), 16)
    cr0 = int(re.search(r"\bCR0=([0-9a-f]+)", regs, re.I).group(1), 16)
    flags = int(re.search(r"\b(?:EFL|RFL)=([0-9a-f]+)", regs, re.I).group(1), 16)
    linear = cs + ip
    base = (1 << 32) - len(rom)
    offset = linear - base
    result = {"phase": label, "linear_pc": hex(linear), "paging": bool(cr0 & (1<<31)),
              "interrupt_flag": bool(flags & (1<<9)), "matches_stock_bytes": False}
    if result["paging"] or not (0 <= offset <= len(rom) - 8):
        return result
    raw = hmp(proc, f"xp /8bx {hex(linear)}")
    guest = bytes(int(x, 16) for x in re.findall(r"\b0x([0-9a-f]{2})\b", raw, re.I))
    require(len(guest) == 8 and guest == rom[offset:offset+8], "Guest instruction bytes differ from the ROM")
    result.update(matches_stock_bytes=True, rom_offset=hex(offset),
                  direct_self_branch=guest[:2] == b"\xeb\xfe")
    for file in directory:
        for section in file["sections"]:
            if section["rom_start"] <= offset < section["end_exclusive"]:
                result.update(stock_ffs_guid=file["ffs_guid"], stock_section=section["type"],
                              section_offset=hex(offset-section["rom_start"]))
                return result
    return result


def frame_hash(proc, directory, name):
    frame = directory / (name + ".ppm")
    qmp(proc, "screendump", {"filename": str(frame)})
    return digest(frame.read_bytes())


def rom_windows(mtree, base):
    # The default Q35 machine overlays APIC/HPET and chipset MMIO windows on
    # parts of a 48 MiB ROM. Validate and report each top-of-address-space
    # read-only alias with its real offset into pc.bios.
    pattern = (r"(?im)^\s*([0-9a-f]+)-([0-9a-f]+)\s+\(prio [^\n()]*, (rom|ram)\):"
               r"\s*pc\.bios(?: @([0-9a-f]+))?\s*$")
    rows = set()
    for lo, hi, kind, source in re.findall(pattern, mtree):
        start, end = int(lo, 16), int(hi, 16)
        if start < base or end > 0xffffffff:
            continue
        require(kind == "rom" and int(source or "0",16) == start-base, "Unexpected BIOS mapping")
        rows.add((start, end))
    windows = sorted(rows)
    require(windows and windows[0][0] == base and windows[-1][1] == 0xffffffff,
            "No matching read-only BIOS base and reset-vector windows")
    return [{"physical_start": hex(start), "physical_end_inclusive": hex(end),
             "rom_offset": hex(start-base)} for start, end in windows]


def read_word(proc, address):
    output = hmp(proc, f"xp /1wx {address:#x}")
    value = re.search(r":\s*0x([0-9a-f]{8})\b", output, re.I)
    require(value, "Missing QMP physical word")
    return int(value.group(1), 16)


def live_inputs(proc, rom, mapping):
    base = (1 << 32) - len(rom)
    regs = hmp(proc, "info registers")
    segments = {seg: int(start, 16) for seg, start in re.findall(
        r"\b(ES|DS)\s*=[0-9a-f]+\s+([0-9a-f]+)", regs, re.I)}
    require(segments == {"ES": 0, "DS": 0}, "Guest no longer uses flat segments for the memory comparison")
    values = []
    for source in STATIC_INPUTS:
        value = struct.unpack_from("<I", rom, source-base)[0]
        require(read_word(proc, source) == value, "Guest SEC input differs from original ROM")
        values.append(value)
    address, length, pattern = values
    mapped = [view for view in mapping if int(view["physical_start"], 16) <= address and
              address + length - 1 <= int(view["physical_end_inclusive"], 16)]
    cpu = qmp(proc, "query-cpus-fast")[0]
    properties = {}
    for kind, path in (("machine", "/machine"), ("cpu", cpu["qom-path"])):
        names = [item["name"] for item in qmp(proc, "qom-list", {"path": path})]
        properties[kind] = {"qom_property_count": len(names), "cache_or_evict_names": sorted(
            name for name in names if "cache" in name.lower() or "evict" in name.lower())}
    return {"base": hex(address), "bytes": length, "fill_word": hex(pattern),
            "expected_verify_word": hex(pattern ^ 0xffffffff), "qmp_first_word": hex(read_word(proc, address)),
            "entire_range_in_readonly_pc_bios": len(mapped) == 1, "store_and_compare_segment_bases_zero": True,
            "standard_model_properties": properties}


def trace_readback(path, rom, inputs):
    log = path.read_text(encoding="ascii", errors="strict")
    base = (1 << 32) - len(rom)
    ops = {}
    for pc, raw in re.findall(r"(?im)^0x([0-9a-f]+):\s+((?:[0-9a-f]{2}[ \t]+)+)", log):
        pc, op = int(pc, 16), bytes.fromhex(raw)
        require(pc >= base and op == rom[pc-base:pc-base+len(op)], "TCG trace differs from pinned SEC code")
        ops[pc] = op
    regs = {}
    for snapshot in re.finditer(r"(?m)^EAX=[^\n]+\nESI=[^\n]+\nEIP=[^\n]+", log):
        fields = {key: int(value, 16) for key, value in re.findall(
            r"\b(EAX|ECX|EDX|EDI|EIP|EFL)=([0-9a-fA-F]+)", snapshot[0])}
        regs[fields["EIP"]] = fields
    # Establish the data sources for STOSD/CMP and the test/branch/error code in the executed blocks.
    for pc, opcode, source in zip((0xffe1ceae, 0xffe1ceb4, 0xffe1cebd),
                                  (b"\x8b\x3d", b"\x8b\x0d", b"\xa1"), STATIC_INPUTS):
        require(ops.get(pc) == opcode + struct.pack("<I", source), "Unexpected temporary memory source")
    for pc, opcode in {0xffe1cde2: "0f32", 0xffe1cde7: "0f30", 0xffe1ce0c: "0f32", 0xffe1ce18: "0f30",
                       0xffe1cec2: "f7d0", 0xffe1cec4: "ab", 0xffe1cec5: "3b47fc", 0xffe1cec8: "7504",
                       0xffe1cece: "b0d1", 0xffe1ced0: "e680"}.items():
        require(ops.get(pc) == bytes.fromhex(opcode), "Expected SEC instruction missing from TCG trace")
    first_write, readback, second_write = (regs[pc] for pc in (0xffe1cde9, 0xffe1ce15, 0xffe1ce1a))
    require(all(reg["ECX"] == 0x2e0 and reg["EDX"] == 0 for reg in (first_write, readback, second_write)),
            "Unexpected MSR index or high word in TCG trace")
    failed = regs[0xffe1cece]
    address = int(inputs["base"], 16)
    require(failed["EDI"] == address + 4 and failed["EAX"] == int(inputs["expected_verify_word"], 16)
            and failed["EFL"] & (1 << 6) == 0, "SEC failed a different comparison")
    inputs.update({"tcg_instructions_checked_against_stock": len(ops), "msr_index": "0x2e0",
                   "first_msr_write": hex(first_write["EAX"]), "next_msr_read": hex(readback["EAX"]),
                   "second_msr_write": hex(second_write["EAX"]), "first_store_comparison_failed": True,
                   "observed_failure_word_address": hex(failed["EDI"] - 4), "post_port": "0x80", "post_code": "0xd1"})
    return inputs


def boot(qemu, folder, env, rom_file, rom, owners):
    command = [qemu, "-L", qemu.parent / "share", "-machine", "q35,accel=tcg",
               "-cpu", "max,vendor=GenuineIntel", "-m", "512", "-smp", "1",
               "-bios", rom_file, "-no-user-config", "-nic", "none", "-serial", "none",
               "-parallel", "none", "-display", "none", "-monitor", "none", "-qmp", "stdio",
               "-no-reboot", "-no-shutdown", "-S", "-d", "in_asm,cpu", "-dfilter", TRACE_RANGES,
               "-D", folder / "tcg.log"]
    folder.mkdir()
    with (folder / "stderr.log").open("wb") as stderr, subprocess.Popen(
            command, env=env, cwd=folder, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=stderr,
            text=True, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)) as proc:
        guard = threading.Timer(50, proc.kill)
        guard.start()
        try:
            hello = proc.stdout.readline()
            if not hello:
                raise RuntimeError("QEMU startup failed: " + (folder / "stderr.log").read_text(errors="replace")[:250])
            version = json.loads(hello)["QMP"]["version"]["qemu"]
            qmp(proc, "qmp_capabilities")
            base = (1 << 32) - len(rom)
            mapping = rom_windows(hmp(proc, "info mtree -f"), base)
            rows = [sample(proc, rom, owners, "cpu_reset")]
            require(rows[0]["linear_pc"] == "0xfffffff0" and rows[0].get("stock_ffs_guid") == TOP_FILE,
                    "Reset vector did not belong to this board's top FFS")
            initial_frame = frame_hash(proc, folder, "reset")
            for index, seconds in enumerate((0.25, 0.75, 2.0, 4.0), 1):
                qmp(proc, "cont")
                time.sleep(seconds)
                state = qmp(proc, "query-status")
                if state["running"]:
                    qmp(proc, "stop")
                row = sample(proc, rom, owners, f"run_{index}")
                row.update(resume_seconds=seconds, before_sampling=state["status"])
                rows.append(row)
                if not state["running"]:
                    break
            last_frame = frame_hash(proc, folder, "last")
            inputs = live_inputs(proc, rom, mapping) if rows[-1]["linear_pc"] == "0xffe1ced2" else None
            qmp(proc, "quit")
            require(proc.wait(timeout=5) == 0, "QEMU exit status")
        finally:
            guard.cancel()
            if proc.poll() is None:
                proc.kill()
    active = rows[1:]
    loop = (len(active) == 4 and len({r["linear_pc"] for r in active}) == 1 and
            all(r["before_sampling"] == "running" and r.get("stock_section") == "TE" and
                r.get("direct_self_branch") for r in active))
    return {"qemu": version, "readonly_rom_windows": mapping, "samples": rows,
            "sec_temporary_memory": trace_readback(folder / "tcg.log", rom, inputs) if inputs else None,
            "initial_frame_sha256": initial_frame, "final_frame_sha256": last_frame,
            "same_frame": initial_frame == last_frame, "stationary_stock_sec_loop": loop}


def probe(firmware, qemu, work):
    qemu, work = qemu.resolve(strict=True), work.resolve()
    cap = stock_cap(firmware)
    rom, region = bios_region(cap)
    directory = sec_directory(rom)
    work.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work, prefix="stock-reset-") as temporary:
        folder = Path(temporary)
        tmp = folder / "tmp"
        tmp.mkdir()
        env = os.environ.copy()
        env.update({k: str(tmp) for k in ("TMP", "TEMP", "TMPDIR")})
        env.update({k: str(folder / v) for k,v in {
            "CARGO_HOME":"cargo-home", "CARGO_TARGET_DIR":"cargo-target", "GOCACHE":"go-build",
            "GOMODCACHE":"go-mod", "GARBLE_CACHE":"garble-cache", "UV_CACHE_DIR":"uv-cache",
            "PIP_CACHE_DIR":"pip-cache", "npm_config_cache":"npm-cache"}.items()})
        image = folder / "original-bios-region.rom"
        image.write_bytes(rom)
        runs = [boot(qemu, folder / f"cold-{n}", env, image, rom, directory) for n in (1, 2)]
        require(digest(image.read_bytes()) == REGION_SHA, "Host ROM changed")
    stopped = (all(run["stationary_stock_sec_loop"] for run in runs) and
               runs[0]["samples"][-1]["linear_pc"] == runs[1]["samples"][-1]["linear_pc"])
    failed_in_rom = stopped and all(run["sec_temporary_memory"] and
        run["sec_temporary_memory"]["entire_range_in_readonly_pc_bios"] and
        run["sec_temporary_memory"]["qmp_first_word"] != run["sec_temporary_memory"]["expected_verify_word"]
        for run in runs)
    with qemu.open("rb") as exe:
        exe_hash = hashlib.file_digest(exe, "sha256").hexdigest()
    return {"model": METADATA["model"], "version": METADATA["version"], "cap_sha256": digest(cap),
            "bios_region": region, "stock_sec_files": directory, "machine": "q35,accel=tcg",
            "cpu": "max,vendor=GenuineIntel", "vcpus": 1, "memory_mib": 512, "qemu_sha256": exe_hash,
            "readonly_rom": True, "ovmf_used": False, "guest_disks": 0, "cold_boots": runs,
            "outcome": "BLOCKED_IN_STOCK_SEC" if stopped else "DIFFERENT_PATH_REQUIRES_INSPECTION",
            "proximate_cause": "SEC_TEMPORARY_MEMORY_READBACK_FAILED_IN_READONLY_ROM_WINDOW" if failed_in_rom else None,
            "ordinary_q35_option_restoring_this_temporary_memory_verified": False,
            "pcd_entry_observed": False if stopped else None, "native_setup_observed": False if stopped else None,
            "physical_hardware": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--firmware", type=Path, required=True, help="Original W890-SAGE 0603 ZIP or CAP")
    parser.add_argument("--qemu", type=Path, required=True, help="QEMU x86-64 executable")
    parser.add_argument("--work", type=Path, required=True, help="Project-local temporary directory")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    result = probe(args.firmware, args.qemu, args.work)
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_bytes((json.dumps(result, indent=2) + "\n").encode())
    print(result["outcome"])


if __name__ == "__main__":
    main()

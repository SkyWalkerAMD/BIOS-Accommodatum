"""Compare the factory AMITSE startup with the Q35 ACPI timer at its two guest mappings."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from uuid import UUID


HERE = Path(__file__).resolve().parent
BOARD = HERE.parents[1]
sys.path[:0] = [str(BOARD), str(BOARD / "native"), str(BOARD / "qa"), str(BOARD / "platform")]
from build import link_app, sha
from check_stock_services import make_volume
from qemu_console import VirtualConsole
from verify_baseline import METADATA, require, stock_cap
from verify_native import BROWSER, BROWSER_SHA, Image, artifacts, expand_guided


PCD_PROTOCOL = "11b34006-d85b-4d0a-a290-d5a571310ef7"
PCD_PEI_FILE = UUID("9b3ada4f-ae56-4c24-8dea-f03b7558ae50")
PCD_DATABASE = UUID("3c7d193c-682c-4c14-a68f-552dea4f437e")


def startup_path(pe):
    image = Image(pe)
    header = struct.unpack_from("<I", pe, 60)[0] + 24
    entry = struct.unpack_from("<I", pe, header + 16)[0]
    require(entry == 0x6480 and image.relative(0x6490, "e8") == 0x64bc and
            image.relative(0x649b, "e8") == 0x7848, "Unexpected stock entry sequence")
    hob = image.relative(0x65d8, "488d0d")
    require(str(UUID(bytes_le=image.read(hob, 16))) == "3fca54f6-e1a2-4b20-be76-926b4b48bfaa",
            "Stock timer selection HOB changed")
    for address, instruction in ((0x65f1, "e85ab1ffff"), (0x65fa, "41bf08050000"),
                                 (0x6606, "ed"), (0x6618, "ed"), (0x662a, "ebe8"),
                                 (0x1660, "f390c3"), (0x1750, "fac3")):
        image.instruction(address, instruction)
    require(image.relative(0x6625, "e8") == 0x1660, "Unexpected delay body")
    require(image.relative(0x69a1, "e8") == 0x7630 and image.relative(0x7644, "e8") == 0x5a470,
            "Stock early PCD call path changed")
    require(str(UUID(bytes_le=image.read(image.relative(0x5a490, "488d0d"), 16))) == PCD_PROTOCOL,
            "Stock PCD protocol selection changed")
    image.instruction(0x7649, "bf200000008bcfff5020")
    return {"stock_pe_sha256": BROWSER_SHA, "entry_rva": hex(entry),
            "early_initializer_rva": "0x64bc", "later_driver_initializer_rva": "0x7848",
            "fallback_timer_port": "0x0508",
            "fallback_if_missing_guid_hob": str(UUID(bytes_le=image.read(hob, 16))),
            "later_early_initializer_call": {"protocol": PCD_PROTOCOL,
                "method": "Get64", "local_token": "0x20", "requested_bytes": 8,
                "caller_return_sites": ["0x7653", "0x69a6"], "uses_dynamic_ex_lookup": False},
            "image_size": struct.unpack_from("<I", pe, header + 56)[0]}


def pcd_databases(stock):
    records = []
    for position in (0x3b0e310, 0x3ed6ef8):
        hdr = stock[position:position + 24]
        require(UUID(bytes_le=hdr[:16]) == PCD_PEI_FILE and hdr[18] == 6 and
                (sum(hdr) - hdr[17] - hdr[23]) % 256 == 0, "Unexpected PcdPeim FFS")
        file_size = int.from_bytes(hdr[20:23], "little")
        ffs = stock[position:position + file_size]
        size = int.from_bytes(ffs[24:27], "little")
        require(ffs[27] == 0x19 and 4 <= size <= file_size - 24, "Missing PCD raw database")
        db = ffs[28:24 + size]
        require(UUID(bytes_le=db[:16]) == PCD_DATABASE and struct.unpack_from("<I", db, 16)[0] == 7,
                "Unrecognized stock PCD v7 database")
        length = struct.unpack_from("<I", db, 20)[0]
        tokens, ex_table, names = struct.unpack_from("<III", db, 40)
        count, ex_count, guid_count = struct.unpack_from("<HHH", db, 68)
        require(0x20 <= count and max(tokens + count*4, ex_table + ex_count*8,
                names + guid_count*16) <= length <= len(db), "Invalid PCD tables")
        token = struct.unpack_from("<I", db, tokens + (0x20-1)*4)[0]
        mappings = []
        for i in range(ex_count):
            ex_id, local, namespace = struct.unpack_from("<IHH", db, ex_table + i*8)
            require(namespace < guid_count, "Invalid DynamicEx namespace")
            if local == 0x20:
                start = names + namespace*16
                mappings.append({"ex_token": hex(ex_id), "namespace": str(UUID(bytes_le=db[start:start+16]))})
        records.append({"ffs_guid": str(PCD_PEI_FILE), "ffs_cap_offset": hex(position),
                        "ffs_sha256": hashlib.sha256(ffs).hexdigest(), "raw_bytes": len(db),
                        "raw_sha256": hashlib.sha256(db).hexdigest(), "local_token_count": count,
                        "dynamic_ex_entries_checked": ex_count, "token_0x20_width": (token >> 24) & 15,
                        "token_0x20_dynamic_ex": mappings})
    require([r["token_0x20_width"] for r in records] == [1, 8] and not records[1]["token_0x20_dynamic_ex"],
            "Stock token width or namespace changed")
    return records


def original_browser_sections(volume):
    cursor = struct.unpack_from("<H", volume, 48)[0]
    while cursor + 24 <= len(volume) and volume[cursor:cursor+16] != bytes([255])*16:
        size = int.from_bytes(volume[cursor+20:cursor+23], "little")
        require(24 <= size <= len(volume) - cursor, "Invalid FFS extent")
        if UUID(bytes_le=volume[cursor:cursor+16]) == UUID(BROWSER):
            inside = expand_guided(volume[cursor+24:cursor+size])
            position = 0
            types = []
            while position < len(inside):
                length = int.from_bytes(inside[position:position+3], "little")
                require(4 <= length <= len(inside) - position, "Invalid AMITSE section extent")
                types.append(inside[position+3])
                position = (position + length + 3) & ~3
            require(types == [0x10, 0x15], "Unexpected AMITSE section list")
            return ["PE32", "user interface name"]
        cursor = (cursor + size + 7) & ~7
    raise ValueError("Factory browser missing")


def build_probe(zig, folder, volume, remap):
    folder.mkdir(parents=True, exist_ok=True)
    fv = folder / "original.fv"
    fv.write_bytes(volume)
    assembly = ('.section .rdata,"dr"\n.balign 8\n.globl stock_volume\nstock_volume:\n.incbin ' +
                json.dumps(fv.as_posix(), ensure_ascii=False) + '\n.text\n')
    (folder / "stock_services.h").write_bytes(
        (f"extern const unsigned char stock_volume[{len(volume)}];\n__asm__(" +
         json.dumps(assembly, ensure_ascii=False) + ");\n").encode())
    (folder / "observer_mode.h").write_bytes(f"#define RELOCATE_GUEST_TIMER {int(remap)}\n".encode())
    return link_app(zig, folder, [BOARD / "ui" / "vm.c", HERE / "pm_observer.c"], "BrowserStartup.efi")


def browser_load(log):
    match = re.search(r"(?ms)^Loading driver " + BROWSER.upper() +
                      r"\r?\n(?:(?!^Loading driver [0-9A-F]{8}-).)*?"
                      r"^Loading driver at 0x([0-9A-Fa-f]+) EntryPoint=0x([0-9A-Fa-f]+)", log)
    return tuple(int(value, 16) for value in match.groups()) if match else None


def ovmf_pcd_range(log):
    match = re.search(r"(?im)^Loading driver at 0x([0-9a-f]+) EntryPoint=0x[0-9a-f]+ PcdDxe\.efi\r?$", log)
    if not match:
        return None
    base = int(match.group(1), 16)
    region = re.search(r"(?im)^  - 0x([0-9a-f]+) - 0x([0-9a-f]+)\r?$", log[match.end():match.end()+600])
    return (base, int(region.group(2), 16)) if region and int(region.group(1), 16) == base else None


def initial_form_browser(log):
    # Only consider registrations before the stock FFS volume is submitted.
    early = log.partition("W890_VOLUME_ACCEPTED")[0]
    owner = re.search(r"(?im)^Loading driver at 0x[0-9a-f]+ EntryPoint=0x[0-9a-f]+ SetupBrowser\.efi\r?$", early)
    if owner:
        block = early[owner.end():].split("Loading driver ", 1)[0]
        if "InstallProtocolInterface: B9D4C360-BCFB-4F9B-9298-53C136982258 " in block:
            return "OVMF SetupBrowser.efi"
    return None


def capture(vm, folder, phase, image_size):
    snapshot = folder / (phase + ".ppm")
    vm.qmp("stop")
    try:
        regs = vm.qmp("human-monitor-command", {"command-line": "info registers"})
        rip = int(re.search(r"\bRIP=([0-9a-f]+)", regs, re.I).group(1), 16)
        rsp = int(re.search(r"\bRSP=([0-9a-f]+)", regs, re.I).group(1), 16)
        flags = int(re.search(r"\bRFL=([0-9a-f]+)", regs, re.I).group(1), 16)
        top = vm.qmp("human-monitor-command", {"command-line": "x /128gx " + hex(rsp)})
        stack_words = [int(value, 16) for value in re.findall(r"(?:\s)0x([0-9a-f]{16})", top, re.I)]
        vm.qmp("screendump", {"filename": str(snapshot)})
        log = vm.debug.read_bytes().decode("latin1")
        serial = vm.serial.read_bytes()
    finally:
        vm.qmp("cont")
    loaded = browser_load(log)
    base = loaded[0] if loaded else None
    rva = rip - base if base is not None and base <= rip < base + image_size else None
    native_stack = [word - base for word in stack_words
                    if base is not None and base <= word < base + image_size]
    pcd = ovmf_pcd_range(log)
    pcd_rva = rip - pcd[0] if pcd and pcd[0] <= rip < pcd[0] + pcd[1] else None
    paused_in_timer = (rva is not None and (0x65e9 <= rva <= 0x6640 or
                       (0x1660 <= rva <= 0x1662 and 0x662a in native_stack)))
    return {"phase": phase, "pc_in_amitse_rva": hex(rva) if rva is not None else None,
            "pc_in_ovmf_pcd_rva": hex(pcd_rva) if pcd_rva is not None else None,
            "interrupt_flag": bool(flags & 0x200),
            "verified_call_return_rvas_found_on_stack": [hex(value) for value in (0x662a,0x7653,0x69a6)
                                                          if value in native_stack],
            "pc_in_original_timer_wait": paused_in_timer,
            "frame_sha256": sha(snapshot), "serial_bytes": len(serial),
            "native_serial_labels": [key for key in ("Ai Tweaker", "Administrator Password", "Security")
                                     if key.encode("ascii") in serial]}


def _boot_once(args, work, volume, startup, remap):
    probe = build_probe(args.zig.resolve(), work, volume, remap)
    with tempfile.TemporaryDirectory(dir=work) as temporary:
        temporary = Path(temporary)
        variables = temporary / "vars.fd"
        shutil.copyfile(args.vars_template, variables)
        console = VirtualConsole(args.qemu.resolve(), args.code.resolve(), variables, probe, temporary / "guest")
        console.command.append("-no-shutdown")
        with console as vm:
            vm.wait_any("W890_VOLUME_ACCEPTED", "W890_BROWSER_ABORTED", timeout=35)
            deadline = time.monotonic() + 15
            while not browser_load(vm.debug.read_bytes().decode("latin1")) and time.monotonic() < deadline:
                time.sleep(.08)
            samples = []
            for phase, key in (("before_keys", None), ("second_sample", None),
                               ("after_F2", "f2"), ("after_Down", "down")):
                if key is not None:
                    vm.key(key)
                time.sleep(1.5)
                samples.append(capture(vm, temporary, phase, startup["image_size"]))
            log = vm.debug.read_bytes().decode("latin1")
            serial = vm.serial.read_bytes().decode("latin1")
        # Keep only public loader, error type and code-relative observation fields.
        # Cold inputs and raw guest logs remain inside the temporary directory.
    fields = {name.lower(): int(value, 16) for name, value in
              re.findall(r"(?m)^W890_BROWSER_([A-Z0-9_]+)_([0-9a-f]{8})\r?$", log)}
    exception = re.search(r"(?i)X64 Exception Type\s*-\s*([0-9a-f]+)", log + serial)
    exc_rip = re.search(r"(?im)\bRIP\s*[-=:]\s*(?:0x)?([0-9a-f]{8,16})", log + serial) if exception else None
    loaded = browser_load(log)
    exception_at = None
    if loaded and exc_rip:
        off = int(exc_rip.group(1), 16) - loaded[0]
        if 0 <= off < startup["image_size"]:
            exception_at = hex(off)
    assertion = re.search(r"(?m)^ASSERT [^\r\n]*[/\\](MdeModulePkg[/\\]Universal[/\\]PCD[/\\]Dxe[/\\]Service\.c)"
                          r"\((\d+)\): ([^\r\n]*)", log)
    pcd_assert = ({"source": assertion.group(1).replace("\\", "/"), "line": int(assertion.group(2)),
                   "condition": assertion.group(3)} if assertion else None)
    installed = bool(re.search(r"(?im)^InstallProtocolInterface: 76C8DFCE-9908-4FC2-982F-6C0302DC2F6C\s", log))
    return {"timer_relocated": remap, "efi_sha256": sha(probe), "emulated_pci_and_io": fields,
            "stock_amitse_loaded": bool(loaded), "dispatch_returned": "W890_VOLUME_DONE" in log,
            "exception_type": exception.group(1).lower() if exception else None,
            "exception_amitse_rva": exception_at, "ovmf_pcd_assertion": pcd_assert,
            "form_browser2_installed_before_stock_dispatch_by": initial_form_browser(log),
            "protocol_76c8dfce_seen_installed": installed,
            "frames_unchanged_across_keyboard": len({s["frame_sha256"] for s in samples}) == 1,
            "samples": samples}


def observe_stop(args):
    """One stock-browser boot with the Q35 PM timer at the board's expected port."""
    cap = stock_cap(args.firmware)
    volume, _ = make_volume(cap, True)
    _, _, pe = artifacts(args.firmware)
    result = _boot_once(args, args.work / "stop", volume, startup_path(pe), True)
    return {"model": METADATA["model"], "version": METADATA["version"], "stock_cap_sha256": METADATA["firmware"]["cap_sha256"],
            "stock_amitse_sha256": BROWSER_SHA, "ovmf_code_sha256": sha(args.code),
            "blank_vars_sha256": sha(args.vars_template), "run": result}


def observe(args):
    """Run both guest mappings; args contains firmware, zig, qemu, code, vars_template and work paths."""
    stock = stock_cap(args.firmware)
    volume, files = make_volume(stock, True)
    _, _, browser = artifacts(args.firmware)
    startup = startup_path(browser)
    startup["stock_ffs_inner_sections"] = original_browser_sections(volume)
    runs = [_boot_once(args, args.work.resolve() / name, volume, startup, mode)
            for name, mode in (("default", False), ("aligned", True))]
    default, aligned = runs
    pre, post = default["emulated_pci_and_io"], aligned["emulated_pci_and_io"]
    expected = {
        "default_timer_is_at_0x608": pre.get("pm_after") == 0x601 and pre.get("608_after_a") != pre.get("608_after_b"),
        "default_0x508_is_open_bus": pre.get("508_after_a") == pre.get("508_after_b") == 0xffffffff,
        "default_wait_in_factory_timer_loop": any(s["pc_in_original_timer_wait"] for s in default["samples"]),
        "aligned_timer_is_at_0x508": post.get("pm_after") == 0x501 and post.get("508_after_a") != post.get("508_after_b"),
        "aligned_0x608_is_open_bus": post.get("608_after_a") == post.get("608_after_b") == 0xffffffff,
        "ovmf_token_declares_four_bytes": pre.get("pcd_token_20_size") == post.get("pcd_token_20_size") == 4,
        "aligned_stopped_in_ovmf_pcd": aligned["ovmf_pcd_assertion"] is not None and
            any(s["pc_in_ovmf_pcd_rva"] is not None and
                set(s["verified_call_return_rvas_found_on_stack"]) >= {"0x7653", "0x69a6"} for s in aligned["samples"]),
        "both_key_sequences_leave_their_frames_unchanged": all(run["frames_unchanged_across_keyboard"] for run in runs),
    }
    return {"model": METADATA["model"], "version": METADATA["version"],
              "stock_cap_sha256": METADATA["firmware"]["cap_sha256"],
              "qemu": subprocess.check_output([args.qemu, "--version"], text=True).splitlines()[0],
              "ovmf_code_sha256": sha(args.code), "blank_vars_sha256": sha(args.vars_template),
              "stock_volume_sha256": hashlib.sha256(volume).hexdigest(), "original_ffs": files,
              "startup": startup, "stock_pei_pcd_databases": pcd_databases(stock),
              "runs": runs, "observed_conditions": expected, "hardware_tested": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("zig", "qemu", "code", "vars-template", "work", "firmware"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report = observe(args)
    encoded = json.dumps(report, indent=2) + "\n"
    if args.report:
        args.report.write_bytes(encoded.encode())
    print(encoded, end="")


if __name__ == "__main__":
    main()

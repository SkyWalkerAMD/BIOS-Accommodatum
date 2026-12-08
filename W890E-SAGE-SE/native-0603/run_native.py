"""Observe native DXE dispatch of the stock W890E-SAGE SE 0603 modules in QEMU."""
import argparse
import binascii
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from uuid import UUID
import zlib

HERE = Path(__file__).resolve().parent
BASELINE = next((p for p in (HERE.parent, HERE.parent / "0603-menu")
                 if (p / "verify-stock.py").is_file()), None)
if BASELINE is None:
    raise SystemExit("The W890E-SAGE SE 0603-menu baseline is required next to native-0603")
sys.path[:0] = [str(BASELINE), str(HERE / "dependencies")]
from build_component import compile_flags
from build_support import PROJECT, SOURCE, environment, find_zig
from stock_dependencies import BOARD_83, FILES, PI_PCD, inspect_file, section_tree, stock, stock_files

MODS = ("setup", "amitse", "setup_data", "platform_topology", "platform_registers")
VOLUMES = {
    "base": ("setup_data", "setup"),
    "browser": ("amitse",),
    "layout": ("setup_data",),
    "topology": ("platform_topology",),
    "registers": ("platform_registers",),
    "setup": ("setup",),
}
RUNS = {"setup": ("base",), "browser": ("base", "browser"), "provider-entry": ("topology",),
        "support": ("layout", "topology", "registers"),
        "combined": ("layout", "topology", "registers", "setup", "browser")}
CODE_SHA = "33090cc07675baa5190d9f1e84bf5176b33bcbfa9bacac522961150cdb6dbb2a"
VARS_SHA = "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def c_guid(text):
    value = UUID(text)
    tail = ",".join(hex(x) for x in value.bytes[8:])
    return f"{{0x{value.time_low:x},0x{value.time_mid:x},0x{value.time_hi_version:x},{{{tail}}}}}"


def volume(files):
    """Use the PI FFS2 RAM volume format. FFS contents and dependency sections stay byte-identical."""
    raw = bytearray(72)
    for ffs in files:
        raw.extend(b"\xff" * (-len(raw) % 8))
        raw.extend(ffs)
    raw.extend(b"\xff" * (-len(raw) % 4096))
    raw[16:32] = UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le
    struct.pack_into("<Q4sIHHHBBIIII", raw, 32, len(raw), b"_FVH", 0x4FEFF, 72, 0, 0,
                     0, 2, len(raw)//4096, 4096, 0, 0)
    struct.pack_into("<H", raw, 50, -sum(struct.unpack_from("<36H", raw)) & 0xFFFF)
    return raw


def build_guest(mode, files, bodies, deps, package, zig, work, env):
    boot = work / "media/EFI/BOOT"
    boot.mkdir(parents=True)
    plan = RUNS[mode]
    lengths, masks = [], []
    for index, label in enumerate(plan):
        members = VOLUMES[label]
        data = volume(files[key] for key in members)
        (work / f"media/V{index}.FV").write_bytes(data)
        lengths.append(len(data))
        masks.append(sum(1 << MODS.index(key) for key in members))
    header = []

    def array(decl, values):
        header.append("static " + decl + "[] = {" + ", ".join(map(str, values)) + "};")

    header += [f"#define MODULE_COUNT {len(MODS)}", "#define SETUP 0", "#define AMITSE 1",
               f"#define TOPOLOGY {MODS.index('platform_topology')}",
               f"#define MEASURE_PROVIDER {int(mode=='provider-entry')}",
               "static GUID topology_only_dependency = "+c_guid(PI_PCD)+";",
               "static GUID topology_interface = "+c_guid(BOARD_83)+";",
               f"#define PACKAGE_BYTES {len(package)}u", f"#define PACKAGE_CRC {binascii.crc32(package)}u",
               f"#define VOLUME_COUNT {len(plan)}"]
    array("GUID module_ids", (c_guid(FILES[k][1]) for k in MODS))
    array("const char *const module_names", map(json.dumps, MODS))
    array("GUID setup_deps", map(c_guid, deps))
    array("const char *const dep_names", map(json.dumps, deps))
    array("const unsigned section_types", (0x18 if k=="setup_data" else 0x10 for k in MODS))
    array("const UN section_sizes", (len(bodies[k]) for k in MODS))
    array("const uint32_t section_crcs", (str(binascii.crc32(bodies[k]))+"u" for k in MODS))
    array("C16 *const volume_paths", ("U(" + json.dumps(f"\\V{i}.FV") + ")" for i in range(len(plan))))
    array("const char *const volume_labels", map(json.dumps, plan))
    array("const UN volume_sizes", lengths)
    array("const unsigned volume_masks", masks)
    (work / "inputs.h").write_bytes(("\n".join(header)+"\n").encode("ascii"))
    app = boot / "BOOTX64.EFI"
    subprocess.run([zig, "clang", *compile_flags(zig), "-I", SOURCE / "password_runtime02/source",
                    "-I", work, "-c", HERE / "guest/native.c", "-o", "native.obj"],
                   cwd=work, env=env, check=True)
    subprocess.run([zig, "lld-link", "/entry:efi_main", "/subsystem:efi_application", "/nodefaultlib",
                    "/machine:x64", "/dynamicbase", "/fixed:no", "/nxcompat", "/timestamp:0",
                    "/out:"+str(app), "native.obj"], cwd=work, env=env, check=True)
    return app


def markers(raw):
    """Publish observed operations and EFI values. Omit private trace addresses and register dumps."""
    return [{"op": op, "subject": subject, "value": "0x"+value}
            for op, subject, value in re.findall(r"(?m)^W89 ([\w-]+) ([\w-]+) ([0-9a-f]{16})\r?$", raw)]


def exception_module(raw):
    # Only attribute the *reported* guest instruction address to a module if the
    # load notification from the dispatch attempt actually covered that address.
    instruction = re.search(r"\bRIP\s*[-=:]\s*(?:0x)?([0-9A-Fa-f]+)", raw)
    if instruction:
        ip = int(instruction[1], 16)
        for name, base, size in re.findall(r"(?m)^W89_RANGE (\w+) (\w+) (\w+)\r?$", raw):
            if int(base,16) <= ip < int(base,16)+int(size,16):
                return name
    return None


def qmp_call(proc, name, arguments=None):
    message = {"execute":name}
    if arguments is not None:
        message["arguments"] = arguments
    proc.stdin.write((json.dumps(message)+"\r\n").encode())
    proc.stdin.flush()
    while True:
        line = proc.stdout.readline()
        if not line:
            raise RuntimeError("QEMU monitor closed while reading "+name)
        reply = json.loads(line)
        if "return" in reply:
            return reply["return"]
        if "error" in reply:
            raise RuntimeError(f"QEMU monitor {name}: {reply['error']}")


def sample_owner(proc, trace):
    """Map a passive TCG CPU observation to its known loaded stock image, if any."""
    registers = qmp_call(proc, "human-monitor-command", {"command-line":"info registers"})
    match = re.search(r"\bRIP\s*=\s*([0-9a-fA-F]+)", registers)
    if match:
        ip = int(match[1],16)
        for name, start, count in re.findall(r"(?m)^W89_RANGE (\w+) (\w+) (\w+)\r?$",
                                              trace.decode("ascii","ignore")):
            if int(start,16)<=ip<int(start,16)+int(count,16):
                return name
    return "outside-observed-stock-images"


def capture_screen(proc, directory):
    ppm = directory/"guest.ppm"
    qmp_call(proc,"screendump",{"filename":str(ppm),"format":"ppm"})
    data = ppm.read_bytes()
    match = re.match(rb"P6\s+(\d+)\s+(\d+)\s+255\s",data)
    if not match:
        raise ValueError("QEMU display did not return a binary RGB pixmap")
    w, h = map(int,match.groups())
    pixels = data[match.end():]
    if not (0<w<=8192 and 0<h<=8192 and len(pixels)==w*h*3):
        raise ValueError("QEMU display returned an invalid pixel buffer")
    def chunk(name, payload):
        return struct.pack(">I",len(payload))+name+payload+struct.pack(">I",binascii.crc32(name+payload))
    rows = b"".join(b"\0"+pixels[i:i+3*w] for i in range(0,len(pixels),3*w))
    png = (b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">2I5B",w,h,8,2,0,0,0))+
           chunk(b"IDAT",zlib.compress(rows,9))+chunk(b"IEND",b""))
    (directory/"screen.png").write_bytes(png)
    return {"width":w,"height":h,"sha256":digest(png)}


def run_guest(mode, app, qemu, firmware, code, variables, timeout, work, env):
    var_copy, log, serial = work/"vars.fd", work/"debug.log", work/"serial.log"
    shutil.copyfile(variables, var_copy)
    media = json.dumps({"driver":"vvfat", "dir":str(work/"media"), "rw":False,
                        "read-only":True, "node-name":"media"})
    args = [qemu, "-L", firmware, "-machine", "q35,accel=tcg", "-cpu", "max", "-smp", "1",
            "-m", "512", "-display", "none", "-serial", "file:"+str(serial), "-monitor", "none",
            "-qmp", "stdio", "-nic", "none",
            "-no-reboot", "-debugcon", "file:"+str(log), "-global", "isa-debugcon.iobase=0x402",
            "-device", "isa-debug-exit,iobase=0xf4,iosize=4", "-device", "virtio-rng-pci",
            "-drive", "if=pflash,format=raw,unit=0,readonly=on,file="+str(code).replace(",",",,"),
            "-drive", "if=pflash,format=raw,unit=1,file="+str(var_copy).replace(",",",,"),
            "-blockdev", media, "-device", "qemu-xhci,id=xhci",
            "-device", "usb-storage,bus=xhci.0,drive=media,bootindex=1"]
    deadline = time.monotonic()+timeout
    exit_code = None
    state = "host-deadline"
    cpu_samples, screen, next_sample = [], None, None
    qmp_ready = False
    def read_log(path):
        return path.read_bytes() if path.is_file() else b""
    with (work/"stderr.log").open("wb") as err, subprocess.Popen(
            args, env=env, cwd=work, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=err, creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0)) as proc:
        try:
            while time.monotonic() < deadline:
                exit_code = proc.poll()
                if exit_code is not None:
                    state = "debug-exit" if exit_code==33 else "unexpected-exit"
                    break
                if log.is_file():
                    trace = read_log(log)+read_log(serial)
                    if b"Exception Type" in trace or b"ASSERT " in trace:
                        time.sleep(0.5)
                        state = "guest-exception" if b"Exception Type" in trace else "firmware-assert"
                        break
                    now = time.monotonic()
                    pending = trace.count(b"W89 pi-start-begin amitse ")>trace.count(b"W89 pi-start-end amitse ")
                    if pending and next_sample is None:
                        next_sample=now+2
                    if pending and now>=next_sample and len(cpu_samples)<3:
                        if not qmp_ready:
                            qmp_call(proc,"qmp_capabilities"); qmp_ready=True
                        cpu_samples.append(sample_owner(proc,trace))
                        next_sample=now+5
                time.sleep(0.15)
            if proc.poll() is None and state=="host-deadline":
                if not qmp_ready:
                    qmp_call(proc,"qmp_capabilities")
                screen=capture_screen(proc,work)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=10)
    raw = (read_log(log)+read_log(serial)).decode("ascii","replace")
    events = markers(raw)
    if not events or state=="unexpected-exit" or any(e["op"]=="failure" for e in events):
        stderr = (work/"stderr.log").read_text(encoding="utf-8",errors="replace").strip()
        raise RuntimeError(f"{mode}: probe failed ({state}, exit {exit_code}); {events[-4:]}; {stderr}")
    if state=="debug-exit" and events[-1]["op"]!="complete":
        raise RuntimeError(f"{mode}: debug exit without completion")
    if state!="debug-exit" and events[-1]["op"] not in (
            "dispatch-begin","pi-start-begin","pi-loaded","start-image-begin","send-form-begin"):
        raise RuntimeError(f"{mode}: stopped outside a stock call: {events[-3:]}")
    exception = re.search(r"Exception Type\s*-\s*([\w#() -]+)",raw)
    dispatch = {event["subject"]:None for event in events if event["op"]=="dispatch-begin"}
    dispatch.update({e["subject"]:e["value"] for e in events if e["op"]=="dispatch-return"})
    starts = {event["subject"]:None for event in events if event["op"]=="start-image-begin"}
    starts.update({e["subject"]:e["value"] for e in events if e["op"]=="start-image-return"})
    snapshots = [i for i,e in enumerate(events) if e["op"]=="snapshot"]
    last_context = events[snapshots[-1]:] if snapshots else []
    last_counts = {e["subject"]:int(e["value"],16) for e in last_context
                   if e["op"] in ("browser2-count","hii-count")}
    result = {"run":mode, "volumes":list(RUNS[mode]), "guest_efi_sha256":digest(app.read_bytes()),
              "exit":state, "qemu_debug_exit_code":exit_code,
              "guest_exception":exception[1].strip() if exception else None,
              "exception_instruction_in_observed_stock_image":exception_module(raw),
              "host_deadline_seconds":timeout if state=="host-deadline" else None,
              "passive_cpu_samples":cpu_samples, "timeout_screen":screen,
              "pi_dispatch_return_status_by_volume":dispatch,
              "separate_start_image_return_status_by_driver":starts,
              "pi_reported_start_begin":[e["subject"] for e in events if e["op"]=="pi-start-begin"],
              "pi_reported_start_end":[e["subject"] for e in events if e["op"]=="pi-start-end"],
              "last_completed_snapshot":last_context[0]["subject"] if last_context else None,
              "last_browser_and_hii_counts":last_counts,
              "send_form_called":any(e["op"]=="send-form-begin" for e in events),
              "events":events}
    print(f"{mode}  {state}  {result['exception_instruction_in_observed_stock_image']}  {events[-1]}", flush=True)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    path = lambda s: Path(s).resolve()
    parser.add_argument("firmware", type=path, help="original SE 0603 CAP or stock ZIP")
    parser.add_argument("--qemu", type=path, help="QEMU executable, or W890E_QEMU / PATH")
    parser.add_argument("--zig", type=path, help="Zig 0.14.1 executable, or W890E_ZIG / PATH")
    parser.add_argument("--ovmf-dir", type=path, help="directory with the pinned QEMU edk2-x86_64-code.fd and edk2-i386-vars.fd")
    parser.add_argument("--mode", choices=RUNS, action="append", help="execute one named cold boot; default: all")
    parser.add_argument("--out", type=path, help="write native-results.json and the TCG probe EFI per mode")
    parser.add_argument("--scratch", type=path, help="temporary VM/build directory (default: project .tmp-codex/w890e-native0603/vm)")
    parser.add_argument("--timeout", type=int, default=45, help="seconds for each independent guest boot")
    args = parser.parse_args()
    if args.timeout<1:
        parser.error("--timeout must be positive")
    zig = args.zig or find_zig()
    qemu_name = args.qemu or os.environ.get("W890E_QEMU") or shutil.which("qemu-system-x86_64")
    if not qemu_name:
        parser.error("specify --qemu or set W890E_QEMU")
    qemu = Path(qemu_name).resolve()
    fw = args.ovmf_dir or qemu.parent / "share"
    code, variables = fw / "edk2-x86_64-code.fd", fw / "edk2-i386-vars.fd"
    if digest(code.read_bytes())!=CODE_SHA or digest(variables.read_bytes())!=VARS_SHA:
        raise ValueError("OVMF CODE or blank VARS template SHA-256 differs from the SE 0603 baseline")
    scratch = args.scratch or PROJECT / ".tmp-codex/w890e-native0603/vm"
    scratch.mkdir(parents=True,exist_ok=True)
    out = args.out or scratch/"results"
    files = stock_files(args.firmware)
    bodies = {}
    for mod in MODS:
        kind = "FREEFORM_SUBTYPE_GUID" if mod=="setup_data" else "PE32"
        bodies[mod], = (data for p,data in section_tree(files[mod][24:]) if p[-1]==kind)
    package, _ = stock.package_profile(bodies["setup"], bodies["amitse"])
    deps = [d["guid"] for d in inspect_file("setup", files["setup"])["depex"]["required"]]
    provider_deps = inspect_file("platform_topology", files["platform_topology"])["depex"]
    if provider_deps["postfix"]!=["PUSH "+PI_PCD,"END"]:
        raise ValueError("Unexpected topology provider dependency expression")
    with tempfile.TemporaryDirectory(dir=scratch,prefix="boot-") as temp:
        work = Path(temp)
        env = environment(work)
        results = {"board":"ASUS Pro WS W890E-SAGE SE", "version":"0603", "baseline":"d1918d4",
                   "stock_cap_sha256":stock.CAP_SHA, "ovmf_code_sha256":CODE_SHA,
                   "ovmf_blank_vars_sha256":VARS_SHA,
                   "qemu":subprocess.check_output([qemu,"--version"],env=env,text=True).splitlines()[0],
                   "zig":subprocess.check_output([zig,"version"],env=env,text=True).strip(),
                   "qemu_exe_sha256":digest(qemu.read_bytes()), "stock_ffs_sha256":{k:digest(files[k]) for k in MODS},
                   "stock_section_sha256":{k:digest(bodies[k]) for k in MODS},
                   "stock_setup_hii_sha256":digest(package), "runs":[]}
        out.mkdir(parents=True,exist_ok=True)
        for mode in dict.fromkeys(args.mode or RUNS):
            directory = work/mode
            app = build_guest(mode, files, bodies, deps, package, zig, directory, env)
            result = run_guest(mode, app, qemu, fw, code, variables, args.timeout, directory, env)
            result["artifact"] = f"W890Native0603-{mode}.QEMU_ONLY.efi"
            shutil.copyfile(app,out/result["artifact"])
            if result["timeout_screen"]:
                name = f"{mode}-screen.png"
                shutil.copyfile(directory/"screen.png",out/name)
                result["timeout_screen"]["artifact"] = name
            results["runs"].append(result)
        dest = out/"native-results.json"
        dest.write_bytes((json.dumps(results,indent=2)+"\n").encode("utf-8"))
        print(f"{dest.name}  {digest(dest.read_bytes())}")


if __name__=="__main__":
    main()

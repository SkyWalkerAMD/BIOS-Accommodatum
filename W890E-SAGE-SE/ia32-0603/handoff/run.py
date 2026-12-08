"""Cold boot one immutable stock IA32 PEIM with a separately dispatched stock x64 DXE."""
import argparse
import hashlib
import io
import json
import lzma
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
from uuid import UUID


HERE = Path(__file__).resolve().parent
BOARD = HERE.parents[1]
sys.path[:0] = [str(BOARD / "inputs-0603/pei"), str(BOARD / "native-0603")]
import stock_pei
import run_native as native
import pei_trace

DEB_SHA = "e73d3d1a8799f7f6fc16b73501d913edcdd86237556fbff30693e747e6dc262e"
CODE_SHA = "b157d97b1f69729514feb7f201d2cbe4957f23ab77920e361fe9f822ba49ca4c"
MARKER = UUID("c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f")
PROVIDER = UUID("fe9af6aa-17f9-4a67-b009-e37579385de5")
sha = native.digest
need = native.stock.require


def templates(path):
    deb = path.read_bytes()
    need(sha(deb) == DEB_SHA and deb.startswith(b"!<arch>\n"), "Unexpected Debian ovmf package")
    at = 8
    while at + 60 <= len(deb):
        name = deb[at:at+16].rstrip(b" /")
        length = int(deb[at+48:at+58])
        start = at + 60
        need(deb[start-2:start] == b"`\n" and start+length <= len(deb), "Invalid Debian member")
        if name.startswith(b"data.tar."):
            with tarfile.open(fileobj=io.BytesIO(deb[start:start+length])) as arc:
                code, var = [arc.extractfile("./usr/share/OVMF/" + fn).read()
                             for fn in ("OVMF_CODE_4M.fd", "OVMF_VARS_4M.fd")]
            need(sha(code) == CODE_SHA and sha(var) == native.VARS_SHA, "Unexpected mixed firmware")
            return code, var
        at = start + ((length + 1) & ~1)
    raise ValueError("Debian data archive unavailable")


def ffs_at(volume, start):
    total = struct.unpack_from("<Q", volume, start + 32)[0]
    hlen = struct.unpack_from("<H", volume, start + 48)[0]
    need((start, total, hlen) in stock_pei.volumes(volume), "Invalid firmware volume")
    return list(stock_pei.volume_files(volume, start, total, hlen)), start + total


def unpack(code):
    outer, limit = ffs_at(code, 0)
    (at, wrap, header), = [row for row in outer if row[1][18] != 0xF0]
    section, = native.stock.sections(wrap[header:])
    content = native.stock.expand(section)
    return at, wrap, section, content, limit


def core_architectures(content):
    observed = {}
    for start, size, hlen in stock_pei.volumes(content):
        for _, ffs, header in stock_pei.volume_files(content, start, size, hlen):
            kind = ffs[18]
            if kind not in (4, 5):  # EFI_FV_FILETYPE_PEI_CORE and DXE_CORE
                continue
            for p, img in native.section_tree(ffs[header:]):
                if p[-1] == "PE32":
                    pe = struct.unpack_from("<I", img, 60)[0]
                    need(img[pe:pe+4] == b"PE\0\0", "Invalid core PE")
                    machine = struct.unpack_from("<H", img, pe+4)[0]
                elif img[:2] == b"VZ":
                    machine = struct.unpack_from("<H", img, 2)[0]
                else:
                    continue
                key = "pei_core" if kind == 4 else "dxe_core"
                need(key not in observed, "Duplicate OVMF core")
                observed[key] = {"ffs_guid": str(UUID(bytes_le=ffs[:16])), "coff_machine": hex(machine),
                                 "image_sha256": sha(img), "fv_offset": hex(start)}
    need(observed["pei_core"]["coff_machine"] == "0x14c" and
         observed["dxe_core"]["coff_machine"] == "0x8664", "Not an IA32 PEI / X64 DXE core pair")
    return observed


def add_peim(code, peim, pei_offset):
    at, wrap, section, content, limit = unpack(code)
    original, inner_end = ffs_at(content, pei_offset)
    end = max(pos + len(ffs) for pos, ffs, _ in original)
    tail = (end + 7) & ~7
    need(not any(ffs[:16] == MARKER.bytes_le for _, ffs, _ in original) and
         tail+len(peim) <= inner_end and content[tail:inner_end] == b"\xff"*(inner_end-tail),
         "No erased room in the actual PEI volume")
    updated = content[:tail] + peim + content[tail+len(peim):]
    props = section[24]
    packed = bytearray(lzma.compress(updated, format=lzma.FORMAT_ALONE, filters=[{
        "id": lzma.FILTER_LZMA1, "lc": props % 9, "lp": (props // 9) % 5, "pb": props // 45,
        "dict_size": struct.unpack_from("<I", section, 25)[0]}]))
    packed[5:13] = struct.pack("<Q", len(updated))
    body = bytearray(section[:24]) + packed
    body[:3] = len(body).to_bytes(3, "little")
    hdr = bytearray(wrap[:24])
    hdr[20:23] = (24 + len(body)).to_bytes(3, "little")
    hdr[17] = (-sum(body) & 255) if hdr[19] & 0x40 else 0xaa
    hdr[16] = 0
    hdr[16] = (-sum(hdr) + hdr[17] + hdr[23]) & 255
    outer = bytes(hdr + body)
    need(at + len(outer) <= limit, "Outer FV cannot contain the new compressed volume")
    final = code[:at] + outer + b"\xff"*(limit - at - len(outer)) + code[limit:]
    reread = unpack(final)[3]
    need(reread == updated and ffs_at(reread, pei_offset)[0][:-1] == original and
         ffs_at(reread, pei_offset)[0][-1][1] == peim, "FFS readback differs")
    return final


def compile_app(zig, work, env, fv, driver_pe):
    core = native.SOURCE / "password/core"
    header = ("#define FV_LENGTH " + str(len(fv)) + "u\n#define FFS_IMAGE_LENGTH " +
              str(len(driver_pe)) + "u\nstatic const uint8_t expected_pe[32] = {" +
              ",".join(map(str, hashlib.sha256(driver_pe).digest())) + "};\n")
    (work/"sizes.h").write_text(header, encoding="ascii")
    flags = [*native.compile_flags(zig), "-I", work, "-I", native.SOURCE/"password_runtime02/source",
             "-I", core]
    for source, target in ((HERE/"observer.c", "observer.obj"), (core/"password_crypto.c", "hash.obj")):
        subprocess.run([zig, "clang", *flags, "-c", source, "-o", target], cwd=work, env=env, check=True)
    app = work / "BOOTX64.EFI"
    subprocess.run([zig,"lld-link","/entry:efi_main","/subsystem:efi_application","/nodefaultlib",
                    "/machine:x64","/dynamicbase","/fixed:no","/nxcompat","/timestamp:0","/opt:ref",
                    "/out:"+str(app),"observer.obj","hash.obj"], cwd=work, env=env, check=True)
    return app


def boot(name, code, variables, fv, app, args, work, env, trace_flags):
    case = work/name
    media = case/"media"
    (media/"EFI/BOOT").mkdir(parents=True)
    (case/"code.fd").write_bytes(code)
    (case/"vars.fd").write_bytes(variables)
    (media/"TOPOLOGY.FV").write_bytes(fv)
    shutil.copyfile(app, media/"EFI/BOOT/BOOTX64.EFI")
    disk = json.dumps({"driver":"vvfat","dir":str(media),"rw":False,"read-only":True,"node-name":"media"})
    cmd = [args.qemu,"-L",args.qemu.parent/"share","-machine","q35,accel=tcg","-cpu","max",
           "-smp","1","-m","512","-display","none","-monitor","none","-serial","none","-nic","none",
           "-no-reboot","-debugcon","file:debug.log","-global","isa-debugcon.iobase=0x402",
           "-device","isa-debug-exit,iobase=0xf4,iosize=4","-drive","if=pflash,format=raw,unit=0,readonly=on,file=code.fd",
           "-drive","if=pflash,format=raw,unit=1,file=vars.fd","-blockdev",disk,
           "-device","qemu-xhci,id=xhci","-device","usb-storage,bus=xhci.0,drive=media,bootindex=1",
           "-D","pei-trace.log",*trace_flags]
    try:
        with (case/"stderr.log").open("wb") as err:
            exit_code = subprocess.run(cmd,cwd=case,env=env,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                stderr=err,timeout=args.timeout,creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0)).returncode
    except subprocess.TimeoutExpired:
        exit_code = None
    raw = (case/"debug.log").read_text(encoding="ascii", errors="replace")
    markers = re.findall(r"(?m)^HANDOFF ([a-z0-9_-]+) ([a-f0-9]+)\r?$",raw)
    events = dict(markers)
    need(len(markers)==len(events),"Duplicate cold-boot marker")
    return {"test_code_sha256":sha(code),"starting_vars_sha256":sha(variables),"qemu_exit":exit_code,
            "events":events, "complete": is_success(events, exit_code)}


def is_success(events, exit_code):
    return exit_code == 33 and events.get("complete") == "0000000000000001"


def validate(result):
    for label, row in result["runs"].items():
        events = row["events"]
        value = lambda key: int(events[key], 16)
        present = int(label=="with_producer")
        need(row["complete"] and row["pei_execution"]["stock_instruction_bundle_matched"]==bool(present),
             f"{label}: missing guest or PEIM execution evidence")
        for key in ("before_hobs","after_hobs","after_handles","install_notifications",
                    "notifications_during_stock_entry","resident_stock_from_input_fv"):
            need(value(key)==present,f"{label}: unexpected {key}")
        need(value("before_locate")==0x800000000000000E and value("before_handles")==0 and
             all(value(k)==0 for k in ("entry_listener","pi_pcd","process_fv","dispatch_status")) and
             value("pe_readback")==1 and value("stock_entry_begin")==1,
             f"{label}: failed original image and dispatch prerequisites")
        if present:
            need(value("after_locate")==0 and value("stock_entry_end")==1 and
                 value("separate_storage")==value("payload_matches")==1 and
                 0 < value("stock_begin_order") < value("install_order") < value("stock_end_order") and
                 value("before_hob_bytes")==value("after_hob_bytes")==value("compared_bytes")>0 and
                 events["before_hob_sha256"]==events["after_hob_sha256"]==events["protocol_sha256"],
                 "No complete same-boot HOB-to-protocol installation")
        else:
            need(value("before_hob_bytes")==value("after_hob_bytes")==0 and
                 value("after_locate")==0x800000000000000E and value("install_order")==0,
                 "Control unexpectedly published the protocol")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,default=Path.cwd())
    for key in ("stock","deb","qemu","zig","work","report"):
        p.add_argument("--"+key,type=Path)
    p.add_argument("--timeout",type=int,default=45)
    args = p.parse_args()
    root = args.root.resolve()
    qemu = args.qemu or os.environ.get("W890E_QEMU") or shutil.which("qemu-system-x86_64")
    zig = args.zig or os.environ.get("W890E_ZIG") or shutil.which("zig")
    deb = args.deb or os.environ.get("W890E_MIXED_OVMF_DEB")
    if not (qemu and zig and deb and args.timeout>0):
        p.error("Specify --deb, --qemu and --zig (or W890E_MIXED_OVMF_DEB, W890E_QEMU, W890E_ZIG) and positive timeout")
    args.qemu = Path(qemu).resolve(); zig = Path(zig).resolve()
    firmware = args.stock or root/"local/BIOS-firmware/W890E-SAGE-SE-latest-local-progress.zip"
    scratch = (args.work or root/".tmp-codex/w890e-ia320603/handoff").resolve()
    need(scratch.is_relative_to((root/".tmp-codex").resolve()), "Use project .tmp-codex")
    scratch.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(dir=scratch, prefix="cold-"))
    print(work,flush=True)
    env = native.environment(work)
    code, variables = templates(Path(deb))
    cores = core_architectures(unpack(code)[3])
    cap = native.stock.read_cap(firmware)
    off = 0x3E9BA38
    peim = cap[off:off+native.stock.u24(cap,off+20)]
    need(peim[:16] == MARKER.bytes_le and sha(peim) == stock_pei.PINS[off], "Invalid platform PEIM")
    pei = stock_pei.Image(next(body for kind,body in stock_pei.sections(peim[24:]) if kind==0x10))
    driver = native.stock_files(firmware)["platform_topology"]
    driver_pe, = [data for path,data in native.section_tree(driver[24:]) if path[-1] == "PE32"]
    fv = native.volume([driver])
    with_producer = add_peim(code, peim, int(cores["pei_core"]["fv_offset"], 16))
    app = compile_app(zig, work, env, fv, driver_pe)
    result = {"board":"ASUS Pro WS W890E-SAGE SE","version":"0603","cap_sha256":native.stock.CAP_SHA,
              "mixed_ovmf_package_sha256":DEB_SHA,"mixed_ovmf_code_sha256":CODE_SHA,"cores":cores,
              "stock_platform_peim_ffs_sha256":sha(peim),"stock_topology_dxe_ffs_sha256":sha(driver),
              "topology_ram_fv_sha256":sha(fv),"observer_efi_sha256":sha(app.read_bytes()),
              "qemu_exe_sha256":sha(args.qemu.read_bytes()),"runs":{}}
    # Locate the unmodified PEIM under this template without a breakpoint, then
    # verify its actual translated and executed blocks in the two measured boots.
    calibration = boot("calibration",with_producer,variables,fv,app,args,work,env,["-d","in_asm"])
    need(calibration["complete"],"Address-discovery cold boot did not complete")
    base = pei_trace.locate(pei,work/"calibration/pei-trace.log")
    flags = ["-d","in_asm,exec,nochain","-dfilter",f"{base:#x}+0x1000"]
    for name, test_code in (("control",code),("with_producer",with_producer)):
        result["runs"][name] = boot(name,test_code,variables,fv,app,args,work,env,flags)
        result["runs"][name]["pei_execution"]=pei_trace.measure(pei,base,work/name/"pei-trace.log")
        print(name,result["runs"][name]["events"],flush=True)
    out = args.report or work/"report.json"
    out.write_bytes((json.dumps(result,indent=2)+"\n").encode())
    validate(result)


if __name__ == "__main__":
    main()

"""Four cold boots comparing a control IA32 OVMF to its counterpart with one stock SE PEIM."""
import argparse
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

from fixture import IA32_CODE, PE_ONLY, PRODUCER, READY, REQUIRED, TARGET, VARS, extract, make_code, require, sha

HERE=Path(__file__).resolve().parent
MENU=next((p for p in (HERE.parent,HERE.parent/"0603-menu") if (p/"verify-stock.py").is_file()),None)
if MENU is None:
    raise SystemExit("The SE 0603-menu baseline is required")
sys.path[:0]=[str(MENU),str(HERE.parent/"inputs-0603/pei")]
from build_support import PROJECT, SOURCE, environment, find_zig
import stock_pei


def process_directory(folder):
    # CreateProcessW limits lpCurrentDirectory even with long paths enabled.
    # Keep all actual tool outputs in folder by naming them relative to this ancestor.
    if os.name=="nt":
        return next(p for p in (folder,*folder.parents) if len(str(p))<200)
    return folder


def relative(path, cwd):
    try:
        return os.path.relpath(path,cwd) if cwd is not None else str(path)
    except ValueError:  # Another drive on Windows.
        return str(path)


def build_reader(zig, work, env):
    work.mkdir(parents=True,exist_ok=True)
    cwd=process_directory(work)
    core=SOURCE/"password/core"
    flags=["-target","i386-unknown-windows-msvc","-nostdinc","-isystem",str(zig.parent/"lib/include"),
           "-I",str(core),"-std=c11","-O2","-Wall","-Wextra","-Werror","-ffreestanding","-fno-builtin",
           "-fno-stack-protector","-mno-stack-arg-probe","-ffunction-sections","-fdata-sections","-fshort-wchar"]
    for source in (HERE/"reader.c",core/"password_crypto.c"):
        obj=work/(source.stem+".obj")
        subprocess.run([zig,"clang",*flags,"-c",source,"-o",relative(obj,cwd)],cwd=cwd,env=env,check=True)
    binary=work/"W890E-HobReader-IA32.QEMU_ONLY.efi"
    subprocess.run([zig,"lld-link","/entry:efi_main","/subsystem:efi_application","/machine:x86",
                    "/timestamp:0","/opt:ref","/nodefaultlib","/dynamicbase","/fixed:no","/nxcompat",
                    "/out:"+relative(binary,cwd),relative(work/"reader.obj",cwd),relative(work/"password_crypto.obj",cwd)],
                   cwd=cwd,env=env,check=True)
    data=binary.read_bytes()
    pe=struct.unpack_from("<I",data,60)[0]
    require(data[pe:pe+6]==b"PE\0\0\x4c\x01" and struct.unpack_from("<I",data,pe+8)[0]==0
            and struct.unpack_from("<H",data,pe+24)[0]==0x10b and struct.unpack_from("<H",data,pe+92)[0]==10,
            "Reader must be a timestamp-free IA32 EFI application")
    for i in (1,4,6):
        require(struct.unpack_from("<II",data,pe+120+8*i)==(0,0),"Unexpected import, certificate or debug directory")
    return binary


def qemu_path(path):
    name=str(path.resolve())
    if os.name=="nt" and len(name)>200 and not name.startswith("\\\\?\\"):
        extended="\\\\?\\UNC\\"+name[2:] if name.startswith("\\\\") else "\\\\?\\"+name
        if path.is_dir():
            # vvfat appends components to the directory it enumerates. Use its
            # existing Win32 short name where available to keep those paths valid.
            import ctypes
            buf=ctypes.create_unicode_buffer(32768)
            n=ctypes.windll.kernel32.GetShortPathNameW(extended,buf,len(buf))
            if 0<n<len(buf):
                short=buf.value.removeprefix("\\\\?\\")
                if len(short)<200 and not short.startswith("UNC\\"):
                    return short
        return extended
    return name


def qemu_args(qemu, ovmf_dir, code, vars_copy, media, debug_log, serial_log):
    disk=json.dumps({"driver":"vvfat","dir":qemu_path(media),"node-name":"media","rw":False,"read-only":True})
    return [qemu,"-L",ovmf_dir,"-machine","q35,accel=tcg","-cpu","max","-m","512","-smp","1",
            "-display","none","-nic","none","-no-reboot","-monitor","none","-qmp","stdio",
            "-serial","file:"+qemu_path(serial_log),"-debugcon","file:"+qemu_path(debug_log),
            "-global","isa-debugcon.iobase=0x402","-drive",
            "if=pflash,format=raw,unit=0,readonly=on,file="+qemu_path(code).replace(",",",,"),
            "-drive","if=pflash,format=raw,unit=1,file="+qemu_path(vars_copy).replace(",",",,"),
            "-blockdev",disk,"-device","qemu-xhci,id=xhci","-device","usb-storage,bus=xhci.0,drive=media,bootindex=1"]


def monitor(process, name, args=None):
    request={"execute":name}
    if args is not None:
        request["arguments"]=args
    process.stdin.write(json.dumps(request).encode()+b"\r\n"); process.stdin.flush()
    while line:=process.stdout.readline():
        message=json.loads(line)
        if "return" in message:
            return message["return"]
        if "error" in message:
            raise RuntimeError("QMP "+name+" failed: "+str(message["error"]))
    raise RuntimeError("QMP closed during "+name)


def one_marker(text, expression):
    matches=re.findall("(?m)^SE32 "+expression+r"\r?$",text)
    require(len(matches)==1,"Missing or duplicated EFI marker: "+expression)
    return matches[0]


def read_chain(raw):
    """Parse the QMP physical RAM independently of all guest fields and digests."""
    require(len(raw)>=64 and struct.unpack_from("<HH",raw)==(1,56),"Missing PHIT")
    pos=count=0
    payloads=[]
    while pos+8<=len(raw):
        kind,length=struct.unpack_from("<HH",raw,pos)
        require(length>=8 and length%8==0 and length<=len(raw)-pos,"Invalid PI HOB extent")
        if kind==4:
            require(length>=24,"Truncated GUID-extension HOB")
            if raw[pos+8:pos+24]==TARGET.bytes_le:
                payloads.append(raw[pos+24:pos+length])
        pos+=length; count+=1
        if kind==0xffff:
            require(length==8 and pos==len(raw),"Incorrect logical END or unused tail")
            return count,payloads
    raise ValueError("No END in the QMP physical snapshot")


def parse_pei(log, expected_rva):
    target=str(PRODUCER)
    loader=re.compile(r"(?im)^Loading PEIM (?:FILE_GUID: )?([0-9a-f-]{36})\s*\r?$")
    entries=list(loader.finditer(log))
    starts=[i for i,m in enumerate(entries) if m[1].lower()==target]
    selected=[]
    for i in starts:
        after=log[entries[i].end():entries[i+1].start() if i+1<len(entries) else len(log)]
        entry=re.search(r"(?im)^Loading PEIM at 0x([a-f0-9]+) EntryPoint=0x([a-f0-9]+)",after)
        install=re.search(r"(?im)^Install PPI:\s*"+str(READY)+r"\b",after)
        before=log[:entries[i].start()]
        dependency=re.search(r"(?im)^Install PPI:\s*"+str(REQUIRED)+r"\b",before)
        rva=int(entry[2],16)-int(entry[1],16) if entry else None
        selected.append({"load_reported":True, "entry_rva":hex(rva) if rva is not None else None,
                         "entry_rva_matches_original":rva==expected_rva,
                         "dependency_install_precedes_loader":bool(dependency),
                         "ready_ppi_installed_after_entry_record_before_next_peim":bool(entry and install and entry.end()<install.start()),
                         "subsequent_peim_loader_seen":i+1<len(entries)})
    return {"producer_ffs_guid":target,"dependency_ppi_guid":str(REQUIRED),"producer_marker_ppi_guid":str(READY),
            "observed_loads":selected,
            "ready_ppi_install_count":len(re.findall(r"(?im)^Install PPI:\s*"+str(READY)+r"\b",log)),
            "producer_entry_return_status":None}


def cold_boot(qemu, fw, code, template, reader, case, attempt, expected_rva, folder, env, timeout):
    boot=folder/"media/EFI/BOOT"; boot.mkdir(parents=True)
    shutil.copyfile(reader,boot/"BOOTIA32.EFI")
    vars_file=folder/"vars.fd"; shutil.copyfile(template,vars_file)
    require(sha(vars_file.read_bytes())==VARS,"The cold boot must start from the blank template")
    debug,serial,dump=folder/"debug.log",folder/"serial.log",folder/"private-hob-list.bin"
    cwd=process_directory(folder)
    args=qemu_args(qemu,fw,code,vars_file,folder/"media",debug,serial)
    with (folder/"stderr.log").open("wb") as err, subprocess.Popen(args,cwd=cwd,env=env,
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,
            creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0)) as vm:
        try:
            deadline=time.monotonic()+timeout
            while not (debug.is_file() and b"SE32 DONE " in debug.read_bytes()):
                require(vm.poll() is None,"QEMU stopped before the IA32 reader")
                if time.monotonic()>deadline:
                    raise TimeoutError("Host observation deadline before reader completion; see private debug.log")
                time.sleep(0.1)
            monitor(vm,"qmp_capabilities")
            monitor(vm,"stop")
            log=debug.read_bytes().decode("ascii","replace")
            require(one_marker(log,r"DONE ([0-9a-f]{8})")=="00000000","The HOB walk failed")
            addr,bound=(int(s,16) for s in one_marker(log,r"LIST (\w{8}) (\w{8})"))
            n,used,hits=(int(s,16) for s in one_marker(log,r"END (\w{8}) (\w{8}) (\w{8})"))
            require(64<=used<=bound and used<=32*1024*1024 and addr+used<=2**32,"Invalid reader map range")
            monitor(vm,"pmemsave",{"val":addr,"size":used,"filename":qemu_path(dump)})
            monitor(vm,"quit"); vm.wait(timeout=10)
        finally:
            if vm.poll() is None:
                vm.kill(); vm.wait(timeout=10)
    count,values=read_chain(dump.read_bytes())
    require(n==count and hits==len(values),"EFI and physical RAM HOB enumerations differ")
    matches=re.findall(r"(?m)^SE32 MATCH (\w{8}) (\w{8}) (\w{8}) ([0-9a-f]{64})\r?$",log)
    require(len(matches)==hits,"Missing or extra guest digest")
    rows=[]
    for i,(fields,data) in enumerate(zip(matches,values)):
        require(tuple(int(x,16) for x in fields[:3])==(i,len(data)+24,len(data)) and fields[3]==sha(data),
                "EFI-internal SHA/extent differs from QMP physical readback")
        rows.append({"index":i,"pi_hob_length":len(data)+24,"post_header_bytes":len(data),
                     "post_header_sha256":sha(data)})
    pei=parse_pei(log,expected_rva)
    result={"name":f"{case}-{attempt}","condition":case,"index":attempt,
            "template_vars_sha256":VARS,"code_sha256":sha(code.read_bytes()),"pei":pei,
            "hob_list":{"through_end":True,"hob_count":n,"through_end_bytes":used,"matches":rows,
                        "qmp_readback_agrees":True}}
    print(f"{case}-{attempt} PI END, {n} records, {hits} target(s), {len(pei['observed_loads'])} producer load(s)",flush=True)
    return result,values


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    abs_path=lambda s:Path(s).resolve()
    parser.add_argument("firmware",type=abs_path,help="unmodified SE stock 0603 CAP or ZIP")
    parser.add_argument("--qemu",type=abs_path,help="QEMU executable or W890E_QEMU / PATH")
    parser.add_argument("--zig",type=abs_path,help="Zig 0.14.1 or W890E_ZIG / PATH")
    parser.add_argument("--ovmf-dir",type=abs_path,help="share directory with edk2-i386-code.fd and edk2-i386-vars.fd")
    parser.add_argument("--work",type=abs_path,help="local-only working directory for separated VM runs")
    parser.add_argument("--out",type=abs_path,help="public-safe EFI and observations directory")
    parser.add_argument("--timeout",type=int,default=60)
    args=parser.parse_args()
    qemu_value=args.qemu or os.environ.get("W890E_QEMU") or shutil.which("qemu-system-x86_64")
    if not qemu_value or args.timeout<=0:
        parser.error("Select a QEMU executable and positive observation time")
    qemu=Path(qemu_value).resolve(); zig=args.zig or find_zig()
    fw=args.ovmf_dir or qemu.parent/"share"
    original=(fw/"edk2-i386-code.fd").read_bytes(); template=fw/"edk2-i386-vars.fd"
    require(sha(original)==IA32_CODE and sha(template.read_bytes())==VARS,"IA32 pflash inputs differ from pinned identities")
    selected,identity=extract(stock_pei,args.firmware)
    work=args.work or PROJECT/".tmp-codex/w890e-ia320603/guest"
    work.mkdir(parents=True,exist_ok=True)
    local=Path(tempfile.mkdtemp(prefix="cold-",dir=work)); env=environment(local)
    out=args.out or work/"results"
    out.mkdir(parents=True,exist_ok=True)
    print(f"Local VM directory: {local}",flush=True)
    reader=build_reader(zig,local/"build",env)
    codes={}
    for case,ffs in (("control",None),("stock",selected)):
        codes[case]=local/(case+"-ia32.fd")
        codes[case].write_bytes(make_code(original,ffs))
    report={"board":"ASUS Pro WS W890E-SAGE SE","bios_version":"0603","stock_cap_sha256":stock_pei.stock.CAP_SHA,
            "hob_guid":str(TARGET),"qemu":subprocess.check_output([qemu,"--version"],env=env,text=True).splitlines()[0],
            "qemu_exe_sha256":sha(qemu.read_bytes()),"zig":subprocess.check_output([zig,"version"],env=env,text=True).strip(),
            "machine":"q35,accel=tcg","cpu":"max","ram_mib":512,"vcpus":1,
            "source_ia32_code_sha256":IA32_CODE,"blank_vars_sha256":VARS,"stock_components":identity,
            "fixtures":{k:{"code_sha256":sha(v.read_bytes()),"byte_identical_to_original_code":v.read_bytes()==original,
                           "added_ffs_sha256":[PE_ONLY] if k=="stock" else [],
                           "final_decompressed_pei_ffs_verified":True} for k,v in codes.items()},
            "reader":{"name":reader.name,"bytes":reader.stat().st_size,"sha256":sha(reader.read_bytes())},"runs":[]}
    observed={"control":[],"stock":[]}
    for attempt in (1,2):
        for case in ("control","stock"):
            row,values=cold_boot(qemu,fw,codes[case],template,reader,case,attempt,int(identity["pe32"]["entry_rva"],16),
                                 local/f"{case}-{attempt}",env,args.timeout)
            report["runs"].append(row); observed[case].append(values)
    repeat=all(group[0]==group[1] for group in observed.values())
    report["repeated_target_records_identical"]=repeat
    witnessed=True
    for r in report["runs"]:
        loads=r["pei"]["observed_loads"]
        if r["condition"]=="control":
            witnessed &= not loads and r["pei"]["ready_ppi_install_count"]==0 and not r["hob_list"]["matches"]
        else:
            witnessed &= (len(loads)==1 and loads[0]["entry_rva_matches_original"] and
                          loads[0]["dependency_install_precedes_loader"] and
                          loads[0]["ready_ppi_installed_after_entry_record_before_next_peim"] and
                          loads[0]["subsequent_peim_loader_seen"] and r["pei"]["ready_ppi_install_count"]==1)
    report["control_and_stock_dispatch_witnesses_match"]=bool(witnessed)
    eligible=repeat and witnessed and len(observed["stock"][0])==1
    report["single_repeated_measured_target_available"]=bool(eligible)
    # Export measured guest data only to this isolated local run. Publishing the
    # observations or reader never requires a CAP, CODE, private list or raw target.
    if eligible:
        (local/"stock-match-0.bin").write_bytes(observed["stock"][0][0])
    shutil.copyfile(reader,out/reader.name)
    dest=out/"ia32-results.json"
    dest.write_bytes((json.dumps(report,indent=2)+"\n").encode("utf-8"))
    print(f"{dest.name}  {sha(dest.read_bytes())}",flush=True)
    if not eligible:
        raise SystemExit("Measured conditions changed; inspect the report before attempting a hand-off")


if __name__=="__main__":
    main()

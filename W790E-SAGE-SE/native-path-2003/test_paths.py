"""Verify stock W790E-SAGE SE 2003 menu dispatch and run unmodified PEs under OVMF."""
import argparse
import hashlib
import importlib.util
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
LAYOUT = "fe612b72-203c-47b1-8560-a66d946eb371"
CONFIG = "330d4706-f2a0-4e4f-a369-b66fa8d54385"
ROUTING = "587e72d7-cc50-4f79-8209-ca291fc1a10f"
MODULE_NAMES = ("Setup", "PasswordSupport", "AMITSE")
FILENAMES = ("SETUP.EFI", "PSUP.EFI", "AMITSE.EFI")
OVMF = ("33090cc07675baa5190d9f1e84bf5176b33bcbfa9bacac522961150cdb6dbb2a",
        "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e")


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def file_hash(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def public_parser(baseline):
    path = baseline / "stock-2003" / "assess.py"
    spec = importlib.util.spec_from_file_location("w790se_stock", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def rip(image, offset, prefix):
    op = bytes.fromhex(prefix)
    require(image[offset:offset+len(op)] == op, f"Instruction differs at {offset:#x}")
    end = offset + len(op) + 4
    value = end + struct.unpack_from("<i", image, end - 4)[0]
    require(0 <= value < len(image), f"Target outside PE at {offset:#x}")
    return value


def verify_ops(image, expected):
    for addr, code in expected.items():
        want = bytes.fromhex(code)
        require(image[addr:addr+len(want)] == want, f"Opcode mismatch at {addr:#x}")


def flows(a, pe, forms, strings):
    # The pinned PE uses identity-mapped raw/RVA code and data sections in these ranges.
    for name in ("Setup", "AMITSE"):
        image = pe[name]
        coff = a.uint(image,0x3c,4)
        first = coff + 24 + a.uint(image,coff+20,2)
        for i in range(a.uint(image,coff+6,2)):
            offset = first + i*40
            if image[offset:offset+8].rstrip(b"\0") in (b".text",b".data",b".rdata"):
                require(a.uint(image,offset+12,4) == a.uint(image,offset+20,4), "PE section RVA/raw mismatch")
    setup = pe["Setup"]
    config = UUID(CONFIG).bytes_le
    require(setup.count(config) == 1 and setup[rip(setup,0xdee,"4c8d0d"):][:16] == config,
            "ConfigAccess installation GUID")
    table = rip(setup,0xde2,"488d0d")
    owner = rip(setup,0xdfc,"488d0d")
    require(rip(setup,0xe1d,"4c8b05") == owner, "NewPackageList must use the same owner")
    require(rip(setup,0x1201,"e8") == rip(setup,0x1251,"e8") == rip(setup,0x121b,"488d15") == 0xc88,
            "Conditional HII installation target")
    require(rip(setup,0x1418,"488d15") == 0x10cc, "Setup notification callback")
    require(a.guid(setup,rip(setup,0x1222,"488d0d")) == "71202eee-5f53-40d9-ab3d-9e0c26d96657",
            "Setup deferred publication notification")
    extract, route, callback = struct.unpack_from("<3Q",setup,table)
    require(callback == 0x1588 and rip(setup,route,"e9") == 0x25bc, "ConfigAccess method table")
    require(a.guid(setup,rip(setup,0x2603,"488d0d")) == ROUTING, "ConfigRouting lookup")
    verify_ops(setup, {0xce5:"ff9040010000",0xd08:"ff9040010000",0xd30:"ff9098000000",
                       0xd58:"ff9098000000",0xde9:"48894c2420",0xe03:"ff9048010000",0xe2b:"ff10",
                       0x162d:"43ff543208",0x167c:"ff5318",0x260a:"ff9040010000",0x2709:"ff5048",
                       0x2753:"ff5048",0x27a1:"ff5020",0x2816:"ff5020",0x2840:"ff5058",
                       0x284a:"488bd8",0x2854:"488bc3",0x92d9:"ff9040010000",0x930e:"ff5020"})
    fixed = rip(setup,0x1605,"4c8d35")
    end = fixed
    handlers = {}
    while end + 16 <= len(setup) and (target := a.uint(setup,end+8,8)):
        qid = a.uint(setup,end+4,2)
        handlers.setdefault(qid,[]).append((hex(end),hex(target)))
        end += 16
    require((end-fixed)//16 == 952, "Fixed callback table/end marker")
    report, _ = a.setup_forms(forms,strings["Setup"])
    actions = {q["question_id"]:handlers.get(int(q["question_id"],16),[]) for q in report["security_entries"]}
    require(actions["0x271f"] == [("0x28270","0x9268")] and actions["0x2720"] == [("0x28280","0x9268")]
            and actions["0x18"] == actions["0x19"] == [], "Security ACTION/PASSWORD mapping")
    var = "AMITSESetup".encode("utf-16le") + b"\0\0"
    var_name = rip(setup,0x9307,"488d0d")
    require(setup[var_name:var_name+len(var)] == var,"Stock Admin/User handler variable name")
    # Re-read by form scope; a static exit REF does not identify the AMITSE hotkey dispatcher.
    exit_refs = []
    form, scope, pos = None, [], 4
    while pos < len(forms):
        op, flags = struct.unpack_from("BB",forms,pos)
        length = flags & 0x7f
        if flags & 0x80:
            scope.append(form)
        if op == 0x29:
            form = scope.pop()
        elif op == 1:
            form = strings["Setup"][a.uint(forms,pos+4,2)]
        elif op == 15 and form == "Exit":
            prompt = strings["Setup"][a.uint(forms,pos+2,2)]
            if prompt.startswith(("Save Changes","Discard Changes")):
                exit_refs.append({"prompt":prompt,"qid":hex(a.uint(forms,pos+6,2)),
                                  "callback_flag":bool(forms[pos+12]&4),"target_form":hex(a.uint(forms,pos+13,2))})
        pos += length
    require({r["qid"] for r in exit_refs} == {"0x68f","0x690","0x692","0x693"} and
            all(not r["callback_flag"] and r["target_form"] == "0x271a" for r in exit_refs), "Stock Exit REF group")
    hotkeys = [hex(i) for i,text in strings["AMITSE"].items()
               if any("F10" in line and "Save & Exit" in line for line in text.splitlines())]
    require(hotkeys == ["0x1a","0xa5"], "AMITSE F10 help tokens")
    tse = pe["AMITSE"]
    verify_ops(tse,{0x11f5:"ff9018010000",0x1214:"ff9040010000",0x1234:"ff10",
                    0x1254:"4885c0790d",0xdb2c:"ff5018",0x8a3:"be08050000",0x8ba:"ed",
                    0x8f1:"ba0a000000",0x8fd:"ff5020",0x3ff37:"ff9040010000",
                    0x112e8:"ff5058",0x1dd08:"ff5010",0x1494f:"488b0d",0x1498c:"418ac5"})
    require(rip(tse,0x124f,"e8") == 0x45964 and rip(tse,0x4599d,"e8") == 0xda60, "TSE layout load chain")
    require(a.guid(tse,rip(tse,0x8f6,"488d0d")) == "914aebe7-4635-459b-aa1c-11e219b03a10" and
            a.guid(tse,rip(tse,0x3ff30,"488d0d")) == "13a3f0f6-264a-3ef0-f2e0-dec512342f34","TSE PCD call")
    keys = rip(tse,0x153af,"4c8d35")
    require(keys == 0x6d150 and struct.unpack_from("<3Q",tse,keys+24) == (0x14,0x331a8,0),"Stock SCAN_F10 table")
    require(rip(tse,0x331b1,"e8") == 0x1432c and rip(tse,0x14337,"e8") == 0x1435c and
            rip(tse,0x1494a,"e8") == 0x11264 and rip(tse,0x112c7,"e8") == 0x1d9d8,"F10 per-store helper")
    require(rip(tse,0x112ce,"488b05") == rip(tse,0x11a9,"488905") == 0x83898,"TSE runtime-services global")
    require(rip(tse,0x1dcea,"488b05") == rip(tse,0x6a1cc,"4c8d05") == 0x83988 and
            a.guid(tse,rip(tse,0x6a1d5,"488d0d")) == ROUTING,"TSE HII Config Routing global")
    return {"evidence":"stock 2003 PE and IFR, static",
            "security_form":report["security_form"],"ai_tweaker_form":report["ai_tweaker_form"],
            "incoming_ai_tweaker_refs":report["incoming_local_refs"],"independent_management_actions_in_stock_ifr":False,
            "hii_installer":"Setup 0xc88","install_device_path_config_access":"Setup 0xe03",
            "new_package_list_same_owner":"Setup 0xe2b","installation_notification":"Setup 0x10cc",
            "extract_route_callback":[hex(n) for n in (extract,route,callback)],
            "fixed_callback_table":{"start":hex(fixed),"entries":(end-fixed)//16,"security_qid_to_row_and_handler":actions},
            "native_security_actions":"0x9268 looks up 451175cf-377b-4bbc-b0c3-f592c4920871 and passes AMITSESetup at 0x930e",
            "exit_references":exit_refs,"f10_save_exit_help_tokens":hotkeys,
            "f10_static_path":{"hotkey_table":"AMITSE 0x6d150; scan 0x14 at row 0x6d168 -> 0x331a8",
                               "handler_calls":["0x331b1 -> 0x1432c","0x14337 -> 0x1435c","0x1494a -> 0x11264"],
                               "direct_store":"0x112e8 RuntimeServices.SetVariable",
                               "routed_store":"0x112c7 -> 0x1d9d8; 0x1dd08 HiiConfigRouting.RouteConfig",
                               "write_status":"0x112eb keeps status; outer general-store loop at 0x1494f advances without testing RAX"},
            "normal_varstore_route":{"implementation":"0x25bc","GetVariable":["0x2709","0x2753"],
                                      "ConfigToBlock":["0x27a1","0x2816"],"SetVariable":"0x2840",
                                      "return_write_status":["0x284a","0x2854"]},
            "tse_startup":{"open_image_hii":"0x11f5","locate_database":"0x1214","new_package_list":"0x1234",
                           "load_layout":"0x124f -> 0x45964 -> 0xda60","FV2_ReadSection":"0xdb2c"}}


def stock(a, path):
    cap = a.load_stock(path,"2003")
    outer,_,_ = a.volume(cap,a.OUTER_FV)
    dxe = a.one((b for k,b in a.sections(outer[a.VOLUME_IMAGE].data) if k==0x17),"DXE volume")
    files,_,_ = a.volume(dxe,a.DXE_FV)
    pe, strings, deps, images = {}, {}, {}, {}
    for name in MODULE_NAMES:
        guid = a.MODULES[name]
        require(files[guid].kind == 7, f"{name} DXE type")
        parts = list(a.sections(files[guid].data))
        pe[name] = a.one((b for k,b in parts if k==0x10),name+" PE")
        packages,_ = a.hii_resource(pe[name],guid)
        strings[name] = a.english(packages)
        if name == "Setup":
            forms = a.one((p for k,p in packages if k==2),"Setup forms")
        expr = [b for k,b in parts if k==0x13]
        require(len(expr) == (0 if name=="AMITSE" else 1),name+" DEPEX")
        deps[name] = []
        if expr:
            n = a.dependency(expr[0])["protocols_required_by_and"]
            deps[name] = [a.guid(expr[0],17*i+1) for i in range(n)]
        images[name] = {"ffs_guid":guid,"pe_sha256":digest(pe[name]),"depex_protocols_in_bit_order":deps[name]}
    layout_file = files[LAYOUT]
    require(layout_file.kind == 2,"Layout must be data-only freeform FFS")
    parts = list(a.sections(layout_file.data))
    require([k for k,b in parts] == [0x18,0x15], "Layout must contain only freeform data and UI name")
    section = parts[0][1]
    require(parts[1][1].decode("utf-16le").rstrip("\0") == "AMITSESetupData","Layout file name")
    header = dxe.find(UUID(LAYOUT).bytes_le)
    require(header!=-1 and a.uint(dxe,header+20,3) == 24+len(layout_file.data) and
            dxe[header+24:header+24+len(layout_file.data)] == layout_file.data,"Exact stock FFS record/readback")
    ffs = dxe[header:header+24+len(layout_file.data)]
    size = (72 + len(ffs) + 4095) & ~4095
    fv = bytearray(b"\xff"*size)
    head = bytearray(72)
    head[16:32] = UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3").bytes_le
    struct.pack_into("<Q4sIH",head,32,size,b"_FVH",0x0004feff,len(head))
    head[55] = 2
    struct.pack_into("<II",head,56,size//4096,4096)
    struct.pack_into("<H",head,50,(-sum(struct.unpack("<36H",head))) & 0xffff)
    fv[:72] = head
    fv[72:72+len(ffs)] = ffs
    return pe,deps,bytes(fv),section,{"stock_cap_sha256":digest(cap),"drivers":images,
            "board_layout":{"ffs_guid":LAYOUT,"ffs_sha256":digest(ffs),"section_bytes":len(section),
                            "section_sha256":digest(section),"data_only_fixture_fv_sha256":digest(fv)},
            "static":flows(a,pe,forms,strings)}


def cguid(g):
    v = UUID(g)
    return "{%#x,%#x,%#x,{%s}}" % (*v.fields[:3],",".join(hex(i) for i in v.bytes[8:]))


def build(args, a, work, pe, deps, fv, section, with_layout, with_timer):
    media = work/"media"
    boot = media/"EFI"/"BOOT"/"BOOTX64.EFI"
    boot.parent.mkdir(parents=True)
    for i,name in enumerate(MODULE_NAMES):
        (media/FILENAMES[i]).write_bytes(pe[name])
    (work/"layout.fv").write_bytes(fv)
    (work/"layout.S").write_text('.section .rdata,"dr"\n.p2align 4\n.global layout_fv\nlayout_fv: .incbin "layout.fv"\n',encoding="ascii")
    lines = [f"#define WITH_LAYOUT {int(with_layout)}",f"#define WITH_TIMER {int(with_timer)}", f"#define LAYOUT_BYTES {len(fv)}",
             f"#define SECTION_BYTES {len(section)}", f"#define SECTION_CRC32 {zlib.crc32(section)}u",
             "static C16 *paths[] = {"+",".join("U("+json.dumps("\\"+n)+")" for n in FILENAMES)+"};",
             "static GUID modules[] = {"+",".join(cguid(a.MODULES[n]) for n in MODULE_NAMES)+"};",
             "static const UN dep_counts[] = {"+",".join(str(len(deps[n])) for n in MODULE_NAMES)+"};"]
    for i,n in enumerate(MODULE_NAMES):
        lines.append(f"static GUID deps_{i}[] = {{"+(",".join(cguid(v) for v in deps[n]) or "{0}")+"};")
    lines.append("static GUID *deps[] = {deps_0,deps_1,deps_2};")
    (work/"stock_inputs.h").write_text("\n".join(lines)+"\n",encoding="ascii")
    env = os.environ.copy()
    for key,sub in {"TEMP":"tmp","TMP":"tmp","TMPDIR":"tmp","ZIG_LOCAL_CACHE_DIR":"zig-local",
                    "ZIG_GLOBAL_CACHE_DIR":"zig-global","PIP_CACHE_DIR":"pip","UV_CACHE_DIR":"uv"}.items():
        d = args.work/sub
        d.mkdir(exist_ok=True)
        env[key] = str(d)
    common = [str(args.zig),"clang","-target","x86_64-unknown-windows-msvc","-c"]
    cmds = [common + ["-std=c11","-nostdinc","-isystem",str(args.zig.parent/"lib/include"),"-I",str(work),
                      "-I",str(args.baseline/"native-menu"),"-O2","-g0","-ffreestanding","-fno-builtin",
                      "-fno-stack-protector","-mno-red-zone","-mno-stack-arg-probe","-fshort-wchar",
                      "-Wall","-Wextra","-Werror",str(HERE/"probe.c"),"-o","probe.obj"],
            common + ["layout.S","-o","layout.obj"],
            [str(args.zig),"lld-link","/subsystem:efi_application","/entry:efi_main","/nodefaultlib",
             "/machine:x64","/dynamicbase","/fixed:no","/nxcompat","/timestamp:0","/out:"+str(boot),"probe.obj","layout.obj"]]
    for cmd in cmds:
        subprocess.run(cmd,cwd=work,env=env,check=True)
    return media,env,file_hash(boot)


def boot(args, a, scratch, pe, deps, fv, section, mode, with_layout, with_timer):
    work = scratch/mode
    work.mkdir()
    media,env,app_hash = build(args,a,work,pe,deps,fv,section,with_layout,with_timer)
    vars_file = work/"vars.fd"
    shutil.copyfile(args.ovmf_vars,vars_file)
    debug = work/"debug.log"
    disk = json.dumps({"driver":"vvfat","dir":str(media),"rw":False,"read-only":True,"node-name":"probe"})
    cmd = [str(args.qemu),"-L",str(args.qemu.parent/"share"),"-machine","q35,accel=tcg","-cpu","max",
           "-m","512","-smp","1","-nic","none","-display","none","-monitor","stdio","-serial","file:"+str(work/"serial.txt"),
           "-d","in_asm","-D",str(work/"cpu.log"),"-dfilter","0x1d000000..0x1e5fffff",
           "-debugcon","file:"+str(debug),"-global","isa-debugcon.iobase=0x402",
           "-device","isa-debug-exit,iobase=0xf4,iosize=0x4",
           "-drive",f"if=pflash,format=raw,unit=0,readonly=on,file={args.ovmf_code}",
           "-drive",f"if=pflash,format=raw,unit=1,file={vars_file}","-blockdev",disk,
           "-device","qemu-xhci,id=xhci","-device","usb-storage,bus=xhci.0,drive=probe,bootindex=1"]
    with (work/"stderr.log").open("wb") as err, (work/"monitor.txt").open("wb") as out:
        proc = subprocess.Popen(cmd,cwd=work,env=env,stdin=subprocess.PIPE,stdout=out,stderr=err,
                                creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
        try:
            deadline = time.monotonic()+90
            while time.monotonic() < deadline and proc.poll() is None:
                log = debug.read_bytes() if debug.exists() else b""
                reached = b"ASSERT " in log if with_timer else b"S2003 enter_start_image" in log
                if reached:
                    if not with_timer: time.sleep(1)
                    break
                time.sleep(0.2)
            if proc.poll() is None:
                proc.stdin.write(b"stop\ninfo registers\n")
                proc.stdin.flush()
                capture_deadline = time.monotonic()+10
                while time.monotonic() < capture_deadline and b"RIP=" not in (work/"monitor.txt").read_bytes():
                    time.sleep(0.1)
                proc.stdin.write(b"quit\n")
                proc.stdin.flush()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.terminate()
                    proc.wait(timeout=10)
        finally:
            proc.stdin.close()
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    raw_debug = debug.read_text(encoding="ascii",errors="replace")
    lines = [l for l in raw_debug.splitlines() if l.startswith("S2003 ")]
    require(lines and "S2003 enter_start_image 0000000000000001" in lines,
            f"Guest exit={proc.returncode}, last={lines[-4:]}, work={work}")
    root = {"probe_sha256":app_hash,"modules":{}}
    dest = root
    for line in lines:
        _,key,v = line.split()
        value = int(v,16)
        if key == "module":
            dest = root["modules"].setdefault(MODULE_NAMES[value],{})
        elif key.startswith("q35."):
            root[key] = value
        elif key in ("end","config_access_handles_all_vendors"):
            dest = root
            dest[key] = value
        else:
            require(key not in dest, "Repeated marker "+key)
            dest[key] = v if key.endswith("status") else value
    require(root["layout.before"] == 0 and root["layout.ready"] == int(with_layout),"Fixture FV presence")
    require(root["pcd.locate"] == 0 and root["pcd.namespaces"] > 0 and root["pcd.board_namespace_matches"] == 0
            and root["pcd.enumeration_end"] == (1 << 63 | 14),"Real PI PCD namespace inventory")
    for n in MODULE_NAMES:
        r = root["modules"][n]
        require(r["load_image"] == r["loaded_image_device_path"] == 0, n+" standard image load")
        require(r["hii_package_on_image"] == 0 and r["package_list_guid_matches"] == 1,n+" image HII package provenance")
        if deps[n]:
            expected = 0x234 if n == "Setup" else 2
            require(r["missing_depex_mask"] == expected and r["unload_unstarted_image"] == 0,n+" actual DXE prerequisites")
        else:
            require(r["enter_start_image"] == 1,"AMITSE StartImage")
    tse = root["modules"]["AMITSE"]
    base = tse["image_base"]
    trace = (work/"cpu.log").read_text(encoding="ascii",errors="replace")
    blocks = {int(x,16)-base for x in re.findall(r"^0x([a-fA-F0-9]+):",trace,re.M)}
    landmarks = [0x6a0,0x6b0,0x87f,0x8aa,0x8ba,0x8ce,0x8d0,0x8ec,0x3ff37,0x8fd,0x900,0x1134,0x11f5,0x1214,0x1234,
                 0x124f,0x45964,0xdb2c,0x1259,0x1266,0x1270,0x12a3]
    # The valid timer can advance before or after the optional spin-back.
    tse["tcg_translated_stock_instruction_rvas"] = [hex(k) for k in landmarks if k in blocks and
                                                   (not with_timer or k != 0x8ce)]
    require({0x6a0,0x8ba} <= blocks,"AMITSE entry and 0x508 timer instructions")
    if not with_timer:
        registers = (work/"monitor.txt").read_text(encoding="ascii",errors="replace")
        regs = {k:int(v,16) for k,v in re.findall(r"\b(RIP|RAX|RDX|RDI)=([a-f0-9A-F]+)",registers)}
        require(set(regs) == {"RIP","RAX","RDX","RDI"} and
                (regs["RIP"]-base in {0x3f0,0x3f2,0x8b8,0x8ba,0x8bb,0x8c1,0x8c3,0x8c7,0x8c9,0x8ce}) and
                regs["RAX"] == 0xffffffff and regs["RDX"] == 0x508 and regs["RDI"] == 0xffffff
                and 0x8ce in blocks and 0x8d0 not in blocks and 0x1134 not in blocks,"Default Q35 timer polling boundary")
        tse["bounded_stop"] = "RIP in AMITSE timer poll or its PAUSE helper, RDX=0x508, RAX=0xffffffff, RDI=0xffffff"
    else:
        require(root["q35.timer_advances"] == 1 and root["q35.original_pmbase"] == 0x600 and
                root["q35.test_pmbase"] == 0x500,"Emulated Q35 ACPI timer at the board address")
        require({0x8d0,0x8ec,0x3ff37,0x8fd} <= blocks and 0x900 not in blocks and 0x1134 not in blocks and
                "first_new_string_package" not in tse,"Native PCD call before AMITSE main")
        require(re.search(r"PCD/Dxe/Service\.c\(1623\): MatchGuid != \(\(void \*\) 0\)",raw_debug),
                "Required native OVMF PCD assertion")
        tse["bounded_stop"] = "OVMF PCD/Dxe/Service.c(1623): MatchGuid != ((void *) 0)"
    tse["normal_browser_entered"] = False
    for value in root["modules"].values():
        del value["image_base"]  # Per-boot addresses are only used to verify relative native traces.
    return root


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stock",type=Path,required=True)
    ap.add_argument("--baseline",type=Path,required=True,help="40270c1 validation kit with stock-2003/ and native-menu/")
    for arg in ("work","zig","qemu","ovmf-code","ovmf-vars","result"):
        ap.add_argument("--"+arg,type=Path,required=True)
    args = ap.parse_args()
    for key,path in vars(args).items():
        setattr(args,key,path.resolve())
    require(tuple(map(file_hash,(args.ovmf_code,args.ovmf_vars))) == OVMF,"OVMF SHA-256")
    args.work.mkdir(exist_ok=True,parents=True)
    scratch = Path(tempfile.mkdtemp(prefix="run-",dir=args.work))
    print("Working directory",scratch,flush=True)
    a = public_parser(args.baseline)
    pe,deps,fv,section,result = stock(a,args.stock)
    result["tool_sha256"] = {"ovmf_code":OVMF[0],"ovmf_vars_template":OVMF[1],
                             "qemu":file_hash(args.qemu),"zig":file_hash(args.zig)}
    for mode, with_layout, with_timer in (("plain_ovmf",False,False),("timer_control",False,True),
                                         ("timer_and_board_layout",True,True)):
        print(mode,flush=True)
        result[mode] = boot(args,a,scratch,pe,deps,fv,section,mode,with_layout,with_timer)
    result["physical_board_tested"] = False
    args.result.write_bytes((json.dumps(result,indent=2,ensure_ascii=False)+"\n").encode())
    print("Result SHA-256",file_hash(args.result))


if __name__ == "__main__":
    main()

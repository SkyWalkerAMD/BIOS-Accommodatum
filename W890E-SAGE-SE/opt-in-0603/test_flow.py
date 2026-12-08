"""Offline tests. Fixtures supply UI observations and role; the CAP has its own owner."""
import ctypes as C
import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys

HERE=Path(__file__).resolve().parent
BOARD=HERE.parent
SELECTION=BOARD/"selection-cap-0603"
sys.path[:0]=[str(SELECTION/"tests"),str(BOARD/"history-0603")]
from verify_history import BASE, PeImage, require, sha, stock
from exercise import run_suite


def secret(alias):
    return hashlib.sha256(("A5709 isolated opt-in test "+alias).encode()).hexdigest()[:16]


def run(command, work, env):
    proc=subprocess.run(command,cwd=work,env=env,capture_output=True,timeout=180)
    if proc.returncode:
        raise RuntimeError((proc.stdout+proc.stderr).decode("utf-8","replace")[-3600:])
    return proc.stdout


def compile_source(zig, file, obj, includes, work, env):
    flags=[zig,"clang","-target","x86_64-unknown-windows-msvc","-nostdinc","-isystem",zig.parent/"lib/include",
           "-std=c11","-O2","-Wall","-Wextra","-Werror","-ffreestanding","-fno-builtin",
           "-fno-stack-protector","-mno-red-zone","-mno-stack-arg-probe","-fshort-wchar"]
    for folder in includes:
        flags.extend(["-I",folder])
    run([*flags,"-c",file,"-o",obj],work,env)


def aggregate_object(base,name):
    matches=list((base/"integration05/aggregate_build").glob("*_"+name+".obj"))
    require(len(matches)==1,"Nonunique production object "+name)
    return matches[0]


def make_legacy_record(base, work, env, zig):
    obj=work/"legacy-test.obj"
    compile_source(zig,HERE/"legacy.c",obj,[base/"password/core"],work,env)
    dll=work/"legacy-issuer.dll"
    run([zig,"lld-link","/dll","/noentry","/nodefaultlib","/timestamp:0","/out:"+str(dll),obj,
         aggregate_object(base,"password_core"),aggregate_object(base,"password_crypto")],work,env)
    # A separate process also releases its PE mapping before scratch cleanup.
    return bytes.fromhex(run([sys.executable,"-B",__file__,"legacy",dll],work,env).decode().strip())


def verify_opt_in(image, comp, linked):
    from validate_layout import ffs_sequence
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
    from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RIP, UC_X86_REG_RSP
    raw=image.read_bytes()
    embedded=stock.expand(raw[0x1841090:0x1841090+stock.u24(raw,0x1841090)])
    fv=embedded[16:]
    ffs,_=ffs_sequence(fv,struct.unpack_from("<H",fv,0x30)[0])
    record,=(r for r in ffs if r["guid"]==str(stock.TSE_GUID))
    actual=stock.driver(embedded,16+record["offset"],stock.TSE_GUID,comp["merged_sha256"])
    setup_ffs,=(r for r in ffs if r["guid"]==str(stock.SETUP_GUID))
    setup=stock.driver(embedded,16+setup_ffs["offset"],stock.SETUP_GUID,stock.SETUP_SHA)
    package,_=stock.package_profile(setup,actual)
    from inspect_forms import form_items, word
    refs=[]
    for parents,opcode in form_items(next(stock.packages(package))):
        if opcode[0]!=15 or len(opcode)<15:
            continue
        forms=[word(form,2) for form in parents if form[0]==1]
        if len(forms)==1 and word(opcode,13)==0x2713:
            refs.append((forms[0],word(opcode,6),opcode.hex()))
    require(refs==[(0x2710,3,"0f0f7e06020003000000ffff001327")],"Ordinary Ai Tweaker REF changed")
    symbols={k:comp["extension_rva"]+v for k,v in linked["map_symbols"].items()}
    cpu=Uc(UC_ARCH_X86,UC_MODE_64)
    for section in comp["added_sections"]:
        if section["name"] in (".lk0",".lk1"):
            span=(max(section["virtual_bytes"],section["raw_bytes"])+4095)&~4095
            cpu.mem_map(section["rva"],span)
            at=section["file_offset"]
            cpu.mem_write(section["rva"],actual[at:at+section["raw_bytes"]])
    mem=0x60000000
    cpu.mem_map(mem,0x4000)
    def call(name, arg1, arg2=0):
        rsp=mem+0x2e08; stop=mem+0x3000
        cpu.mem_write(rsp,struct.pack("<Q",stop))
        for reg,val in ((UC_X86_REG_RSP,rsp),(UC_X86_REG_RCX,arg1),(UC_X86_REG_RDX,arg2)):
            cpu.reg_write(reg,val)
        cpu.emu_start(symbols[name],stop,count=10000)
        require(cpu.reg_read(UC_X86_REG_RIP)==stop, "CAP readback did not return from "+name)
        return cpu.reg_read(UC_X86_REG_RAX)
    class Core(C.Structure):
        _fields_=[("env",C.c_uint64*5),("record",C.c_ubyte*128),("token",C.c_uint64),
                  ("last",C.c_uint64),("retry",C.c_uint64),("failures",C.c_uint32),("mode",C.c_uint32),
                  ("active",C.c_ubyte),("unlocked",C.c_ubyte),("busy",C.c_ubyte),("clock",C.c_ubyte)]
    matrix=[]
    for mode,base in enumerate(("Not set","Set","Not set","Unknown")):
        for language,expected in (("en-US","Ai Tweaker Password ["+base+"]"),
                                  ("zh-CN","Ai Tweaker 密码 ["+{"Not set":"未设置","Set":"已设置","Unknown":"状态未知"}[base]+"]")):
            cpu.mem_write(mem,language.encode()+b"\0")
            text=call("w890_password_label",mode,mem)
            n=(len(expected)+1)*2
            require(bytes(cpu.mem_read(text,n))==(expected+"\0").encode("utf-16le"),"Wrong Security status")
        for active in (0,1):
            for unlocked in (0,1):
                for busy in (0,1):
                    state=Core(mode=mode,active=active,unlocked=unlocked,busy=busy)
                    cpu.mem_write(mem,bytes(state))
                    allowed=bool(call("ap_can_enter",mem))
                    require(allowed==bool(active and not busy and (mode in (0,2) or (mode==1 and unlocked))),
                            "CAP access decision differs")
                    matrix.append(allowed)
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from capstone.x86_const import X86_OP_IMM
    dis=Cs(CS_ARCH_X86,CS_MODE_64); dis.detail=True
    pe=PeImage(actual); boundaries=sorted(set(symbols.values()))
    pairs={"i05_preparse":"n05_parser_enter","w890_console_prompt":"w890_refresh_password_label",
           "n05_menu":"n05_check","n05_native_control_input":"n05_check","n05_native_render":"n05_check"}
    for source,destination in pairs.items():
        start=symbols[source]; end=next(p for p in boundaries if p>start)
        require(any(i.mnemonic in ("call","jmp") and i.operands[0].type==X86_OP_IMM and
                    i.operands[0].imm==symbols[destination] for i in dis.disasm(pe.read(start,end-start),start)),
                "Missing CAP call "+source+" -> "+destination)
    replay_symbols = "ap_init ap_session_begin ap_session_end ap_can_enter ap_unlock w890_management_action ap_record_valid w890_password_label w890_0603_platform_owner ap_pbkdf2_sha256 ap_sha256 w890_persist_record w890_read_record w890_password_core original_get original_set w890_runtime_alive w890_runtime_active w890_provider_fault w890_provider_initialize w890_provider_begin w890_provider_end w890_provider w890_system_table".split()
    return {"extracted_amitse_sha256":sha(actual),"access_state_combinations":len(matrix),
            "symbol_rvas":{name:symbols[name] for name in replay_symbols},
            "ordinary_reference":{"source_form":"0x2710","question":"0x0003","target_form":"0x2713",
                                  "ifr_hex":refs[0][2]},
            "status_languages_executed":["en-US","zh-CN"],"native_calls":pairs}


def first_attempt(dll,kind):
    runtime=C.CDLL(str(dll)); ptr=C.c_void_p
    runtime.start_case.argtypes=[ptr,ptr,ptr,C.c_int]
    runtime.test_keys.argtypes=[ptr,C.c_size_t]
    runtime.action.restype=C.c_uint64
    runtime.test_text.restype=C.c_wchar_p
    runtime.label_now.restype=C.c_wchar_p
    record=(C.c_uint8*128)(); m=(C.c_int*5)()
    # An all-zero present record must not be treated as a missing variable.
    if kind=="corrupt-existing":
        require(not runtime.start_case(record,bytes.fromhex(stock.SETUP_SHA),bytes.fromhex(stock.TSE_SHA),2)
                and runtime.storage_mode()==3,"Corrupt record opened")
        return {"event":kind,"result":"fault"}
    require(runtime.start_case(None,bytes.fromhex(stock.SETUP_SHA),bytes.fromhex(stock.TSE_SHA),2),"Missing record init failed")
    a,x=secret("A"),secret("other")
    script={"mismatch":a+"\r"+x+"\r!","Esc":a+"\r\x1b","write-refused":a+"\r"+a+"\r!"}[kind]
    require(runtime.test_keys(C.create_unicode_buffer(script),len(script)),"Test keys unavailable")
    if kind=="write-refused": runtime.set_io(1,0)
    require(runtime.action(0)!=0 and not runtime.observe_result(record,m) and runtime.storage_mode()==0 and
            runtime.label_now(1)=="Ai Tweaker 密码 [未设置]" and not m[4] and m[1]==int(kind=="write-refused"),
            "Failed enrollment changed storage or UI")
    require("Current password:" not in runtime.test_text(),"First enrollment asked for an old password")
    if kind=="write-refused":
        require("could not be verified" in runtime.test_text() and "remains locked" not in runtime.test_text(),
                "A refused first enrollment reported the wrong access state")
    dialogs=runtime.test_dialogs()
    require(runtime.dispatch_navigation(1,0x2713) and runtime.test_dialogs()==dialogs,"Default entry started a dialog")
    return {"event":kind,"result":"still password-free","SetVariable_calls":m[1]}


def run_tests(base, tree, env, zig, qemu, legacy):
    import build as selection
    temp=tree/"fixture-source"; temp.mkdir()
    fixture=temp/"host_fixture.c"
    fixture.write_bytes((SELECTION/"tests/host_fixture.c").read_bytes().replace(b"\r\n",b"\n"))
    selection.run(["git","apply","--no-index","--whitespace=nowarn",HERE/"fixture.patch"],temp,env)
    shutil.copyfile(HERE/"fixture.inc",temp/"fixture.inc")
    # Includes resolve against the actual archive, also in an independent source checkout.
    nav=base/"integration05/nav_fixture.c"; shutil.copyfile(HERE/"nav_fixture.c",nav)
    host=run_suite(base,tree,env,zig,fixture,(nav,),("navigation",))
    target=tree/"host-cases"
    dll=target/"offline-selection-tests.dll"
    cases=[json.loads(run([sys.executable,"-B",__file__,"first",dll,name],target,env))
           for name in ("mismatch","Esc","write-refused","corrupt-existing")]
    print("Host mutation and upgrade-input checks passed",flush=True)
    sys.path.insert(0,str(BASE/"tests/ovmf"))
    import run_ovmf as ovmf
    qemu=Path(qemu).resolve(strict=True)
    code=qemu.parent/"share/edk2-x86_64-code.fd"; template=qemu.parent/"share/edk2-i386-vars.fd"
    ovmf.checked_file(code,ovmf.CODE_HASH); ovmf.checked_file(template,ovmf.VARS_HASH)
    def array(name, data):
        return "static const uint8_t "+name+"[]={"+",".join(map(str,data))+"};\n"
    inputs="".join('#define PW'+name+' L"'+secret(alias)+'"\n' for name,alias in (("A","A"),("B","B"),("X","other")))
    inputs+=array("legacy_record",legacy)+array("setup_sha",bytes.fromhex(stock.SETUP_SHA))+array("tse_sha",bytes.fromhex(stock.TSE_SHA))
    (target/"guest_inputs.h").write_text(inputs,encoding="ascii")
    guest=base/"integration05/guest.c"; shutil.copyfile(HERE/"guest.c",guest)
    obj=target/"guest.obj"; compile_source(zig,guest,obj,[base/"integration05",target],target,env)
    esp=tree/"esp"; loader=esp/"EFI/BOOT/BOOTX64.EFI"; loader.parent.mkdir(parents=True)
    objects=[aggregate_object(base,k) for k in host["production_objects_from_firmware_link"]]
    run([zig,"lld-link","/subsystem:efi_application","/entry:efi_main","/nodefaultlib","/machine:x64",
         "/dynamicbase","/fixed:no","/nxcompat","/timestamp:0","/opt:ref","/out:"+str(loader),
         obj,target/"host_fixture.obj",target/"console.obj",target/"nav_fixture.obj",*objects],target,env)
    variables=tree/"VARS.fd"; shutil.copyfile(template,variables)
    phases=("blank_enroll_change","restart_clear","cleared","legacy_upgrade")
    results=[]
    previous=ovmf.VARS_HASH
    for index,name in enumerate(phases):
        event=ovmf.boot(qemu,code,variables,esp,tree,env,index,640,phases)
        require(event["vars_before_sha256"]==previous,"A boot used a different writable VARS")
        previous=event["vars_after_sha256"]
        results.append({"boot":name,"checks":event["checks"],"guest_exit":event["guest_exit"]})
    ovmf.checked_file(template,ovmf.VARS_HASH)
    return {"host_callback_regression":host,"first_enrollment_negative_tests":cases,
            "ovmf":{"scope":"Synthetic role, page observations, HII string service and keyboard; linked firmware callback, navigation, UI and record code; real OVMF pflash across four separate QEMU processes.",
                    "clean_template_sha256":ovmf.VARS_HASH,"ovmf_code_sha256":ovmf.CODE_HASH,
                    "qemu_sha256":ovmf.sha(qemu),"test_loader_sha256":ovmf.sha(loader),
                    "contiguous_writable_vars_hash_chain":True,
                    "legacy_record_issued_by_control_objects":True,"legacy_fixture_sha256":sha(legacy),"boots":results}}


if __name__=="__main__":
    if sys.argv[1]=="legacy":
        dll=C.CDLL(sys.argv[2]); out=(C.c_ubyte*128)()
        dll.mint_legacy.argtypes=[C.c_void_p,C.c_size_t,C.c_void_p]
        a=secret("A").encode()
        require(dll.mint_legacy(a,len(a),out),"Unmodified firmware core failed to mint a V1 credential")
        print(bytes(out).hex())
    else:
        print(json.dumps(first_attempt(Path(sys.argv[2]),sys.argv[3])))

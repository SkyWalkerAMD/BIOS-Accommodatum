"""Exercise factory-empty and previously enrolled pflash with the delivered A5710 policy library."""
import argparse
import json
import re
import secrets
import shutil
import sys
import tempfile
from pathlib import Path
from build_subpage import BOARD, DEFAULT_INPUT, HERE, LIB, compile_flags, compiler_environment, tool
from build_oem import c_profile, profile_from_setup
from verify_baseline import digest, require, stock_cap, unpack_setup
sys.path.insert(0,str(BOARD/"qa"))
from ovmf_records import CREDENTIAL, active_variables, verify_disabled, verify_enabled
from qemu_console import VirtualConsole


FAILED_CHANGES = (
    "REJECT_USER", "REJECT_UNKNOWN", "REJECT_WRONG_CURRENT", "REJECT_MISMATCH",
    "ESC_CURRENT", "ESC_NEW", "ESC_CONFIRM", "ROLE_LOST_AFTER_CURRENT",
    "ROLE_LOST_AFTER_CONFIRM", "OVMF_REJECTED_WRITE",
)


def expected_checks(origin, boot):
    if boot == 1:
        fresh = ["DEFAULT", "ENROLL_MISMATCH", "ENROLL_ESC_NEW", "ENROLL_ESC_CONFIRM"]
        return (fresh if origin == "new" else []) + ["ENROLLED_A", "REENTER_A"]
    if boot == 2:
        checks = ["RECORD", "EXISTING_A"]
        for change in FAILED_CHANGES:
            checks.extend(["FAILURE_PRESERVES_A", "FAILURE_REENTRY", change])
        return checks + ["ROTATE", "RELOCK", "SESSION_RELOCK"]
    if boot == 3:
        return ["RECORD", "COLD_A_REFUSED", "COLD_B_ACCEPTED", "CLEAR_WRONG", "CLEAR"]
    return ["RECORD", "CLEARED_BOOT"]


def run(stock, library, zig, qemu, code, blank, work):
    require(CREDENTIAL not in active_variables(blank), "OVMF VARS template is already enrolled")
    env=compiler_environment(zig,work)
    (work/"sage_profile.h").write_bytes(c_profile(profile_from_setup(unpack_setup(stock_cap(stock)))).encode())
    flags=compile_flags(zig,work)
    tool(zig,"clang",[*flags,"-c","vm.c","-o",work/"vm.obj"],BOARD/"ui",env)
    old_lib=BOARD/"oem-integration/W890-SAGE-0603-AiTweaker-OEM.lib"
    library_hashes={}
    for name,lib,extra in (("new",library,["-DW890_SUBPAGE_0603"]),("legacy",old_lib,[])):
        data=lib.read_bytes()
        library_hashes[name]=digest(data)
        if name=="legacy":
            require(library_hashes[name]=="9ebb29366ffc863ffb90332206f9222469d3555cc905bdfe8c157fa410f87204",
                    "Unexpected pre-upgrade OEM library")
        private_lib=work/(name+"-policy.lib")
        private_lib.write_bytes(data)
        tool(zig,"clang",[*flags,*extra,"-c","qa_owner.c","-o",work/"qa.obj"],HERE,env)
        tool(zig,"lld-link",["/subsystem:efi_application","/entry:efi_main","/nodefaultlib","/machine:x64",
                             "/dynamicbase","/timestamp:0","/out:"+name+".efi","vm.obj","qa.obj",private_lib],work,env)
    boots=[]
    for origin in ("new", "legacy"):
        a,b=secrets.token_hex(8),secrets.token_hex(8)
        require(a!=b,"Input collision")
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            tmp=Path(tmp)
            pflash=tmp/"vars.fd"
            shutil.copyfile(blank,pflash)
            for boot in range(1,5):
                name=origin if boot==1 else "new"
                with VirtualConsole(qemu,code,pflash,work/(name+".efi"),tmp/str(boot)) as guest:
                    guest.wait("QA_INPUT_OLD")
                    guest.password(a)
                    guest.wait("QA_INPUT_NEW")
                    guest.password(b)
                    result=guest.wait_any("QA_LIB_OK","QA_LIB_FAILED")
                    log=guest.debug.read_bytes()
                    require(result=="QA_LIB_OK","OVMF failure: "+str(re.findall(rb"(?m)^FAIL_[A-Z_]+",log)))
                require(not any(s.encode() in log+guest.serial.read_bytes() for s in (a,b)),"Test password in log")
                markers=re.findall(r"(?m)^OK_([A-Z_]+)\r?$",log.decode("ascii",errors="replace"))
                values=active_variables(pflash)
                if boot<3:
                    verify_enabled(values,a if boot==1 else b,boot)
                else:
                    verify_disabled(values,3)
                require(markers==expected_checks(origin,boot),
                        f"{origin} boot {boot}: unexpected or missing guest markers {markers}")
                boots.append({"enrollment_library":origin,"boot":boot,"checks":markers,
                              "independent_128_byte_pflash_readback":True,"generation":min(boot,3)})
                print(origin,boot,markers[-1],flush=True)
    return {"board":"A5710","stock_cap_sha256":digest(stock_cap(stock)),
            "policy_sha256":library_hashes["new"],"legacy_library_sha256":library_hashes["legacy"],
            "ovmf_code_sha256":digest(code.read_bytes()),"blank_vars_sha256":digest(blank.read_bytes()),
            "unit":"8 independent QEMU processes, two private OVMF variable images, four boots per image",
            "fixture":"OVMF test owner supplies logged-in role, modal answers and page events. Native runtime variable services.",
            "successful_commit":"Action confirmation issues one SetVariable and compares the following GetVariable with all 128 submitted bytes before returning success.",
            "write_refusal":"OVMF SetVariable returns EFI_INVALID_PARAMETER for injected runtime-only attributes.",
            "failed_rotation_cases":FAILED_CHANGES,
            "boots":boots,"physical_machine":False}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--stock",type=Path,default=DEFAULT_INPUT)
    for option in ("library","zig","qemu","code","blank","work","report"):
        p.add_argument("--"+option,type=Path,required=True)
    a=p.parse_args()
    result=run(*(i.resolve() for i in (a.stock,a.library,a.zig,a.qemu,a.code,a.blank,a.work)))
    a.report.write_bytes((json.dumps(result,indent=2)+"\n").encode())

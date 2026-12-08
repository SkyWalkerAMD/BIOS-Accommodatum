"""Check the production navigation and poll wrappers against the SAGE 1904 browser ordering."""
import argparse
import _ctypes
import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
CASES = [
    ("blank_regular_entry_repaint", 0, 2),
    ("protected_regular_entry_repaint", 1, 2),
    ("wrong_password_direct_tab_keeps_origin", 1, 1),
    ("original_exit_veto_preserves_existing_visit", 1, 2),
    ("ignored_initial_denial_prompts_once", 1, 1),
    ("accepted_exit_requires_fresh_authentication", 2, 2),
    ("protected_child_in_same_domain", 1, 3),
    ("original_entry_veto_discards_target_approval", 2, 1),
    ("protected_cross_domain_veto_preserves_origin", 3, 2),
    ("wrong_password_for_tab_selected_inside_poll", 1, 1),
    ("vetoed_new_ordinary_page_preserves_history", 1, 2),
    ("vetoed_new_protected_child_preserves_history", 1, 2),
]


class Outcome(ctypes.Structure):
    _fields_ = [(k,ctypes.c_int) for k in (
        "prompts","granted","index","accepted","redirects","history_count","intact_prefix"
    )]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def confirm_readback(capsule, report_file, build):
    manifest=json.loads(report_file.read_text(encoding="utf-8"))
    digest=sha(capsule)
    if digest!=manifest["sha256"] or capsule.stat().st_size!=manifest["bytes"]:
        raise ValueError("The candidate and capsule readback manifest differ")
    component_outputs={
        "Setup":build/"guard/build/Setup.native-gate.UNSIGNED.review.efi",
        "AMITSE":build/"guard/build/AMITSE.native-gate.UNSIGNED.review.efi",
        "Provider":build/"provider/build/AiTweakerNativeProvider1904.UNSIGNED.review.efi",
    }
    checked={}
    for name, artifact in component_outputs.items():
        recovered=build/"uefiextract-output"/name/"body.bin"
        digest_in_cap=sha(recovered)
        if digest_in_cap!=manifest["components"][name]["sha256"] or sha(artifact)!=digest_in_cap:
            raise ValueError("Build and readback differ for "+name)
        checked[name]=digest_in_cap
    return dict(sha256=digest,bytes=capsule.stat().st_size,
                build_and_uefiextract_components=checked)


def check(source, provider, work, zig):
    code = (source/"gate.c").read_text(encoding="utf-8")
    wrappers = code[code.index("ES EA gate_navigation("):code.index("uint64_t EA gate_loop(")]
    for before, after in (("(gate_base()+0x11fbc)", "native_nav"), ("(gate_base()+0x34b2c)", "native_poll")):
        if wrappers.count(before)!=1:
            raise ValueError("Unexpected native call site: "+before)
        wrappers=wrappers.replace(before,after)
    (work/"dispatch-under-test.inc").write_text(wrappers, encoding="utf-8")
    state=code[code.index("static uint32_t state("):code.index("static uint32_t crc32(")]
    (work/"state-under-test.inc").write_text(state, encoding="utf-8")
    env=dict(os.environ,TMP=str(work),TEMP=str(work),TMPDIR=str(work),ZIG_GLOBAL_CACHE_DIR=str(work/"zig-global"),
             ZIG_LOCAL_CACHE_DIR=str(work/"zig-local"),PYTHONDONTWRITEBYTECODE="1")
    dll=work/"dispatch.dll"
    cc=[str(zig),"clang","-target","x86_64-unknown-windows-msvc","-nostdinc","-isystem",str(zig.parent/"lib/include"),
        "-I",str(work),"-fshort-wchar","-ffreestanding","-fno-builtin","-std=c11","-O2","-Wall",
        "-Werror","-Wno-unused-function","-c"]
    objects=[]
    bridge=HERE/"page_dispatch_check.c"
    for label, unit, headers, flags in (
        ("dispatch",bridge,source,[]), ("provider",bridge,provider,["-DBUILD_PROVIDER_FIXTURE"]),
        ("password-core",provider/"password_core.c",provider,[]),
        ("password-crypto",provider/"password_crypto.c",provider,[]),
    ):
        obj=work/(label+".obj")
        subprocess.run([*cc,"-I",str(headers),*flags,str(unit),"-o",str(obj)],cwd=work,env=env,check=True)
        objects.append(str(obj))
    subprocess.run([str(zig),"lld-link","/dll","/noentry","/nodefaultlib","/timestamp:0","/machine:x64",
                    "/export:run_case","/out:"+str(dll),*objects],cwd=work,env=env,check=True)
    library=ctypes.CDLL(str(dll))
    library.run_case.argtypes=(ctypes.c_uint,ctypes.POINTER(Outcome))
    library.run_case.restype=None
    results=[]
    for i,(name,prompts,index) in enumerate(CASES):
        o=Outcome()
        library.run_case(i,ctypes.byref(o))
        expected_grant=name!="blank_regular_entry_repaint" and index in (2,3)
        result=dict(case=name,expected_prompts=prompts,observed_prompts=o.prompts,expected_page=index,
                    observed_page=o.index,expected_grant=expected_grant,observed_grant=bool(o.granted),
                    forwarded_last_render=bool(o.accepted))
        passed=o.prompts==prompts and o.index==index and bool(o.accepted) and bool(o.granted)==expected_grant
        if name.endswith("preserves_history"):
            result.update(expected_history_records=2,observed_history_records=o.history_count,
                          original_prefix_unchanged=bool(o.intact_prefix))
            passed=passed and o.history_count==2 and bool(o.intact_prefix)
        result["passed"]=passed
        results.append(result)
    _ctypes.FreeLibrary(library._handle)
    inputs={"guard/"+n:sha(source/n) for n in ("gate.c","gate.h","visit.inc")}
    inputs.update({"provider/"+n:sha(provider/n) for n in ("provider.c","provider.h","password_core.c","password_crypto.c")})
    return dict(actor="Windows source-linked guard and Provider fixture",hardware=False,
                stock_order="AMITSE BrowserLoop 0xe1b8 ignores the initial 0x626c notification result, polls 0x34b2c, checks the proposed index and 0x32264 veto, then dispatches rendering and input.",
                boundaries="Application indices, OEM vetoes, session ownership, and password-dialog outcomes are fixtures. The compiled access-control code handles preparation, acceptance, cancellation, and grants.",
                inputs=inputs,results=results,
                passed=all(item["passed"] for item in results))


def main():
    root=Path.cwd()
    cache=root/".tmp-codex/W790E-SAGE-SE"
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source",required=True,type=Path,help="compiled guard/source directory")
    parser.add_argument("--provider",type=Path,help="matching provider/source directory")
    parser.add_argument("--cap",type=Path,help="also confirm the candidate hash and its extracted component hashes")
    parser.add_argument("--readback",type=Path,default=HERE.parent/"readback.json")
    parser.add_argument("--out",type=Path,default=HERE/"page-dispatch-result.json")
    parser.add_argument("--work",type=Path,default=cache/"optional-dispatch")
    parser.add_argument("--zig",type=Path,default=cache/"tools/zig-x86_64-windows-0.14.1/zig.exe")
    args=parser.parse_args()
    work=args.work.resolve()
    if ".tmp-codex" not in work.parts or work.drive.upper()=="C:":
        raise ValueError("Expected an F-drive project scratch directory")
    work.mkdir(parents=True,exist_ok=True)
    source=args.source.resolve()
    provider=args.provider.resolve() if args.provider else source.parents[1]/"provider"/"source"
    with tempfile.TemporaryDirectory(dir=work) as scratch:
        result=check(source,provider,Path(scratch),args.zig.resolve())
    if args.cap:
        result["candidate"]=confirm_readback(args.cap,args.readback,source.parents[1])
    args.out.write_text(json.dumps(result,indent=2)+"\n",encoding="utf-8",newline="\n")
    for test in result["results"]:
        print(test["case"],test["observed_prompts"],test["observed_page"],test["passed"])
    return 0 if result["passed"] else 1


if __name__=="__main__":
    raise SystemExit(main())

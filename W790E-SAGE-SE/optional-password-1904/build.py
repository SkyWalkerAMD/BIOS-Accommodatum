"""Rebuild the optional Ai Tweaker password for ASUS Pro WS W790E-SAGE SE 1904."""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
sys.path[:0] = [str(BOARD / "capsule-1904"), str(BOARD / "native-path-1904")]
import rebuild
import probe

fw = rebuild.fw
PINNED_STOCK = fw.STOCK
NAME = "PWW790SG.CAP"


def label_owner_calls(cc, work, env):
    """Add map labels immediately after the compiler's Begin/End calls. No executable bytes change."""
    zig = cc[0]
    source = Path(cc[-3])
    obj = Path(cc[-1])
    asm = obj.with_suffix(".s")
    subprocess.run([*cc[:-4], "-S", str(source), "-o", str(asm)], check=True, env=env, cwd=work)
    assemble = [zig, "clang", "-target", "x86_64-unknown-windows-msvc", "-c", str(asm), "-o", str(obj)]
    subprocess.run(assemble, env=env, cwd=work, check=True)
    text = asm.read_text()
    start = re.search(r"^gate_loop:.*$", text, re.M).end()
    end = text.index("\n\t.def", start)
    body = text[start:end]
    for offset, label in ((16, "optional_begin_return"), (24, "optional_end_return")):
        pattern = rf"^(\s*callq?\s+\*{offset}\(%[a-z0-9]+\)[^\n]*)$"
        body, count = re.subn(pattern, lambda m: m[0] + f"\n.globl {label}\n{label}:", body, flags=re.M)
        fw.require(count == 1, f"one compiled {label} site")
    asm.write_text(text[:start] + body + text[end:], newline="\n")
    def content(file):
        raw = file.read_bytes()
        sections = {}
        for i in range(struct.unpack_from("<H", raw, 2)[0]):
            at = 20 + i * 40
            name = raw[at:at+8].rstrip(b"\0")
            size, pos = struct.unpack_from("<II", raw, at+16)
            if name in (b".text", b".rdata", b".data"):
                sections[name] = raw[pos:pos+size]
        return sections
    original = content(obj)
    subprocess.run(assemble, env=env, cwd=work, check=True)
    fw.require(original.get(b".text") and content(obj) == original, "owner labels changed object bytes")


def stage(work, source, stock, env):
    rebuild.stage_builders(source, work, env)
    for folder in ("guard/source", "provider/source"):
        for p in (work / folder).iterdir():
            data = p.read_bytes().replace(b"\r\r\n", b"\n").replace(b"\r\n", b"\n")
            p.write_bytes(data)
    git_env = dict(env, GIT_CEILING_DIRECTORIES=str(work.parent))
    subprocess.run(["git", "apply", "--whitespace=nowarn", str(HERE / "firmware.patch")], cwd=work, env=git_env, check=True)
    modules = fw.modules(stock, stock=True)
    inputs = work / "analysis/modules"
    inputs.mkdir(parents=True)
    for name, pe in modules.items():
        (inputs / (name + ".efi")).write_bytes(pe)
    builder = work / "guard/build_guard.py"
    text = builder.read_text()
    marker = "subprocess.run(cc,check=True,env=env,cwd=ROOT);commands.append(cc)"
    fw.require(text.count(marker) == 1, "frozen guard compiler recipe")
    builder.write_text(text.replace(marker, marker + "\nfrom build import label_owner_calls\nlabel_owner_calls(cc,ROOT,env)"))
    def call(path):
        subprocess.run([sys.executable, "-B", str(path)], cwd=work, env=env, check=True)
    call(builder)
    guard = json.loads((work / "guard/build/build.json").read_bytes())["modules"]
    # Keep the baseline's complete binding generator and its relocation and identity checks.
    binder = source.read("provider/bind_guard.py").decode().replace("\r\r\n", "\n").replace("\r\n", "\n")
    binder = binder.replace("import pefile,capstone", "import pefile")
    binder = binder.replace("HERE.parent/'native12_safety_review/implementation'", "HERE.parent/'guard'")
    start = binder.index("        cs=capstone.")
    end = binder.index("        for key in ['context_head_rva'", start)
    binder = binder[:start] + """        end=min(v for k,v in sy.items() if v>start and k not in ('optional_begin_return','optional_end_return'))
        for which,offset in [('begin',16),('end',24)]:
            after=sy['optional_'+which+'_return']
            assert start<after<end
            tail=pe.get_data(after-4,4)
            direct=tail[1]==255 and tail[2]&0xf8==0x50 and tail[2]&7!=4
            sib=tail[:3]==bytes((255,0x54,0x24))
            assert (direct or sib) and tail[-1]==offset
            record[which+'_return_rva']=after
""" + binder[end:]
    (work / "provider/bind_guard.py").write_text(binder, encoding="utf8")
    call(work / "provider/bind_guard.py")
    call(work / "provider/build_state.py")
    call(work / "provider/build_driver.py")
    parts = {n: (work / "guard" / row["path"]).read_bytes() for n,row in guard.items()}
    parts["Provider"] = (work / "provider/build/AiTweakerNativeProvider1904.UNSIGNED.review.efi").read_bytes()
    return parts, guard


def executable(ffs):
    package = ffs[24:]
    if package[3] == 2:
        package = fw.unpack_lzma(package)
    pe, = [value[4:] for kind,value in fw.sections(package) if kind == 0x10]
    fw.require(pe.startswith(b"MZ"), "missing PE32 section")
    return pe


def build(work, args):
    import pefile
    fw.require(pefile.__version__ == "2024.8.26", "known pefile package")
    stock = rebuild.stock_bytes(args.stock)
    fw.require(fw.sha(args.source.read_bytes()) == rebuild.SOURCE_ARCHIVE, "frozen W790E source")
    env = dict(os.environ, TMP=str(work), TEMP=str(work), TMPDIR=str(work), PYTHONDONTWRITEBYTECODE="1",
               PIP_CACHE_DIR=str(work/"pip"), UV_CACHE_DIR=str(work/"uv"), NATIVE12_ZIG=str(args.zig.resolve()),
               PYTHONPATH=os.pathsep.join((str(HERE),str(args.pydeps.resolve()))))
    with zipfile.ZipFile(args.source) as source:
        parts, guard = stage(work, source, stock, env)
    sys.path.insert(0, str(work))
    import build_asus_review as fmt
    import inject_ovmf as volume
    import verify_capsule_static as parser
    image = rebuild.assemble(stock, parts, fmt, volume, outer_filter=dict(fmt.FILTER, pb=0))
    links = (work/"provider/build/provider.map").read_text()
    pe = pefile.PE(data=parts["Provider"])
    def symbol(name):
        values = re.findall(r"^\s*\w+:\w+\s+" + re.escape(name) + r"\s+([0-9A-Fa-f]{16})\s", links, re.M)
        fw.require(len(values)==1, "unique Provider symbol " + name)
        return hex(int(values[0],16)-pe.OPTIONAL_HEADER.ImageBase)
    output = args.out.resolve()
    output.mkdir(parents=True, exist_ok=True)
    cap = output / NAME
    staged = work / NAME
    staged.write_bytes(image)
    def inspect(path):
        actual = path.read_bytes()
        header = parser.parse_capsule(actual)
        fw.require(actual == image and actual[:4096] == stock[:4096] and len(actual) == 67112960, "complete CAP")
        for marker in (b"Pro WS W790E-SAGE SE\0", b"PWW790SG.CAP", b"$FID"):
            fw.require(actual.count(marker)==stock.count(marker)==1 and
                       actual.index(marker)==stock.index(marker), "factory board marker")
        fid = actual.index(b"$FID")
        fw.require(actual[fid:fid+120]==stock[fid:fid+120] and actual[fid+38:fid+44]==b"19\x0004\x00",
                   "factory 1904 firmware ID")
        changed = [a["index"] for a in header["regions"] if
                   actual[a["cap_offset"]:a["cap_offset"]+a["size"]]!=stock[a["cap_offset"]:a["cap_offset"]+a["size"]]]
        fw.require(changed == [13], "changed ROM area")
        files = probe.source_files(fw, actual)
        for name, data in files.items():
            fw.require(executable(data) == parts[name], name + " differs from compiler output")
        original_hii = fw.resources(fw.modules(stock,stock=True)["Setup"])[0]
        hii = fw.resources(executable(files["Setup"]))[0]
        menu = rebuild.read_menu_file(actual, fmt, volume)
        fw.require(hii == original_hii and menu == rebuild.read_menu_file(stock, fmt, volume), "original menu resources")
        signatures = {n: {k:v["valid"] for k,v in rebuild.verify_signatures(data,parser).items()}
                      for n,data in (("stock",stock),("candidate",actual))}
        fw.require(all(signatures["stock"].values()) and signatures["candidate"] ==
                   {"firmware_signature":False,"certificate_signature":True}, "two-layer signature control")
        return {"board":"ASUS Pro WS W790E-SAGE SE","version":"1904","base_commit":"95829ced1b596fbe9c35aa63bd7ae3cc775f69af",
                "file":NAME,"bytes":len(actual),"sha256":fw.sha(actual),"body_bytes":len(actual)-4096,
                "status":"FlashBack 实板测试候选，受理待测",
                "body_sha256":fw.sha(actual[4096:]),"stock_sha256":fw.sha(stock),"header_equal_to_stock":True,
                "changed_rom_areas":changed,"signatures":signatures,
                "components":{n:{"bytes":len(v),"sha256":fw.sha(v)} for n,v in parts.items()},
                "menu_resources":{"Setup_HII":fw.sha(hii),"AMITSESetupData":fw.sha(menu)},
                "setup_callback_rva":guard["Setup"]["payload_symbols"]["gate_callback"],
                "setup_route_rva":guard["Setup"]["payload_symbols"]["gate_route"],
                "provider_symbols":{k:symbol(k) for k in ("setup_hii","manager_state")},
                "firmware_patch_sha256":fw.sha((HERE/"firmware.patch").read_bytes()),
                "hardware_tested":False}
    inspect(staged)
    recovery = BOARD/"recovery-1904"/NAME
    fw.require(not recovery.exists() or recovery.read_bytes()==stock, "recovery file differs")
    recovery.parent.mkdir(parents=True,exist_ok=True)
    if not recovery.exists():
        rebuild.atomic_write(recovery,stock)
    if cap.exists():
        fw.require(cap.read_bytes()==image,"different existing candidate: use a new --out")
    else:
        os.replace(staged,cap)
    result = inspect(cap)
    result["independent_extraction"] = rebuild.independent_extract(args.extractor, work, cap, parts,
                                           rebuild.read_menu_file(stock,fmt,volume),env)
    (output.parent/"readback.json").write_text(json.dumps(result,indent=2)+"\n",encoding="utf8",newline="\n")
    print(cap, result["sha256"])


def main():
    root = Path.cwd()
    cache = root/".tmp-codex/W790E-SAGE-SE"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock",type=Path,default=root/"local/BIOS-build-inputs/required-build-baselines.zip")
    parser.add_argument("--source",type=Path,default=root/"local/BIOS-private-current-evidence/W790E-SAGE-SE/INTERNAL-source-and-evidence.zip")
    parser.add_argument("--extractor",type=Path,default=root/"local/BIOS-build-inputs/tools/UEFIExtract_NE_A75_win64.zip")
    parser.add_argument("--zig",type=Path,default=cache/"tools/zig-x86_64-windows-0.14.1/zig.exe")
    parser.add_argument("--pydeps",type=Path,default=cache/"tools/pefile-2024.8.26")
    parser.add_argument("--out",type=Path,default=HERE/"candidate")
    parser.add_argument("--work",type=Path,default=cache/"optional-1904/build")
    args=parser.parse_args()
    fw.require(__debug__ and not os.environ.get("PYTHONOPTIMIZE"),"baseline checks require assertions")
    work=args.work.resolve()
    fw.require(".tmp-codex" in work.parts and (os.name!="nt" or work.drive.upper()!="C:"),"project cache")
    work.mkdir(parents=True,exist_ok=True)
    sys.path.insert(0,str(args.pydeps.resolve()))
    build(Path(tempfile.mkdtemp(prefix="run-",dir=work)),args)


if __name__=="__main__":
    main()

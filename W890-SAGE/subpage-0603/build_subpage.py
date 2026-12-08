"""Build the A5710 Security REF, companion page directory and independently owned DXE form."""
import argparse
from pathlib import Path
import struct
import subprocess
import sys
from uuid import UUID

HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
MENU = BOARD / "native-menu-0603"
for path in (BOARD, MENU, BOARD/"capsule-menu-0603"):
    sys.path.insert(0, str(path))
from build_menu import form_end, length_header, setup_resource_image
from build_oem import VFR_SHA, compile_flags, tool, c_profile, profile_from_setup
from build import compiler_environment
from build_review import make_file
from native.verify_native import DEFAULT_INPUT, artifacts, native_pages, u16, u24, u32
from verify_baseline import digest, require
from verify_menu import directory, packages

CHILD = UUID("a5710603-7be5-46e1-b8c7-241d3629a202")
DRIVER = UUID("aa0c22a7-52bb-4d69-8eef-f5f79e3e7c20")
DB = UUID("ef9fc172-a1b2-4693-b327-6d32fc416042")
HII_STRING = UUID("0fd96974-23aa-4cdc-b9cb-98d17750322a")
SECURITY, LINK, FORM, ACTION = 0x271d, 0x70f2, 0x7001, 0x70f4
PE, SPF, EFI, FFS = ("A5710-0603-Security-REF.pe", "A5710-0603-Subpage.spf",
                     "A5710-0603-AiTweakerSubpage.efi", "A5710-0603-AiTweakerSubpage.ffs")
PROBE = "A5710-0603-SubpageCounter.efi"
LIB = "A5710-0603-SubpagePolicy.lib"
LABELS = {
    "en-US": ("English", "Ai Tweaker password", "Select to manage the Ai Tweaker password.",
              "Set or change Ai Tweaker password", "Not set", "Set", "Status unavailable"),
    "zh-chs": ("简体中文", "Ai Tweaker 密码", "选择以管理 Ai Tweaker 独立密码。",
               "设置或更改 Ai Tweaker 密码", "未设置", "已设置", "状态不可用"),
}


def strings(language, texts):
    tag = language.encode() + b"\0"
    start = 46 + len(tag)
    blocks = b"".join(b"\x14"+(s+"\0").encode("utf-16-le") for s in texts) + b"\0"
    return length_header(bytes(3)+b"\x04"+struct.pack("<II", start, start)+bytes(32)+b"\x01\0"+tag+blocks)


def child_package(forms):
    body = forms + b"".join(strings(lang, labels) for lang, labels in LABELS.items()) + bytes.fromhex("040000df")
    return DRIVER.bytes_le + struct.pack("<I", 20+len(body)) + body


def section(kind, data):
    return (4+len(data)).to_bytes(3, "little") + bytes([kind]) + data


def driver_file(image):
    depex = section(0x13, b"\x02"+DB.bytes_le+b"\x02"+HII_STRING.bytes_le+b"\x03\x08")
    body = depex + bytes(-len(depex)%4) + section(0x10, image)
    return make_file(DRIVER.bytes_le + bytes.fromhex("00 aa 07 00 00 00 00 f8"), body)


def rebuild_menu(setup, stock, child_forms, menu_inputs=MENU):
    hii = (menu_inputs/"A5710-0603-Setup.hii").read_bytes()
    paired = (menu_inputs/"A5710-0603-AMITSESetupData.spf").read_bytes()
    require(digest(hii) == "9b004f26047f366d4291bb9527778457cd3c37d2bff44cbe8de55f359d8b1744" and
            digest(paired) == "a747572558f16477301ef31c05d47051bfb9c0b63932ed92da1354fa45bbbfe4",
            "Wrong A5710 native-menu-0603 inputs")
    forms, *languages, end = packages(hii)
    at = form_end(forms, SECURITY) - 17
    require(forms[at:at+2] == b"\x0c\x8f" and u16(forms, at+6) == LINK, "Expected the qualified ACTION")
    old_prompt, old_help = struct.unpack_from("<HH", forms, at+2)
    published = bytearray(paired)
    sections, pages = directory(paired)
    _, table, controls, variables, sizes, extras, owners, _ = sections
    source_page, = [p for p in pages if p[:2] == (1, SECURITY)]
    link_row = source_page[3][-1]
    template, = [r for p in native_pages(stock) if p["owner"] == 1 and p["form"] == 0x2714
                 for r in p["controls"] if u16(stock, r+12) == 0x056b]
    link = bytearray(stock[template:template+64])
    # Add status-specific parent titles to the same qualified string packages.
    # The initial title is truthful before the driver's first successful state lookup.
    new_langs = []
    for pkg in languages:
        lang = pkg[46:pkg.index(0, 46)].decode()
        title = LABELS.get(lang, LABELS["en-US"])[1]
        extra = b"\x21\x01\0" if lang == "x-UEFI-AMI" else b"\x14"+(title+"\0").encode("utf-16-le")
        new_langs.append(length_header(pkg[:-1]+extra+b"\0"))
    prompt = old_help+1
    ref = b"\x0f\x21" + struct.pack("<HHHHHBHH", prompt, old_help, LINK, 0, 0xffff, 0, FORM, 0) + CHILD.bytes_le
    new_forms = length_header(forms[:at]+ref+forms[at+17:])
    body = new_forms + b"".join(new_langs) + end
    image = setup_resource_image(setup, hii[:16]+struct.pack("<I",20+len(body))+body)
    delta = len(ref)-17
    for row in {r for owner, _, _, rows in pages if owner == 1 for r in rows}:
        off, rel = struct.unpack_from("<Qq", paired, row+40)
        new = off+(delta if off > at else 0)
        condition = off+rel+(delta if off+rel > at else 0)
        struct.pack_into("<Qq", published, row+40, new, condition-new)
    for pos, value in ((12,LINK), (22,u16(paired,link_row+22)), (32,old_help),
                       (36,len(source_page[3])-1), (60,prompt)):
        struct.pack_into("<H", link, pos, value)
    struct.pack_into("<Qq", link, 40, at, 0)
    published[link_row:link_row+64] = link
    # Add one page and owner without renumbering any of the factory indices.
    controls_data = bytes(published[controls:variables])
    old_count = len(pages)
    owner_count = u32(paired,owners)
    child_rows = []
    child_offsets = []
    pos = 4
    while pos < len(child_forms):
        opcode, raw_len = child_forms[pos:pos+2]
        if opcode == 0x0c:
            require(u16(child_forms,pos+6) == ACTION, "Unexpected child ACTION")
            row = bytearray(paired[link_row:link_row+64])
            for location,value in ((12,ACTION),(22,old_count),(32,u16(child_forms,pos+4)),
                                   (36,len(child_rows)),(38,owner_count),(60,u16(child_forms,pos+2))):
                struct.pack_into("<H",row,location,value)
            struct.pack_into("<Qq",row,40,pos,0)
            child_offsets.append(len(controls_data)+len(child_rows)*64)
            child_rows.append(bytes(row))
        pos += raw_len & 127
    require(len(child_rows) == 1, "Expected one child action")
    child_page = bytearray(32)
    struct.pack_into("<HHHHHH",child_page,8,owner_count,FORM,0,2,old_count,0)
    struct.pack_into("<I",child_page,28,len(child_offsets))
    child_page.extend(struct.pack("<I",child_offsets[0]))
    child_page.extend(bytes(-len(child_page)%8))
    first = pages[0][2]
    offsets = [p[2]+8 for p in pages]+[controls+8]
    page_data = struct.pack("<I",len(offsets))+struct.pack(f"<{len(offsets)}I",*offsets)
    page_data += bytes(first+8-table-len(page_data)) + bytes(published[first:controls]) + child_page
    size_data = bytearray(published[sizes:extras])
    struct.pack_into("<I",size_data,0,len(new_forms))
    size_data.extend(struct.pack("<II",len(child_forms),0xa571))
    entries = [paired[owners+u32(paired,owners+4+4*i):owners+u32(paired,owners+4+4*i)+20]
               for i in range(owner_count)]
    entries.append(CHILD.bytes_le+struct.pack("<I",0xa571))
    owner_header = 4+4*len(entries)
    owner_data = struct.pack("<I",len(entries))+b"".join(struct.pack("<I",owner_header+20*i)
                for i in range(len(entries)))+b"".join(entries)
    result = bytearray(published[:table])
    for field,data in ((0x2c,page_data),(0x30,controls_data+b"".join(child_rows)),
                       (0x34,published[variables:sizes]),(0x38,size_data),(0x3c,published[extras:owners]),
                       (0x40,owner_data)):
        struct.pack_into("<I",result,field,len(result))
        result.extend(data)
    struct.pack_into("<I",result,0x44,len(result))
    directory(bytes(result))
    return image, result


def build(stock, zig, vfr, work, out, menu_inputs=MENU):
    setup, pages, _ = artifacts(stock)
    env = compiler_environment(zig, work)
    require(digest(vfr.read_bytes()) == VFR_SHA, "Wrong VfrCompile")
    (work/"Child.vfr").write_bytes((HERE/"Child.vfr").read_bytes().replace(b"\r\n",b"\n"))
    subprocess.run([vfr, "-n", "-w", "-b", "-o", ".", "Child.vfr"],cwd=work,env=env,check=True)
    forms=(work/"Child.hpk").read_bytes()
    pkg=child_package(forms)
    (work/"child_package.inc").write_text(",".join(map(str,pkg)),encoding="ascii")
    (work/"sage_profile.h").write_bytes(c_profile(profile_from_setup(setup)).encode("ascii"))
    flags = [*compile_flags(zig,work),"-DW890_SUBPAGE_0603","-ffunction-sections","-I",BOARD/"ui"]
    objects = []
    for source in (BOARD/"password/password_core.c", BOARD/"password/password_crypto.c",BOARD/"password/w890_store.c",
                   BOARD/"ui/gate.c",BOARD/"oem-integration/policy.c"):
        obj = work/(source.stem+".obj")
        tool(zig,"clang",[*flags,"-c",source.name,"-o",obj],source.parent,env)
        objects.append(obj.name)
    (work/LIB).unlink(missing_ok=True)
    tool(zig,"ar",["--format=coff","rcsD",LIB,*objects],work,env)
    tool(zig,"clang",[*flags,"-c","status.c","-o",work/"status.obj"],HERE,env)
    for name,extra in ((EFI,[]),(PROBE,["-DW890_COUNTER_PROBE"])):
        tool(zig,"clang",[*flags,*extra,"-c","counter.c","-o",work/"counter.obj"],HERE,env)
        tool(zig,"lld-link",["/subsystem:efi_boot_service_driver","/entry:efi_main","/nodefaultlib","/machine:x64",
                             "/base:0","/dynamicbase","/opt:ref","/timestamp:0","/out:"+name,"/map:"+name+".map",
                             "counter.obj","status.obj",LIB],work,env)
    pe, spf = rebuild_menu(setup,pages,forms,menu_inputs)
    driver=(work/EFI).read_bytes()
    out.mkdir(parents=True,exist_ok=True)
    for name, blob in ((PE,pe),(SPF,spf),(EFI,driver),(FFS,driver_file(driver)),
                       (LIB,(work/LIB).read_bytes()),(PROBE,(work/PROBE).read_bytes())):
        (out/name).write_bytes(blob)


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--stock",type=Path,default=DEFAULT_INPUT)
    p.add_argument("--menu-inputs",type=Path,default=MENU)
    for option in ("zig","vfr","work","out"):
        p.add_argument("--"+option,required=True,type=Path)
    a=p.parse_args()
    build(*(x.resolve() for x in (a.stock,a.zig,a.vfr,a.work,a.out,a.menu_inputs)))

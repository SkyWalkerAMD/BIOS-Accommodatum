"""Checks against bytes read back from the completed capsule."""
import hashlib
from pathlib import Path
import struct
import sys
from uuid import UUID

from inspect_image import firmware_ids
from verify_history import BOARD, PeImage, require, sha, stock


def execute_menu(module, composition, symbols, forms):
    from inspect_forms import form_items, word
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
    from unicorn.x86_const import (UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8,
                                   UC_X86_REG_R9, UC_X86_REG_RSP, UC_X86_REG_RIP)
    cpu = Uc(UC_ARCH_X86, UC_MODE_64)
    for s in composition["added_sections"]:
        if s["name"] not in (".lk0", ".lk1"):
            continue
        extent = (max(s["virtual_bytes"], s["raw_bytes"]) + 4095) & ~4095
        flags = UC_PROT_READ | (UC_PROT_EXEC if s["name"] == ".lk0" else 0)
        cpu.mem_map(s["rva"], extent, flags)
        cpu.mem_write(s["rva"], module[s["file_offset"]:s["file_offset"] + s["raw_bytes"]])
    ram = 0x60000000
    stop = ram + 0x100000
    stack = stop - 0x1008
    cpu.mem_map(ram, 0x100000, UC_PROT_READ | UC_PROT_WRITE)
    cpu.mem_map(stop, 4096, UC_PROT_READ | UC_PROT_EXEC)
    def call(name, *args):
        cpu.reg_write(UC_X86_REG_RSP, stack)
        cpu.mem_write(stack, struct.pack("<Q", stop))
        for reg, arg in zip((UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9), args):
            cpu.reg_write(reg, arg)
        for n, arg in enumerate(args[4:]):
            cpu.mem_write(stack + 40 + 8*n, struct.pack("<Q", arg))
        cpu.emu_start(symbols[name], stop, timeout=20_000_000, count=50_000_000)
        require(cpu.reg_read(UC_X86_REG_RIP) == stop, "Menu function failed to return")
        return cpu.reg_read(UC_X86_REG_RAX) & 0xffffffff
    tokens, dest, size = ram+0x40000, ram+0x50000, ram+0x90000
    before = sum(op[0] == 0x0c and word(op,6) == 0xffd0 for _, op in form_items(forms))
    require(before == 0, "Factory Forms already include the private change action")
    cpu.mem_write(ram, forms)
    cpu.mem_write(tokens, struct.pack("<6H", *range(0x140f,0x1415)))
    require(call("w890_security_insert", ram,len(forms),tokens,dest,len(forms)+45,size) == 1,
            "Final linked menu writer rejected the original Forms")
    length, = struct.unpack("<Q", cpu.mem_read(size, 8))
    require(length == len(forms)+45, "Unexpected resource size")
    data = bytes(cpu.mem_read(dest, length))
    hits = []
    for parents, op in form_items(data):
        if op[0] == 0x0c and 0xffd0 <= word(op,6) <= 0xffd2:
            require([word(f,2) for f in parents if f[0]==1] == [0x271d] and op[12] == 4, "Wrong owner or flags")
            hits.append(hex(word(op,6)))
    require(hits == ["0xffd0","0xffd1","0xffd2"], "Unexpected or duplicate original private action")
    cpu.mem_write(tokens, stock.FORMSET.bytes_le)
    require(call("w890_classify_form", tokens,0x2713)==1 and call("w890_classify_form", tokens,0x271d)==0,
            "Unexpected Ai Tweaker entry classification")
    require(call("w890_0603_platform_owner")==0, "Offline image unexpectedly provided a platform login")
    closed=[]
    for question in (0xffd0,0xffd1):
        cpu.mem_write(size,b"\xff"*16)
        require(call("w890_0603_current_admin",ram,tokens,question,size)==0 and
                bytes(cpu.mem_read(size,16))==bytes(16), "Unknown platform identity did not close the action")
        closed.append(hex(question))
    return {"security_form": "0x271d", "change_qid_before_publication": before,
            "private_actions": hits, "change_qid_count": hits.count("0xffd0"),
            "generated_forms_sha256_with_test_string_ids": sha(data), "ai_form": "0x2713", "ai_protected": True,
            "linked_platform_owner":None, "mutating_questions_denied_for_unbound_identity":closed}


def verify_files(cap_path, pe_path, stock_path, composition, build, tree):
    from validate_layout import ffs_sequence
    sys.path[:0] = [str(BOARD / "capsule-0603"), str(BOARD / "owner-0603"),
                    str(BOARD / "native-0603/interface"), str(BOARD / "inputs-0603/pei")]
    import verify_stock as signature
    from evidence import role_results
    from match_build import setup_enter
    sys.path.insert(0,str(BOARD / "inputs-0603/browser"))
    from stock_consumers import inspect as inspect_consumers
    raw, capsule, module = stock_path.read_bytes(), cap_path.read_bytes(), pe_path.read_bytes()
    digest = sha(module)
    ids = firmware_ids(capsule)
    require([(v["project"],v["version"]) for v in ids] == [("A5709","0603")], "Wrong internal board or release")
    fs = 0x1841090
    inner = stock.expand(capsule[fs:fs+stock.u24(capsule,fs)])
    volume = inner[16:]
    files, _ = ffs_sequence(volume, struct.unpack_from("<H",volume,0x30)[0])
    def driver(guid, expected):
        found = [r for r in files if r["guid"] == str(guid)]
        require(len(found)==1, "Expected exactly one driver FFS")
        return stock.driver(inner,16+found[0]["offset"],guid,expected)
    actual = driver(stock.TSE_GUID, digest)
    setup = driver(stock.SETUP_GUID, stock.SETUP_SHA)
    require(actual == module and sha(actual) == composition["merged_sha256"], "CAP module differs from compiler output")
    stock_setup, stock_tse = stock.stock_drivers(stock_path)
    require(setup==stock_setup, "Other Setup owner changed")
    pkg, _ = stock.package_profile(setup,stock_tse)
    symbols = {n: composition["extension_rva"]+value for n,value in build["map_symbols"].items()}
    expected_exports = {n: symbols[n] for n in build["exports"]}
    expected_exports.update({s["name"]: composition["extension_rva"]+s["rva"] for s in build["internal_symbols"]})
    require(expected_exports == composition["exports"], "Linked exports and internal return labels differ")
    pe, pristine = PeImage(actual), PeImage(stock_tse)
    nt, = struct.unpack_from("<I", actual, 60)
    entry_rva, = struct.unpack_from("<I", actual, nt + 40)
    require(entry_rva == symbols["i05_entry"] == composition["entry_rva"], "Wrong AMITSE entry point")
    parser, = (row for row in composition["patches"] if row["export"] == "i05_preparse")
    require(pe.relative(parser["rva"], "e9") == symbols["i05_preparse"] and
            pristine.read(parser["rva"], parser["bytes"]).hex() == parser["original_hex"],
            "Native browser parser is not bound to the preparse publisher")
    for start, end in ((0x4d80c,0x4d953),(0x67964,0x67da8)):
        require(pe.read(start,end-start)==pristine.read(start,end-start), "Original platform login path changed")
    name, guid = "AiTweakerPasswordW890V1", UUID("7aa1505b-ef11-4c41-9002-427f826903e6")
    require(pe.read(symbols["w890_credential_name"],2*len(name)+2)==(name+"\0").encode("utf-16-le")
            and pe.read(symbols["w890_credential_guid"],16)==guid.bytes_le, "Wrong independent credential")
    slot = symbols["w890_provider"]+40
    require(struct.unpack("<Q",pe.read(slot,8))[0]==symbols["w890_provider_request"], "Unbound Ai Tweaker request")
    spans, table = signature.signing_layout(capsule)
    require(signature.signing_layout(raw)==(spans,table) and raw[:4096]==capsule[:4096], "Unexpected signature metadata")
    leaf, root = capsule[0x38:0x248], capsule[0x248:0x458]
    original_ok = signature.verify_pss(leaf,signature.signed_digest(raw,spans,table))
    payload_ok = signature.verify_pss(leaf,signature.signed_digest(capsule,spans,table))
    key_ok = signature.verify_pss(root,hashlib.sha256(leaf[16:272]).digest())
    require(original_ok and not payload_ok and key_ok, "Unexpected original, modified, or key signature")
    outside_same = raw[:0x1841000]==capsule[:0x1841000] and raw[0x1e71000:]==capsule[0x1e71000:]
    require(outside_same, "Changed bytes outside the declared outer DXE volume")
    require(all(text.encode(enc) not in actual for text in (str(tree), str(Path.home()), ".tmp-codex")
                for enc in ("utf-8","utf-16-le")), "Host paths leaked into the compiled image")
    role = role_results(actual,pkg)
    entry = setup_enter(PeImage(setup),pe)
    require(entry["published_interface"] is None and not entry["platform_role_or_form_id_from_this_interface"],
            "Review the SetupEnter interface")
    from linked_paths import verify_paths
    return {"capsule_file": cap_path.name, "capsule_bytes": len(capsule), "capsule_sha256": sha(capsule),
            "module_file": pe_path.name, "module_bytes": len(actual), "module_sha256": sha(actual),
            "module_readback_byte_equal": True, "setup_sha256": sha(setup), "firmware_ids": ids,
            "browser_startup": {"entry":hex(entry_rva), "original_parser":hex(parser["rva"]),
                                "preparse":hex(symbols["i05_preparse"])},
            "public_factory_bytes_outside_dxe_unchanged": outside_same,
            "menu_from_capsule": execute_menu(actual,composition,symbols,next(stock.packages(pkg))),
            "code_from_capsule":verify_paths(pe,symbols,name,guid),
            "credential": {"name":name, "guid":str(guid), "record_bytes":128},
            "platform_login": role, "setup_enter":entry, "other_stock_consumers":inspect_consumers(stock_path,None)["modules"],
            "signature": {"original_payload":original_ok,"modified_payload":payload_ok,
                                                "firmware_key_certificate":key_ok},
            "physical_flashback": "untested", "full_asus_menu": "untested"}

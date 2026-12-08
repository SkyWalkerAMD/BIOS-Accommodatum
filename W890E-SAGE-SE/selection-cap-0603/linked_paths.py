"""Resolve selected call sites and the actual arguments to the variable services."""
from bisect import bisect_right
import struct

from verify_history import require


def verify_paths(pe, symbols, credential_name, credential_guid):
    from capstone import Cs, CS_ARCH_X86, CS_MODE_64
    from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
    dis = Cs(CS_ARCH_X86,CS_MODE_64)
    dis.detail=True
    bounds=sorted(set(symbols.values()))
    def instructions(name):
        start=symbols[name]
        end=bounds[bisect_right(bounds,start)]
        room=next(r+n-start for r,n,_ in pe.sections if r<=start<r+n)
        return list(dis.disasm(pe.read(start,min(end-start,room)),start))
    def target(ins):
        if ins.mnemonic not in ("call","jmp"): return None
        op=ins.operands[0]
        if op.type==X86_OP_IMM: return op.imm
        if op.type==X86_OP_MEM and op.mem.base==X86_REG_RIP: return ins.address+ins.size+op.mem.disp
        return None
    needed={"i05_services": ("w890_runtime_bind","mp_bind","install_callback","n05_bind"),
            "mp_native_publish": ("mp_publish",), "mp_publish": ("w890_security_insert",),
            "i05_preparse": ("i05_services",), "mp_callback": ("mp_call_provider",),
            "mp_call_provider": ("w890_config_callback",), "w890_config_callback": ("interact",),
            "w890_provider_request": ("interact",), "w890_console_prompt": ("w890_management_action",),
            "w890_management_action": ("ap_set_password","ap_unlock"), "ap_set_password": ("authenticate","commit"),
            "no_management_enter": ("w890_0603_current_admin","selected_management_control"),
            "no_management_valid": ("w890_0603_current_admin","selected_management_control"),
            "host_active": ("no_management_valid",), "w890_0603_current_admin": ("w890_0603_platform_owner",)}
    edges={}
    for source, destinations in needed.items():
        calls={target(ins) for ins in instructions(source)}
        require(all(symbols[n] in calls for n in destinations), "Missing native path from "+source)
        edges[source]=list(destinations)
    native_bindings = {}
    for source in ("i05_services", "no_prepare"):
        addresses = {ins.address + ins.size + op.mem.disp for ins in instructions(source) for op in ins.operands
                     if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP}
        required = ("mp_callback", "mp_native_publish")
        require(all(symbols[name] in addresses for name in required), "Missing native publisher or callback binding")
        native_bindings[source] = list(required)
    slot=symbols["w890_provider"]+40
    require(slot in [target(i) for i in instructions("n05_check")] and
            struct.unpack("<Q",pe.read(slot,8))[0]==symbols["w890_provider_request"],"Ai Tweaker provider mismatch")
    edges["n05_check"]=["w890_provider_request (provider slot 40)"]
    op_order=[]
    for ins in instructions("w890_persist_record"):
        address=target(ins)
        if address==symbols["w890_read_record"]: op_order.append("GetVariable")
        if address==symbols["original_set"]: op_order.append("SetVariable")
    require(op_order==["GetVariable","SetVariable","GetVariable"],"Unexpected persistence order")
    # Both RO constants and mutable runtime data contain the variable identity.
    # Read the values actually passed in RCX/RDX at both indirect EFI calls.
    arguments={}
    for fn,slot_name in (("w890_read_record","original_get"),("w890_persist_record","original_set")):
        code=instructions(fn)
        indices=[i for i,ins in enumerate(code) if target(ins)==symbols[slot_name]]
        require(len(indices)==1,"Expected one call to "+slot_name)
        regs={}
        for ins in code[max(0,indices[0]-15):indices[0]]:
            ops=ins.operands
            if ins.mnemonic=="lea" and ops[1].type==X86_OP_MEM and ops[1].mem.base==X86_REG_RIP:
                regs[ins.reg_name(ops[0].reg)]=ins.address+ins.size+ops[1].mem.disp
            if ins.mnemonic=="mov" and ops[1].type==X86_OP_IMM:
                regs[ins.reg_name(ops[0].reg)]=ops[1].imm
        name=(credential_name+"\0").encode("utf-16-le")
        require(pe.read(regs["rcx"],len(name))==name and pe.read(regs["rdx"],16)==credential_guid.bytes_le,
                "Variable services use a different credential")
        item={"name_rva":hex(regs["rcx"]),"guid_rva":hex(regs["rdx"])}
        if slot_name=="original_set":
            require(regs["r8d"]==3 and regs["r9d"]==128,"Unexpected variable attributes or write size")
            item.update(attributes=3,bytes=128)
        arguments[slot_name]=item
    return {"links_read_from_pe":edges, "native_binding_references":native_bindings,
            "private_variable_service_order":op_order,"actual_efi_arguments":arguments}

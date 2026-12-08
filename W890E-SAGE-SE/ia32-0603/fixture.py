"""Package one unaltered SE PE32 PEIM in the erased tail of a pinned IA32 OVMF PEI volume."""
import hashlib
import lzma
import struct
from uuid import UUID

IA32_CODE = "c8161f6e8464778e13795297e87f5e83cf97c8987480eea1d80742f6c98c18a9"
VARS = "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e"
PE_ONLY = "bce466f18cc951556aafe75bc86490713bb0a61ef83dddf59007cbaf765a1435"
TE_ONLY = "f5e930c95d339e3c8d1355a5e7cbab45b511c08d01373c19a074e89a2310fdd2"
PRODUCER = UUID("c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f")
REQUIRED = UUID("01f34d25-4de2-23ad-3ff3-36353ff323f1")
READY = UUID("4dde9cda-8293-4f96-8218-63ea375ad18e")
TARGET = UUID("7650a0f2-0d91-4b0c-923b-bdcf22d16435")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def u24(data, at):
    return int.from_bytes(data[at:at+3], "little")


def extract(pei, firmware):
    cap=pei.stock.read_cap(firmware)
    found={}
    for name, at, digest, kind in (("pe32",0x3e9ba38,PE_ONLY,0x10),("te",0x3b12f78,TE_ONLY,0x12)):
        ffs=cap[at:at+u24(cap,at+20)]
        require(sha(ffs)==digest and ffs[:16]==PRODUCER.bytes_le and ffs[18]==6,
                "Wrong SE PEIM file identity")
        sections=list(pei.sections(ffs[24:]))
        body,=(b for k,b in sections if k==kind)
        expr,=(b for k,b in sections if k==0x1b)
        obj=pei.Image(body)
        deps=pei.required_ppis(sections)
        if name=="pe32":
            require(expr==b"\x02"+REQUIRED.bytes_le+b"\x08" and obj.format=="PE32",
                    "Stock PE32 DEPEX changed")
            selected=ffs
        else:
            require(obj.format=="TE" and deps==[str(REQUIRED),"999e699c-b013-475e-b17b-f3a8ae5c4875"],
                    "Stock TE identity or dependencies changed")
        found[name]={"ffs_guid":str(PRODUCER),"cap_offset":hex(at),"ffs_bytes":len(ffs),
                     "ffs_sha256":digest,"image_bytes":len(body),"image_sha256":sha(body),
                     "image_format":obj.format,"entry_rva":hex(obj.entry-obj.base),
                     "depex_sha256":sha(expr),"required_ppis":deps}
    return selected,found


OUTER, PEI_FV, END = 0x78,0x80,0x348000
LZMA = UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf")


def inflated(code):
    sec=OUTER+24
    old=u24(code,OUTER+20)
    require(code[OUTER+18]==0x0b and code[sec+3]==2 and code[sec+4:sec+20]==LZMA.bytes_le
            and u24(code,sec)==old-24 and struct.unpack_from("<H",code,sec+20)[0]==24
            and not code[OUTER+old:END].strip(b"\xff"),"Unexpected OVMF container")
    return lzma.decompress(code[sec+24:OUTER+old],format=lzma.FORMAT_ALONE)


def pei_files(raw):
    start=PEI_FV
    hlen=struct.unpack_from("<H",raw,start+48)[0]
    end=start+struct.unpack_from("<Q",raw,start+32)[0]
    require(raw[start+40:start+44]==b"_FVH" and hlen>=72 and hlen%2==0 and end<=len(raw) and
            sum(struct.unpack_from("<"+"H"*(hlen//2),raw,start))%65536==0,"Invalid IA32 PEI FV")
    cur=(start+hlen+7)&~7
    members=[]
    while cur+24<=end and raw[cur:cur+24]!=b"\xff"*24:
        n=u24(raw,cur+20)
        require(24<=n<=end-cur,"Invalid OVMF FFS extent")
        members.append(raw[cur:cur+n])
        cur=(cur+n+7)&~7
    require(not raw[cur:end].strip(b"\xff"),"The PEI FV tail is not empty")
    return members,cur,end


def make_code(original, ffs=None):
    """Use original CODE for the control; add one intact stock FFS only for the experiment."""
    require(sha(original)==IA32_CODE,"Wrong IA32 OVMF CODE")
    raw=inflated(original)
    members,offset,limit=pei_files(raw)
    require(all(m[:16]!=PRODUCER.bytes_le for m in members),"Producer already present in control")
    if ffs is None:
        return original
    require(sha(ffs)==PE_ONLY and len(ffs)==u24(ffs,20) and offset+len(ffs)<=limit,
            "Only the complete pinned SE PE32 FFS fits this experiment")
    baseline=raw
    raw=baseline[:offset]+ffs+baseline[offset+len(ffs):]
    members.append(ffs)
    packed=lzma.compress(raw,format=lzma.FORMAT_ALONE,filters=[
        {"id":lzma.FILTER_LZMA1,"dict_size":1<<24,"lc":3,"lp":0,"pb":2}])
    packed=packed[:5]+len(raw).to_bytes(8,"little")+packed[13:]
    section=bytearray(original[OUTER+24:OUTER+48])+packed
    section[:3]=len(section).to_bytes(3,"little")
    header=bytearray(original[OUTER:OUTER+24])
    header[20:23]=(len(section)+24).to_bytes(3,"little")
    header[16]=0
    header[16]=-(sum(header)-header[17]-header[23])&255
    used=OUTER+len(section)+24
    require(used<=END,"No erased space for the fixture")
    result=original[:OUTER]+header+section+b"\xff"*(END-used)+original[END:]
    readback=inflated(result)
    require(readback[:offset]==baseline[:offset] and readback[offset:offset+len(ffs)]==ffs and
            readback[offset+len(ffs):]==baseline[offset+len(ffs):] and pei_files(readback)[0]==members,
            "Final expanded CODE differs outside the one SE FFS")
    return result

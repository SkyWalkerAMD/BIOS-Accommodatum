"""Build a Q35-only OVMF fixture with the board's PCIe ECAM DynamicEx value."""
import argparse
import hashlib
import importlib.util
import json
import lzma
from pathlib import Path
import struct
import sys
from uuid import UUID


SOURCE_CODE = '33090cc07675baa5190d9f1e84bf5176b33bcbfa9bacac522961150cdb6dbb2a'
PCD_SIGNATURE = UUID('3c7d193c-682c-4c14-a68f-552dea4f437e').bytes_le
MDE_SPACE = UUID('914aebe7-4635-459b-aa1c-11e219b03a10').bytes_le
PCD_PEI = '9b3ada4f-ae56-4c24-8dea-f03b7558ae50'
PCD_DXE = '80cf7257-87ab-47f9-a3fe-d50b76d89541'
PEI_VOLUMES = ('61c0f511-a691-4f54-974f-b9a42172ce53','8ad52b63-f7ec-48c5-b2cd-45db4f14044b')
DATUM_UINT64 = 0x08000000
TOKEN = 10


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def align(n, step):
    return (n+step-1) & -step


def u32(data, at):
    return struct.unpack_from('<I',data,at)[0]


def parser(baseline):
    spec = importlib.util.spec_from_file_location('w790e_pcd_stock',baseline/'stock-2003'/'assess.py')
    a = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = a
    spec.loader.exec_module(a)
    return a


class Database:
    def __init__(self,data):
        self.data = data
        require(len(data)>=80 and data[:16]==PCD_SIGNATURE and u32(data,16)==7,'expected v7 PCD database')
        self.length, self.all_skus, self.zero = (u32(data,k) for k in (20,32,36))
        require(self.all_skus==self.length==len(data) and self.zero<0x10000,'expected one complete default SKU')
        self.local, self.ex, self.guids = struct.unpack_from('<3I',data,40)
        self.n_local, self.n_ex, self.n_guids = struct.unpack_from('<3H',data,68)
        for at,count,width in ((self.local,self.n_local,4),(self.ex,self.n_ex,8),(self.guids,self.n_guids,16)):
            require(80<=at<=len(data) and at+count*width<=len(data),'PCD table bounds')

    def entries(self):
        return self.data[self.local:self.local+self.n_local*4]

    def namespaces(self):
        return self.data[self.guids:self.guids+self.n_guids*16]

    def ex_map(self):
        return self.data[self.ex:self.ex+self.n_ex*8]

    def pci(self, pei_local=0):
        rows = []
        for i in range(self.n_ex):
            row = self.ex+i*8
            ex, local, index = struct.unpack_from('<IHH',self.data,row)
            require(index<self.n_guids,'invalid PCD GUID table index')
            if ex!=TOKEN or self.data[self.guids+index*16:self.guids+(index+1)*16]!=MDE_SPACE:
                continue
            local_index = local-pei_local-1
            require(0<=local_index<self.n_local,'invalid local dynamic token')
            encoded = u32(self.data,self.local+4*local_index)
            offset = encoded & 0xffffff
            require(encoded & 0xff000000==DATUM_UINT64 and offset+8<=self.length,'expected initialized UINT64 DATA')
            value = struct.unpack_from('<Q',self.data,offset)[0]
            rows.append({'map_offset':row,'guid_index':index,'local_token':local,'data_offset':offset,'value':value})
        require(len(rows)<=1,'ambiguous PCIe ECAM mapping')
        return rows


def stock_pcd(baseline, stock, version):
    a=parser(baseline)
    cap=a.load_stock(stock,version)
    outer=a.volume(cap,a.OUTER_FV)[0]
    dxe, = [b for k,b in a.sections(outer[a.VOLUME_IMAGE].data) if k==0x17]
    examined=[]
    def inspect(data,vol,guid,pei_count):
        files=a.volume(data,vol)[0]
        sections=list(a.sections(files[guid].data))
        raw, = [s for k,s in sections if k==0x19 and s.startswith(PCD_SIGNATURE)]
        pe, = [s for k,s in sections if k in (0x10,0x12)]
        db=Database(raw)
        examined.append({'fv_guid':vol,'driver_guid':guid,'pe_or_te_sha256':sha(pe),
                         'database_sha256':sha(raw),'database_bytes':len(raw),'mapping':db.pci(pei_count)})
        return db
    pei=inspect(cap,PEI_VOLUMES[0],PCD_PEI,0)
    inspect(cap,PEI_VOLUMES[1],PCD_PEI,0)
    inspect(dxe,a.DXE_FV,PCD_DXE,pei.n_local)
    require([len(row['mapping']) for row in examined]==[1,1,0],'stock phase attribution differs')
    values=[r['mapping'][0]['value'] for r in examined[:2]]
    require(values==[0x80000000,0x80000000],'stock main/recovery ECAM defaults differ')
    return values[0], {'version':version,'cap_sha256':sha(cap),'namespace':str(UUID(bytes_le=MDE_SPACE)),
                       'ex_token':TOKEN,'pcd_name':'PcdPciExpressBaseAddress','datum':'UINT64',
                       'databases':examined}


def add_pci_token(old,pei_count,value):
    src=Database(old)
    require(src.n_ex==0 and not src.pci(pei_count) and MDE_SPACE not in
            [src.namespaces()[i:i+16] for i in range(0,src.n_guids*16,16)],'unexpected base OVMF DXE maps')
    # Keep all old data offsets, including the originally implicit zero-initialized area.
    out=bytearray(old+bytes(src.zero))
    out.extend(bytes(align(len(out),8)-len(out)))
    storage=len(out)
    out.extend(struct.pack('<Q',value))
    local=len(out)
    out.extend(src.entries()+struct.pack('<I',DATUM_UINT64 | storage))
    mapping=len(out)
    out.extend(struct.pack('<IHH',TOKEN,pei_count+src.n_local+1,src.n_guids))
    guids=len(out)
    out.extend(src.namespaces()+MDE_SPACE)
    struct.pack_into('<I',out,20,len(out))
    struct.pack_into('<5I',out,32,len(out),0,local,mapping,guids)
    struct.pack_into('<3H',out,68,src.n_local+1,1,src.n_guids+1)
    check=Database(out)
    require(check.entries()[:-4]==src.entries() and check.namespaces()[:-16]==src.namespaces() and
            out[80:len(old)]==old[80:] and not any(out[len(old):len(old)+src.zero]) and
            check.pci(pei_count)[0]['value']==value,'old and new PCD semantics')
    return bytes(out)


def files(data,base):
    require(data[base+40:base+44]==b'_FVH','OVMF volume signature')
    size=struct.unpack_from('<Q',data,base+32)[0]
    header=struct.unpack_from('<H',data,base+48)[0]
    end=base+size
    require(header>=56 and end<=len(data) and sum(struct.unpack_from(f'<{header//2}H',data,base))%65536==0,
            'OVMF volume header')
    cursor=base+align(header,8)
    rows={}
    while cursor+24<=end and data[cursor:cursor+24]!=b'\xff'*24:
        hdr=data[cursor:cursor+24]
        n=int.from_bytes(hdr[20:23],'little')
        require(24<=n<0xffffff and cursor+n<=end and (sum(hdr)-hdr[17]-hdr[23])%256==0,'OVMF FFS bounds/checksum')
        if hdr[18]!=0xf0:
            g=str(UUID(bytes_le=bytes(hdr[:16])))
            require(g not in rows,'duplicate GUID in OVMF volume')
            rows[g]=(cursor,bytes(data[cursor:cursor+n]))
        cursor=align(cursor+n,8)
    require(data[cursor:end].count(255)==end-cursor,'OVMF erased tail')
    return rows,cursor,end


def sections(ffs):
    pos=24
    while pos<len(ffs):
        size=int.from_bytes(ffs[pos:pos+3],'little')
        require(4<=size<0xffffff and pos+size<=len(ffs),'OVMF section bounds')
        yield pos, ffs[pos+3], ffs[pos:pos+size]
        pos=align(pos+size,4)


def replace_ffs_body(hdr,body):
    h=bytearray(hdr)
    h[20:23]=(24+len(body)).to_bytes(3,'little')
    h[16]=0
    h[17]=(-sum(body)&255) if h[19]&0x40 else 0xaa
    h[16]=(-sum(h)+h[17]+h[23])&255
    return bytes(h)+body


def change_section(ffs,at,old,new):
    body=bytearray(ffs[24:at])
    body.extend(new)
    if at+len(old)<len(ffs):
        body.extend(bytes((-len(body))%4))
        body.extend(ffs[align(at+len(old),4):])
    require(len(new)<0xffffff,'OVMF fixture section exceeded format')
    return replace_ffs_body(ffs[:24],body)


def build_code(code, value, database_builder=add_pci_token, expected_source=SOURCE_CODE):
    require(sha(code)==expected_source,'unexpected OVMF CODE fixture')
    fv_image='9e21fd93-9c72-4c15-8c4b-e77f1db2d792'
    outer,_,volume_end=files(code,0)
    require(len(outer)==1,'unexpected OVMF outer file set')
    outer_at,wrapped=outer[fv_image]
    ((sec_at,k,sec),)=sections(wrapped)
    require(k==2 and sec[4:20]==UUID('ee4e5898-3914-4259-9d6e-dc7bd79403cf').bytes_le,'LZMA FV container')
    start=struct.unpack_from('<H',sec,20)[0]
    old_packed=sec[start:]
    inner=bytearray(lzma.decompress(old_packed,format=lzma.FORMAT_ALONE))
    pei=files(inner,0x80)[0][PCD_PEI][1]
    db_pei,=[s[4:] for _,k,s in sections(pei) if k==0x19 and s[4:20]==PCD_SIGNATURE]
    pcount=Database(db_pei).n_local
    old_files,tail,end=files(inner,0xe0090)
    off,old=old_files[PCD_DXE]
    at,raw=next((at,s) for at,k,s in sections(old) if k==0x19 and s[4:20]==PCD_SIGNATURE)
    new_db=database_builder(raw[4:],pcount,value)
    new_section=(len(new_db)+4).to_bytes(3,'little')+b'\x19'+new_db
    new=change_section(old,at,raw,new_section)
    require(old[19]==0 and tail+len(new)<=end,'expected aligned free OVMF DXE space')
    # Preserve every other firmware file and its address. FV services resolve PcdDxe by GUID.
    pad=bytearray(old[:24]); pad[:16]=b'\xff'*16; pad[18]=0xf0
    inner[off:off+len(old)]=replace_ffs_body(pad,b'\xff'*(len(old)-24))
    inner[tail:tail+len(new)]=new
    verified=files(inner,0xe0090)[0]
    require(verified.keys()==old_files.keys() and
            all(old_files[g]==verified[g] for g in verified if g!=PCD_DXE),'other OVMF firmware files changed')
    require([s for _,k,s in sections(old) if k!=0x19]==[s for _,k,s in sections(new) if k!=0x19],
            'PCD executable or dependencies changed')
    props=old_packed[0]
    filters=[{'id':lzma.FILTER_LZMA1,'lc':props%9,'lp':(props//9)%5,'pb':props//45,
              'dict_size':u32(old_packed,1)}]
    packed=bytearray(lzma.compress(inner,format=lzma.FORMAT_ALONE,filters=filters))
    packed[5:13]=struct.pack('<Q',len(inner))
    require(packed[:5]==old_packed[:5] and lzma.decompress(packed,format=lzma.FORMAT_ALONE)==inner,'OVMF FV recompression')
    section=bytearray(sec[:start])+packed
    section[:3]=len(section).to_bytes(3,'little')
    new_outer=change_section(wrapped,sec_at,sec,section)
    require(outer_at+len(new_outer)<=volume_end,'OVMF outer FV space')
    output=code[:outer_at]+new_outer+b'\xff'*(volume_end-outer_at-len(new_outer))+code[volume_end:]
    require(len(output)==len(code) and files(output,0)[0][fv_image][1]==new_outer,'OVMF code readback')
    return output, {'base_ovmf_code_sha256':sha(code),'test_ovmf_code_sha256':sha(output),
                    'old_ovmf_dxe_database_sha256':sha(raw[4:]),'new_ovmf_dxe_database_sha256':sha(new_db),
                    'ovmf_pei_local_token_count':pcount,'ovmf_dxe_mapping':Database(new_db).pci(pcount)[0]}


def make_test_firmware(code,stock,version,baseline,out):
    require(code.resolve()!=out.resolve() and stock.resolve()!=out.resolve(),'output must be a separate test file')
    value, evidence=stock_pcd(baseline,stock,version)
    built, platform=build_code(code.read_bytes(),value)
    out.parent.mkdir(parents=True,exist_ok=True)
    out.write_bytes(built)
    return {'stock':evidence,'fixture_platform':platform}


if __name__=='__main__':
    ap=argparse.ArgumentParser(description=__doc__)
    for key in ('code','stock','baseline','out','report'):
        ap.add_argument('--'+key,type=Path,required=True)
    ap.add_argument('--version',choices=('1904','2003'),required=True)
    args=ap.parse_args()
    result=make_test_firmware(args.code,args.stock,args.version,args.baseline,args.out)
    args.report.write_text(json.dumps(result,indent=2)+'\n',encoding='utf-8',newline='\n')
    print(result['fixture_platform']['test_ovmf_code_sha256'])

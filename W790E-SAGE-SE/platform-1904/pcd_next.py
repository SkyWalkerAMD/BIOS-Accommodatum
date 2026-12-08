"""Read AMITSE's second request from the stock PEI database and include that default in Q35."""
import struct
from uuid import UUID

import build_platform as p

SPACE=UUID('e7ccb2db-c180-4b42-8604-4689a7f610ad').bytes_le
STRING_PTR=0x10000000

def ptr_defaults(catalog):
    file,=[f for f in catalog if f.volume==p.PEI_VOLUMES[0] and f.guid==p.PCD_PEI]
    raw,=file.sections(0x19)
    db=p.Database(raw)
    match=[]
    for i in range(db.n_ex):
        token,local,guid=struct.unpack_from('<IHH',raw,db.ex+i*8)
        if token==2 and raw[db.guids+16*guid:db.guids+16*guid+16]==SPACE:
            match.append((i,local))
    (row,local),=match
    encoded=p.u32(raw,db.local+4*(local-1))
    p.require(local==1 and encoded>>24==0x10,'first local token is the stock STRING/VOID*')
    string_table,size_table=struct.unpack_from('<2I',raw,52)
    max_size,current_size=struct.unpack_from('<HH',raw,size_table)
    offset=p.u32(raw,encoded&0xffffff)
    payload=raw[string_table+offset:string_table+offset+max_size]
    p.require(current_size==max_size==len(payload)==152 and not any(payload),'1904 stock default and size')
    return payload,{'namespace':str(UUID(bytes_le=SPACE)),'token':2,'type':'STRING / VOID*',
                    'file_guid':file.guid,'volume_guid':file.volume,'ffs_sha256':p.sha(file.ffs),
                    'raw_sha256':p.sha(raw),'external_map_row':row,'local_token':local,
                    'max_size':max_size,'current_size':current_size,'payload_sha256':p.sha(payload),
                    'scope':'Factory default before any server PEIM populates discovery data.'}

def with_pointer(raw,pei_count,ecam,payload):
    out=bytearray(p.add_pci_token(raw,pei_count,ecam))
    db=p.Database(out)
    string_table,sizes=struct.unpack_from('<2I',out,52)
    old_sizes=0
    for (descriptor,) in struct.iter_unpack('<I',db.entries()):
        if not descriptor&0x0f000000:
            old_sizes+=1 if descriptor&0xf0000000==0x40000000 else 2
    size_data=bytes(out[sizes:sizes+2*old_sizes])
    # Preserve existing offsets and attributes. STRING_HEAD indexes the original string table.
    string_index=len(out)-string_table
    out.extend(payload)
    out.extend(bytes(-len(out)%4))
    head=len(out)
    out.extend(struct.pack('<I',string_index))
    local=len(out)
    out.extend(db.entries()+struct.pack('<I',STRING_PTR|head))
    mapping=len(out)
    out.extend(db.ex_map()+struct.pack('<IHH',2,pei_count+db.n_local+1,db.n_guids))
    guids=len(out)
    out.extend(db.namespaces()+SPACE)
    size_table=len(out)
    out.extend(size_data+struct.pack('<2H',len(payload),len(payload)))
    struct.pack_into('<I',out,20,len(out))
    struct.pack_into('<5I',out,32,len(out),0,local,mapping,guids)
    struct.pack_into('<I',out,56,size_table)
    struct.pack_into('<3H',out,68,db.n_local+1,db.n_ex+1,db.n_guids+1)
    checked=p.Database(out)
    p.require(checked.pci(pei_count)[0]['value']==ecam and checked.entries()[:-4]==db.entries() and
              checked.ex_map()[:-8]==db.ex_map() and checked.namespaces()[:-16]==db.namespaces() and
              out[string_table+p.u32(out,head):string_table+p.u32(out,head)+len(payload)]==payload and
              out[size_table:size_table+len(size_data)]==size_data,'two-token Q35 database round trip')
    return bytes(out)

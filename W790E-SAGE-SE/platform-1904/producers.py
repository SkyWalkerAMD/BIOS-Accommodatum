"""Validate the stock 1904 protocol producers and their firmware dependencies."""
import struct
from uuid import UUID

def depex(expr):
    names=[]
    while expr[:1]==b'\x02':
        names.append(str(UUID(bytes_le=expr[1:17])))
        expr=expr[17:]
    if expr!=b'\x03'*(len(names)-1)+b'\x08':
        raise ValueError('expected an AND dependency expression')
    return names

def producers(fw,catalog,drivers,hobs,dbs):
    def raw(pe,rva,size):
        off=fw.map_rva(pe,rva,size)
        return pe[off:off+size]
    def rip(pe,rva,prefix):
        ins=bytes.fromhex(prefix)
        data=raw(pe,rva,len(ins)+4)
        fw.require(data.startswith(ins),'stock RIP-relative instruction')
        return rva+len(data)+struct.unpack_from('<i',data,len(ins))[0]
    records={}
    for name,(guid,interface) in drivers.items():
        f,=[x for x in catalog if x.guid==guid]
        pe,=f.sections(0x10)
        load,call,opcode={
            'SiliconDataInitDxe':(0x1318,0x1329,'ff9080000000'),
            'CsrPseudoOffsetInitDxe':(0x13a8,0x13ba,'ff9080000000'),
            'RegAccessDxe':(0x11a4,0x11b2,'ff9048010000'),
            'CmosDxe':(0x74b,0xdb9,'ff9048010000')}[name]
        target=rip(pe,load,'0f1005' if name=='CmosDxe' else '488d15')
        fw.require(raw(pe,target,16)==UUID(interface).bytes_le and raw(pe,call,len(bytes.fromhex(opcode)))==
                   bytes.fromhex(opcode),name+' producer registration')
        row={'fv_guid':f.volume,'ffs_guid':guid,'protocol_guid':interface,'guid_reference_rva':hex(load),
             'install_rva':hex(call),'install_api':'InstallMultipleProtocolInterfaces' if opcode=='ff9048010000'
             else 'InstallProtocolInterface','depex_and':depex(f.sections(0x13)[0])}
        if name=='CmosDxe':
            for at,value in [(0x7c3,'f30f7f4158'),(0x6ef,'ff5340'),(0xda1,'488d5158'),(0xe5f,'48894a40')]:
                fw.require(raw(pe,at,len(bytes.fromhex(value)))==bytes.fromhex(value),'CMOS interface construction')
        if name=='SiliconDataInitDxe':
            fw.require(raw(pe,rip(pe,0x12a3,'488d0d'),16)==UUID(hobs[0]).bytes_le,'silicon HOB')
            row['required_guid_hob']=hobs[0]
        if name=='CsrPseudoOffsetInitDxe':
            halves=[raw(pe,rip(pe,at,inst),8) for at,inst in [(0x12ab,'4c8b05'),(0x129e,'488b15')]]
            fw.require(b''.join(halves)==UUID(hobs[1]).bytes_le,'CSR HOB')
            row['required_guid_hob']=hobs[1]
        records[name]=row
    for row in dbs:
        f,=[x for x in catalog if x.guid==row['driver_guid'] and x.volume==row['fv_guid']]
        row['ffs_sha256']=fw.sha(f.ffs)
    return records

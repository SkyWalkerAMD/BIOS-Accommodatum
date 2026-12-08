"""Read stock 2003 protocol installers and dispatch their complete FFS files on Q35."""
import re
import shutil
import struct
from uuid import UUID

import build_platform as p

PROVIDERS = {
    'RegAccessDxe': ('56d60ee4-5ccf-485c-bbbb-fedae2b24146','fd480a76-b134-4ef7-adfe-b0e054639807',0x11a4,0x11b2),
    'SiliconDataInitDxe': ('fe9af6aa-17f9-4a67-b009-e37579385de5','83e72b1e-6842-407c-96c3-6bdee8255034',0x1318,0x1329),
    'CsrPseudoOffsetInitDxe': ('41fa68ea-3af0-458b-afd5-1eefe9dd6f66','07e53e7b-e480-480d-b74d-21ae179b7178',0x13a8,0x13ba),
    'CmosDxe': ('3237418a-478c-4700-b59f-768e2ccbc726','9851740c-22e0-440d-9090-ef2d71c251c9',0x74b,0xdb9),
    'PasswordSupport dependency installer': ('98584c0b-49d6-4baf-b542-ecee2582409c','33381f15-15ed-467a-a6c9-cc1b86cad8d8',0x204a,0x20cc),
}
HOBS = ('7650a0f2-0d91-4b0c-923b-bdcf22d16435','5921e6f4-d672-45ca-bff1-3447a41e214a')
UPSTREAM = '755b6596-6896-4ba3-b3dd-1c629fd1ea88'
UPSTREAM_FFS = 'cbc59c4a-383a-41eb-a8ee-4498aea567e4'


def mapped(pe):
    coff=p.u32(pe,60)
    header_size=p.u32(pe,coff+84)
    size=p.u32(pe,coff+80)
    p.require(header_size<=size<16<<20,'PE image bounds')
    image=bytearray(size)
    image[:header_size]=pe[:header_size]
    table=coff+24+struct.unpack_from('<H',pe,coff+20)[0]
    for i in range(struct.unpack_from('<H',pe,coff+6)[0]):
        _,rva,n,at=struct.unpack_from('<4I',pe,table+40*i+8)
        p.require(rva+n<=size and at+n<=len(pe),'PE section bounds')
        image[rva:rva+n]=pe[at:at+n]
    return bytes(image)


def provider_files(cat,a,old):
    files={}
    evidence={}
    for name,(guid,target,operand,call) in PROVIDERS.items():
        file,=[x for x in cat if x.guid==guid]
        p.require(file.kind==7 and file.volume==a.DXE_FV,'stock DXE file')
        pe,=file.sections(0x10)
        raw,=file.sections(0x13)
        expr=a.dependency(raw)
        deps=[a.guid(raw,17*i+1) for i in range(expr['protocols_required_by_and'])]
        mem=mapped(pe)
        addr=old.rip(mem,operand,'0f1005' if name=='CmosDxe' else '488d15')
        p.require(a.guid(mem,addr)==target,name+' original installer GUID')
        method=0x148 if name in ('CmosDxe','RegAccessDxe') else 0x80
        old.verify_ops(mem,{call:(b'\xff\x90'+struct.pack('<I',method)).hex()})
        row={'source':'2003 stock CAP','ffs_guid':guid,'pe_sha256':p.sha(pe),'ffs_sha256':p.sha(file.ffs),
             'produced_protocol':target,'operand_rva':hex(operand),'guid_rva':hex(addr),'install_call_rva':hex(call),
             'registration':'InstallProtocolInterface' if method==0x80 else 'InstallMultipleProtocolInterfaces','depex':deps}
        if name=='CmosDxe':
            old.verify_ops(mem,{0x7c3:'f30f7f4158',0x6ef:'ff5340',0xda1:'488d5158',0xe5f:'48894a40'})
            p.require(old.rip(mem,0xe58,'488d0d')==0xd90,'CMOS installer method binding')
            row['indirect_chain']=['0x74b loads GUID','0x7c3 writes object +0x58','0xe58/0xe5f binds method +0x40 to 0xd90',
                                   '0x6ef calls the method','0xda1 puts &object->GUID into RDX','0xdb9 installs']
        if name=='SiliconDataInitDxe':
            p.require(a.guid(mem,old.rip(mem,0x12a3,'488d0d'))==HOBS[0],'silicon HOB identity')
            old.verify_ops(mem,{0x12b4:'48b90e00000000000080'})
            row['required_guid_hob']=HOBS[0]
        if name=='CsrPseudoOffsetInitDxe':
            first=old.rip(mem,0x12ab,'4c8b05')
            p.require(old.rip(mem,0x129e,'488b15')==first+8 and a.guid(mem,first)==HOBS[1],'CSR HOB identity')
            row['required_guid_hob']=HOBS[1]
        if name.startswith('PasswordSupport'):
            p.require(a.guid(mem,old.rip(mem,0x200e,'488d0d'))==UPSTREAM and UPSTREAM in deps,'installer prior service')
            old.verify_ops(mem,{0x2015:'ff9040010000',0x201b:'4885c0'})
            row['required_prior_LocateProtocol_at_0x2015']=UPSTREAM
        files[name]=file
        evidence[name]=row
    for n in old.MODULE_NAMES:
        files[n],=[x for x in cat if x.guid==a.MODULES[n]]
    return files,evidence


def run(args,work,env,media,a,old,dependencies,launch,compile_guest):
    from catalog import inventory
    from pcd_next import ptr_defaults,with_pointer
    from probe import fixture_volume,image_address,executed_instructions
    cap=a.load_stock(args.stock,'2003')
    cat=inventory(a,cap)
    selected,report=provider_files(cat,a,old)
    hob_refs={g:[] for g in HOBS}
    for file in cat:
        if file.kind!=6:
            continue
        for tag,body in file.parts:
            if tag not in (0x10,0x12):
                continue
            for guid in HOBS:
                if UUID(guid).bytes_le in body:
                    hob_refs[guid].append({'ffs_guid':file.guid,'fv_guid':file.volume,'pe_or_te_sha256':p.sha(body)})
    upstream,=[f for f in cat if f.guid==UPSTREAM_FFS]
    upstream_pe,=upstream.sections(0x10)
    upstream_expr,=upstream.sections(0x13)
    upstream_mem=mapped(upstream_pe)
    p.require(a.guid(upstream_mem,old.rip(upstream_mem,0x12e4,'488d15'))==UPSTREAM and
              a.guid(upstream_expr,18)==PROVIDERS['RegAccessDxe'][1],'prior dependency ties back to RegAccessDxe')
    old.verify_ops(upstream_mem,{0x12fd:'ff9080000000'})
    report['PasswordSupport dependency installer']['prior_protocol_static']={
        'protocol':UPSTREAM,'source_ffs':UPSTREAM_FFS,'ffs_sha256':p.sha(upstream.ffs),'pe_sha256':p.sha(upstream_pe),
        'install':'GUID loaded at 0x12e4, InstallProtocolInterface at 0x12fd',
        'depends_on':PROVIDERS['RegAccessDxe'][1],'execution':'static only'}
    keys=list(PROVIDERS)
    wanted=[v[1] for v in PROVIDERS.values()]
    p.require([dependencies['Setup'][i] for i in (2,4,5,9)]==wanted[:4] and dependencies['PasswordSupport'][1]==wanted[4],
              '2003 Setup and PasswordSupport dependencies')
    payload,source=ptr_defaults(cat)
    base=args.qemu.parent/'share/edk2-x86_64-code.fd'
    value,stock=p.stock_pcd(args.baseline,args.stock,'2003')
    p.require(source['raw_sha256']==stock['databases'][0]['database_sha256'],'second PCD is from this 2003 CAP')
    extended,metadata=p.build_code(base.read_bytes(),value,lambda data,count,ecam:with_pointer(data,count,ecam,payload))
    args.code=work/'fixture-two-pcds.fd'
    args.code.write_bytes(extended)
    batch=keys+['Setup','PasswordSupport']
    service_fv=fixture_volume([selected[n].ffs for n in batch])
    browser_fv=fixture_volume([selected['AMITSE'].ffs])
    (work/'services.fv').write_bytes(service_fv)
    (work/'browser.fv').write_bytes(browser_fv)
    lines=['#define SERVICE_SIZE '+str(len(service_fv)),'#define BROWSER_SIZE '+str(len(browser_fv))]
    for key,guids in [('protocols',wanted+[UPSTREAM]),('board_hobs',HOBS)]:
        lines.append('static GUID '+key+'[] = {'+','.join(map(old.cguid,guids))+'};')
    (work/'providers.h').write_text('\n'.join(lines)+'\n',encoding='ascii')
    (work/'volumes.S').write_text('.section .rdata,"dr"\n.p2align 4\n.global service_fv\nservice_fv: .incbin "services.fv"\n'
                                 '.p2align 4\n.global browser_fv\nbrowser_fv: .incbin "browser.fv"\n',encoding='ascii')
    guest=compile_guest(args,work,env,media/'EFI/BOOT/BOOTX64.EFI','services',['volumes.S'])
    vars_file=work/'services-vars.fd'
    shutil.copyfile(args.ovmf_vars,vars_file)
    raw,base,trace=launch(args,work,env,media,vars_file,'services','services')
    rows=re.findall(r'^S2003 (\S+) ([0-9a-f]+)$',raw,re.M)
    stages={}
    notify=[]
    stage=None
    for key,bit in rows:
        val=int(bit,16)
        if key in ('services.before','services.after','services.after_amitse'):
            stage=stages.setdefault(key,{})
        elif key=='services.notification':
            notify.append(val)
        elif stage is not None and key in ('services.setup_missing','services.passwordsupport_missing','services.provider_missing',
                                           'services.SetupHii','services.SetupConfigAccess','services.TseHii',
                                           'services.TseResident','services.TseFormBrowser2'):
            stage[key]=val
    pre=stages['services.before']
    post=stages['services.after']
    p.require('services.failure' not in dict(rows) and dict(rows)['services.board_hobs']=='0000000000000000','provider HOB conditions')
    p.require(pre['services.setup_missing']==0x234 and post['services.setup_missing']==0x34 and 3 in notify,
              'native 2003 CmosDxe protocol notification and reduced Setup mask')
    p.require(post['services.passwordsupport_missing']==2 and post['services.SetupHii']==post['services.SetupConfigAccess']==0,
              '2003 original HII owner state')
    final=stages['services.after_amitse']
    p.require(final['services.TseResident']==final['services.TseFormBrowser2']==1 and not final['services.SetupConfigAccess'],
              '2003 resident AMITSE owns a FormBrowser2 implementation')
    pivots={'SiliconDataInitDxe':[0x12a3,0x12b4,0x1329],'CsrPseudoOffsetInitDxe':[0x129e,0x12ab,0x13cb,0x13ba],
            'CmosDxe':[0x74b,0x7c3,0xe58,0x6ef,0xda1,0xdb9],'AMITSE':[0x8fd,0x900,0x907,0xa07,0xa0a,0xa1b,0xa1e,0x11f5,0x1234]}
    details={}
    for name,file in selected.items():
        addr=image_address(raw.encode('ascii','replace'),file.guid)
        row={'loaded':bool(addr)}
        if addr:
            stock_pe,=file.sections(0x10)
            pcs=executed_instructions(trace,addr[0],len(mapped(stock_pe)))
            lines=raw.partition('Loading driver '+file.guid.upper())[2]
            segment=re.split(r'Loading driver [0-9A-F]{8}-|^S2003 services.dispatch_return',lines,maxsplit=1,flags=re.M)[0]
            failed=re.search(r'Error: Image at [0-9A-Fa-f]+ start failed: ([^\r\n]+)',segment)
            row['start_failure']=failed[1] if failed else None
            if name in ('SiliconDataInitDxe','CsrPseudoOffsetInitDxe'):
                # These two short-lived images reuse the same load address in this VM.
                p.require(row['start_failure']=='Not Found','separate stock StartImage error for '+name)
            else:
                row['entry_seen']=addr[1]-addr[0] in pcs
                row['translated_original_rvas']=[hex(k) for k in pivots.get(name,[]) if k in pcs]
        details[name]=row
    p.require(set(details['CmosDxe']['translated_original_rvas'])=={hex(k) for k in pivots['CmosDxe']} and
              'InstallProtocolInterface: '+wanted[3].upper() in raw,'original CMOS register call')
    p.require('0xa1e' in details['AMITSE']['translated_original_rvas'] and
              details['AMITSE']['start_failure'] is None and
              'InstallProtocolInterface: B9D4C360-BCFB-4F9B-9298-53C136982258' in raw,
              '2003 board-default GetPtr and GetSize returns, followed by a resident browser')
    stop=[x.rsplit('MdeModulePkg/',1)[-1] for x in raw.splitlines() if 'ASSERT ' in x]
    return {'static_installers':report,'observer_efi_sha256':guest,'second_2003_PCD_source':source,
            'two_token_fixture':metadata,'service_FV_ffs_order':batch,'service_FV_sha256':p.sha(service_fv),
            'AMITSE_FV_sha256':p.sha(browser_fv),'native_provider_evidence':details,'stages':stages,
            'observed_protocol_notifications':[wanted[i] if i<len(wanted) else UPSTREAM for i in notify],
            'required_silicon_CSR_hobs_present':[False,False],'stock_PEI_binaries_containing_these_GUIDs_static_only':hob_refs,
            'native_AMITSE_ECAM_qmp':'0x0000000080000000','assertions':stop}

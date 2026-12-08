"""Run the SE 2003 IA32 PEI HOB producers with its own native x64 DXE consumers."""
import re
import struct

import build_platform as p
from services import HOBS, PROVIDERS, UPSTREAM, UPSTREAM_FFS, mapped, provider_files


def run_mixed(args,work,env,media,a,old,launch,compile_guest):
    from catalog import inventory
    from mixed import DEB,MIXED_CODE,templates
    from pcd_next import ptr_defaults,with_pointer
    from pei_control import PEIMS,add_original_peims
    from probe import executed_instructions,fixture_volume
    cap=a.load_stock(args.stock,'2003')
    cat=inventory(a,cap)
    files,_=provider_files(cat,a,old)
    files['Upstream'],=[f for f in cat if f.guid==UPSTREAM_FFS]
    aux='17843a87-5ec9-4ad4-be5e-e9eeea706525'
    files['NativeFallbackService'],=[f for f in cat if f.guid=='b11e930d-a082-42e2-a7f2-c63767a4d3e7']
    fallback_pe,=files['NativeFallbackService'].sections(0x10)
    fallback_mem=mapped(fallback_pe)
    p.require(a.guid(fallback_mem,old.rip(fallback_mem,0x7a6,'488d15'))==aux,'native auxiliary service registration')
    name_at=old.rip(fallback_mem,0x74c,'488d0d')
    key='SIBoardItemControl'.encode('utf-16le')+b'\0\0'
    p.require(fallback_mem[name_at:name_at+len(key)]==key,'2003 board control variable')
    old.verify_ops(fallback_mem,{0x757:'ff5048',0x75a:'4885c0',0x7b1:'ff9080000000'})
    setup_pe,=files['Setup'].sections(0x10)
    setup=mapped(setup_pe)
    connected='dbc9fd21-fad8-45b0-9e78-27158867cc93'
    p.require(a.guid(setup,old.rip(setup,0x141f,'488d0d'))==connected and
              old.rip(setup,0x1418,'488d15')==0x10cc,'2003 native Setup BDS notify target')
    peims={name:a.one((f for f in cat if f.guid==guid),name) for name,guid in PEIMS.items()}
    for name,f in peims.items():
        te,=f.sections(0x12)
        p.require(struct.unpack_from('<H',te,2)[0]==0x14c and f.kind==6,name+' IA32 stock PEIM')
    pcivalue,stock=p.stock_pcd(args.baseline,args.stock,'2003')
    payload,ptr_info=ptr_defaults(cat)
    p.require(ptr_info['raw_sha256']==stock['databases'][0]['database_sha256'],'2003 original PCD binding')
    code,variables=templates(args.deb)
    dual,_=p.build_code(code,pcivalue,lambda raw,count,value:with_pointer(raw,count,value,payload),MIXED_CODE)
    hardware=add_original_peims(dual,[f.ffs for f in peims.values()])
    args.code=work/'mixed-2003-code.fd'
    args.code.write_bytes(hardware)
    vars_file=work/'mixed-2003-vars.fd'
    vars_file.write_bytes(variables)
    flash={'version':'2003','storage':'standard pflash OVMF mapping'}
    stock_payload=cap[4096:]
    block_size=0x10000
    board_flash_base=0xfc000000
    backup_block=0xff110000-board_flash_base
    signature=0xff114000-board_flash_base
    p.require(len(stock_payload)==0x4000000 and len(variables)+len(hardware)==0x400000 and
              stock_payload[signature:signature+8]==b'ASUSBKP$' and stock_payload.count(b'ASUSBKP$')==1,
              'full stock 64 MiB capsule payload and backup-store header')
    flash.update(stock_flash_base=hex(board_flash_base),stock_backup_block_base='0xff110000',
                 stock_backup_block_size=block_size,stock_backup_block_sha256=p.sha(stock_payload[backup_block:backup_block+block_size]))
    if args.only=='mixed-rom':
        # PC's ROM device maps exactly 64 MiB at the top of 32-bit physical space.
        # The entire 60 MiB below OVMF is byte-for-byte the official capsule payload.
        lower=stock_payload[:0x3c00000]
        rom=lower+variables+hardware
        args.stock_rom=work/'stock-lower-and-test-ovmf.rom'
        args.stock_rom.write_bytes(rom)
        p.require(len(rom)==len(stock_payload) and rom[:len(lower)]==stock_payload[:len(lower)],'whole stock lower flash readback')
        flash.update(storage='QEMU PC default ROM device, read-only; stock lower 60 MiB plus mixed OVMF top 4 MiB',
                     original_region_sha256=p.sha(lower),region_start='0xfc000000',region_end='0xffbfffff',test_rom_sha256=p.sha(rom))
    order=[*old.MODULE_NAMES,*PROVIDERS,'Upstream','NativeFallbackService']
    stage_files={'service':['CmosDxe','SiliconDataInitDxe','CsrPseudoOffsetInitDxe','RegAccessDxe'],
                 'browser':['AMITSE'],'setup':['Setup'],
                 'password':['Upstream','PasswordSupport dependency installer','NativeFallbackService'],
                 'consumer':['PasswordSupport']}
    header=['#define TEST_MIXED 1']
    assembly=['.section .rdata,"dr"']
    volumes={}
    for stage,names in stage_files.items():
        data=fixture_volume([files[n].ffs for n in names])
        (work/(stage+'.fv')).write_bytes(data)
        assembly.extend(['.p2align 4','.global '+stage+'_fv',stage+'_fv: .incbin "'+stage+'.fv"'])
        header.append('#define '+stage.upper()+'_SIZE '+str(len(data)))
        volumes[stage]=p.sha(data)
    watched=[v[1] for v in PROVIDERS.values()]+[UPSTREAM,aux,connected]
    for label,guids in [('protocols',watched),('board_hobs',HOBS),('tracked',[files[n].guid for n in order])]:
        header.append('static GUID '+label+'[] = {'+','.join(map(old.cguid,guids))+'};')
    (work/'providers.h').write_text('\n'.join(header)+'\n',encoding='ascii')
    (work/'mixed_fvs.S').write_text('\n'.join(assembly)+'\n',encoding='ascii')
    guest=compile_guest(args,work,env,media/'EFI/BOOT/BOOTX64.EFI','services',['mixed_fvs.S'])
    raw,base,trace=launch(args,work,env,media,vars_file,'mixed','mixed')
    hobs=None
    stages={}
    registration=[]
    addresses={}
    current=None
    index=None
    for key,v in re.findall(r'^S2003 (\S+) ([0-9a-f]+)$',raw,re.M):
        value=int(v,16)
        if key=='services.before' or key.startswith('services.after'):
            current=stages.setdefault(key,{'resident':[]})
        elif key=='services.notification':
            registration.append(watched[value])
        elif key=='services.board_hobs':
            hobs=value
        elif key=='services.resident_index':
            index=order[value]
            current['resident'].append(index)
        elif key=='services.resident_image_base':
            addresses[index]=value
        elif key in ('services.setup_missing','services.passwordsupport_missing','services.provider_missing',
                     'services.SetupHii','services.SetupConfigAccess','services.TseHii','services.TseResident','services.TseFormBrowser2'):
            current[key]=value
    p.require(hobs==3 and all(PROVIDERS[n][1] in registration for n in stage_files['service']),
              'both 2003 PEI HOBs and all four stock setup prerequisites')
    p.require(stages['services.after']['services.setup_missing']==0 and stages['services.after_amitse']['services.TseFormBrowser2']==1,
              '2003 Setup DEPEX and original AMITSE')
    status=stages.get('services.after_setup',{})
    p.require('Setup' in status.get('resident',[]),'native 2003 Setup driver returned successfully and is resident')
    qword=(work/'mixed-flash-qword.txt').read_text()
    sample=re.fullmatch(r'\s*0*[fF]{2}114000:\s+0x([0-9a-fA-F]{16})\s*',qword)
    if sample:
        observed=int(sample[1],16).to_bytes(8,'little')
        flash['guest_backup_header_matches_original']=observed==stock_payload[signature:signature+8]
        flash['QMP_qword_sha256']=p.sha(observed)
    else:
        p.require(re.fullmatch(r'\s*0*[fF]{2}114000:\s*Cannot access memory\s*',qword),'unexpected QMP flash response')
        flash['guest_backup_header_matches_original']=False
        flash['QMP_physical_address']='unmapped'
    if args.only=='mixed-rom':
        tree=(work/'mixed-memory-map.txt').read_text()
        lines=[line.strip() for line in tree.splitlines() if 'pc.bios' in line and 'fc000000-' in line.lower()]
        p.require(flash['guest_backup_header_matches_original'] and
                  any(re.search(r'fc000000-0*ffffffff.*\brom\b',s,re.I) for s in lines),'stock lower range is mapped as ROM')
        flash['guest_readonly_FD_range']='0xfc000000-0xffffffff, pc.bios ROM'
    text=trace.read_text(encoding='ascii',errors='replace')
    site=re.search(r'^0x([0-9a-f]+):\s+ba 00 40 11 ff\s+movl\s+\$0xff114000',text,re.M)
    p.require(site,'stock credential-store installer sampled')
    supplier_base=int(site[1],16)-0x2240
    supplier_pe,=files['PasswordSupport dependency installer'].sections(0x10)
    sup=executed_instructions(trace,supplier_base,len(mapped(supplier_pe)))
    flash['native_installer_translated_rvas']=[hex(k) for k in
        (0x4d4,0x1f38,0x1ff0,0x2240,0x2245,0x224f,0x2252,0x2255,0x2257,0x225a,0x2270,0x1ff5,0x1ff8,0x200e,0x2015,0x204a,0x20cc,0x216d) if k in sup]
    p.require({0x2240,0x2245,0x224f,0x2252,0x2255,0x1ff8}<=sup,'actual original backup-area check')
    final=stages.get('services.after_password_chain',{})
    if args.only=='mixed-rom':
        p.require(PROVIDERS['PasswordSupport dependency installer'][1] in registration and
                  final['services.passwordsupport_missing']==0 and 0x20cc in sup,'original 2003 password service registered')
    else:
        p.require(not flash['guest_backup_header_matches_original'] and final['services.passwordsupport_missing']==2 and
                  0x20cc not in sup,'control with no board backup area')
    landmarks={'RegAccessDxe':[0x11a4,0x11b2],'SiliconDataInitDxe':[0x12a3,0x1318,0x1329],
               'CsrPseudoOffsetInitDxe':[0x129e,0x13a8,0x13ba],'CmosDxe':[0x74b,0xe58,0x6ef,0xda1,0xdb9],
               'AMITSE':[0x8fd,0x900,0x907,0xa07,0xa0a,0xa1b,0xa1e,0x11f5,0x1234],
               'Setup':[0x10cc,0x1201,0x1251,0xc88,0xe03,0xe2b,0x1418,0x141f,0x1426,0x1588,0x9268],
               'PasswordSupport dependency installer':[0x2015,0x204a,0x20cc],'Upstream':[0x12e4,0x12fd],
               'NativeFallbackService':[0x74c,0x757,0x75a,0x75d,0x7a6,0x7b1,0x83a],
               'PasswordSupport':[0x564,0xf50,0xfce,0x8c3,0x8ce,0x8d0,0x8d9,0x1338]}
    original={}
    for name,addr in addresses.items():
        pe,=files[name].sections(0x10)
        mem=mapped(pe)
        hits=executed_instructions(trace,addr,len(mem))
        entry=p.u32(pe,p.u32(pe,60)+40)
        original[name]={'entry_seen':entry in hits,'translated_original_rvas':[hex(k) for k in landmarks.get(name,[]) if k in hits]}
    if args.only=='mixed-rom':
        pwd_pe,=files['PasswordSupport'].sections(0x10)
        mem=mapped(pwd_pe)
        old.verify_ops(mem,{0x56d:'e80e000000',0x575:'e8d6090000'})
        p.require(a.guid(mem,old.rip(mem,0x8bc,'488d0d'))==aux,'original PasswordSupport extra protocol')
        for op in re.finditer(r'^0x([0-9a-f]+):\s+e8 d6 09 00 00\s+callq?',text,re.M):
            at=int(op[1],16)-0x575
            if not re.search(r'^0x'+format(at+0x56d,'x')+r':\s+e8 0e 00 00 00',text,re.M):
                continue
            hits=executed_instructions(trace,at,len(mem))
            original['PasswordSupport']={'entry_seen':0x564 in hits,'resident': 'PasswordSupport' in addresses,
                'translated_original_rvas':[hex(k) for k in landmarks['PasswordSupport'] if k in hits]}
            break
        p.require(original.get('PasswordSupport',{}).get('entry_seen'),'actual native PasswordSupport entry')
        p.require({'0x757','0x75d','0x83a'}<=set(original['NativeFallbackService']['translated_original_rvas']) and
                  '0x7b1' not in original['NativeFallbackService']['translated_original_rvas'] and
                  '0x8d0' in original['PasswordSupport']['translated_original_rvas'],'native auxiliary service and caller conditions')
    stop='guest reached final observation' if 'S2003 services.complete 0000000000000001' in raw else 'bounded stop during normal dispatch'
    exceptions=re.findall(r'Exception Type\s*[-:]\s*([^\r\n]+)',raw)
    rip=int(re.search(r'\bRIP=([a-fA-F0-9]+)',(work/'mixed-registers.txt').read_text())[1],16)
    stopped_in={}
    for name,addr in addresses.items():
        pe,=files[name].sections(0x10)
        if addr<=rip<addr+len(mapped(pe)):
            stopped_in={'resident_image':name,'rva':hex(rip-addr)}
    return {'stock_cap_sha256':p.sha(cap),'Debian_package_sha256':DEB,'mixed_base_code_sha256':MIXED_CODE,
            'mixed_VARS_template_sha256':p.sha(variables),'test_OVMF_CODE_sha256':p.sha(hardware),
            'observer_efi_sha256':guest,'PCD_pointer_from_2003':ptr_info,
            'PEI':{n:{'ffs_guid':f.guid,'ffs_sha256':p.sha(f.ffs),'te_sha256':p.sha(f.sections(0x12)[0])} for n,f in peims.items()},
            'PI_guid_HOBs_present':list(HOBS),'phase_contents':stage_files,'phase_FV_sha256':volumes,
            'original_component_sha256':{n:{'guid':f.guid,'ffs':p.sha(f.ffs),'pe':p.sha(f.sections(0x10)[0])} for n,f in files.items()},
            'actual_protocol_notifications':registration,'actual_guest_services':stages,'resident_original_code':original,
            'Setup_deferred_notification':{'protocol':connected,'callback_rva':'0x10cc','registration_call':'0x1426',
                  'published_by_platform':not bool(final['services.provider_missing']&128)},
            'auxiliary_service':{'protocol':aux,'stock_installer':files['NativeFallbackService'].guid,
                  'required_board_variable':'SIBoardItemControl','stock_GetVariable':'0x757',
                  'registered':aux in registration},
            'original_backup_flash':flash,'AMITSE_native_store_QMP_readback':'0x0000000080000000','stop':stop,
            'exceptions':exceptions,'sampled_native_RIP':stopped_in}

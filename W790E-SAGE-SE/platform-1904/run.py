"""Observe the stock 1904 AMITSE and the complete NATIVE12 files under normal PI dispatch."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from uuid import UUID

HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
VALIDATION = BOARD/'validation-20261208' if (BOARD/'validation-20261208').is_dir() else BOARD
sys.path[:0] = [str(VALIDATION/'native-menu'), str(VALIDATION/'stock-2003'),
                str(BOARD/'native-path-1904'), str(BOARD/'platform-2003')]
import assess
import build_platform
import firmware as fw
import probe
import verify_menu
from catalog import inventory
from pcd_next import ptr_defaults,with_pointer
from producers import producers

DRIVERS = {
    'RegAccessDxe': ('56d60ee4-5ccf-485c-bbbb-fedae2b24146','fd480a76-b134-4ef7-adfe-b0e054639807'),
    'SiliconDataInitDxe': ('fe9af6aa-17f9-4a67-b009-e37579385de5','83e72b1e-6842-407c-96c3-6bdee8255034'),
    'CsrPseudoOffsetInitDxe': ('41fa68ea-3af0-458b-afd5-1eefe9dd6f66','07e53e7b-e480-480d-b74d-21ae179b7178'),
    'CmosDxe': ('3237418a-478c-4700-b59f-768e2ccbc726','9851740c-22e0-440d-9090-ef2d71c251c9'),
}
BDS='8f4b8f82-9b91-4028-86e6-f4db7d4c1dff'
INVENTORY={'InventoryBoard':'cef68c66-06ab-4fb3-a3ed-5ffa885b5725',
           'InventoryService':'b13edd38-684c-41ed-a305-d7b7e32497df'}
TRACKED=(*probe.NAMES,*DRIVERS,*INVENTORY,'Bds')
HOBS = ['7650a0f2-0d91-4b0c-923b-bdcf22d16435','5921e6f4-d672-45ca-bff1-3447a41e214a',
        'd5367802-b873-4c0f-b544-31b7ccf5c555']
CASES = {'stock-browser': [('StockAMITSE',)],
         'native12-services': [('SiliconDataInitDxe','CsrPseudoOffsetInitDxe','RegAccessDxe'),
                               ('CmosDxe',),('Provider','Setup'),('AMITSE',)]}
CASES['native12-board-defaults']=CASES['native12-services']
CASES['native12-menu-data']=[*CASES['native12-services'][:-1],('MenuData','AMITSE')]
PIVOTS = {'StockAMITSE': (0x5a0,0x7fd,0x800,0x807,0x8ee,0x907,0x90a,0x91b,0x91e),
          'AMITSE': (0x5a0,0x7fd,0x800,0x807,0x8ee,0x907,0x90a,0x91b,0x91e),
          'RegAccessDxe': (0x11a4,0x11b2),
          'SiliconDataInitDxe': (0x12a3,0x12b4,0x1318,0x1329),
          'CsrPseudoOffsetInitDxe': (0x129e,0x12ab,0x13a8,0x13ba,0x13cb),
          'CmosDxe': (0x6ef,0x74b,0x7c3,0xe58,0xda1,0xdb9),
          'Bds': (0x113a2,0x25e0,0x1904),
          'Setup': (0x13d2,0x1078,0x11fd,0xc34,0xdaf,0xdd7,0x9fac,0x9fc4,0x36aa,0x36ec,0x1a75f8),
          'InventoryBoard':(0x52a,0x536),'InventoryService':(0x3d47,0x3d52)}

def dump(path, value):
    path.write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8',newline='\n')

def scratch_root(path):
    # Zig and QEMU need ordinary drive paths when a nested working directory is new.
    resolved=Path(os.path.abspath(path))
    fw.require('.tmp-codex' in resolved.parts and (os.name!='nt' or resolved.drive.lower()!='c:'),'project .tmp-codex')
    resolved.mkdir(parents=True,exist_ok=True)
    return resolved

def values(record,name):
    return [int(s.split()[1],16) for s in record['events'] if s.startswith(name+' ')]

def check_x64(name,record):
    fw.require(values(record,'PLATFORM_ECAM')==[0x80000000] and values(record,'BOARD_PCD_NAMESPACE')==[1],
               name+' guest PCD result')
    browser='StockAMITSE' if name=='stock-browser' else 'AMITSE'
    hits=record['drivers'][browser]['observed_rvas']
    fw.require(all(hits[hex(r)] for r in (0x7fd,0x800,0x807,0x907)),name+' original Get64 continuation')
    if name in ('stock-browser','native12-services'):
        fw.require(record['amitse_global_ecam_qmp_readback']=='0x80000000' and record['assertions'] and
                   not hits['0x90a'],name+' single-token control')
    else:
        fw.require(hits['0x90a'] and hits['0x91e'] and values(record,'PLATFORM_PTR_DEFAULT_BYTES')==[152],
                   name+' original GetPtr/GetSize continuation')
    if name!='stock-browser':
        cmos=record['drivers']['CmosDxe']
        fw.require(cmos['watched_installs_during_start']==[DRIVERS['CmosDxe'][1]] and
                   3 in values(record,'PROTOCOL_NOTIFICATION') and 0x3cb in values(record,'SETUP_DEPENDENCY_MASK'),
                   name+' original CMOS installation')
    if name=='native12-menu-data':
        fw.require(values(record,'AMITSE_OWNS_FORM_BROWSER2')[-1]==1 and values(record,'COMPLETED')==[1],
                   name+' original resident form browser')

def pe_bytes(ffs):
    return assess.one((s for k,s in assess.sections(ffs[24:]) if k==0x10),'PE32 section')

def prepare(args,work):
    pcd = build_platform.make_test_firmware(args.code,args.stock,'1904',VALIDATION,work/'test-code.fd')
    original = assess.load_stock(args.stock,'1904')
    catalog = inventory(assess,original)
    record = getattr(args,'candidate_record',None)
    if record:
        review = args.review.read_bytes()
        fw.require(record['board']=='ASUS Pro WS W790E-SAGE SE' and record['version']=='1904' and
                   record['stock_sha256']==fw.STOCK and len(review)==record['bytes']==67112960 and
                   fw.sha(review)==record['sha256'] and fw.sha(review[4096:])==record['body_sha256'],
                   '1904 candidate CAP and body match the component readback')
    else:
        review = fw.read_image(args.review)
    source = '1904 optional password' if record else 'NATIVE12'
    files = probe.source_files(fw,review)
    for name,data in files.items():
        pe = pe_bytes(data)
        expected = record['components'][name] if record else {'sha256':fw.MODULE_HASHES[name],'bytes':len(pe)}
        fw.require(fw.sha(pe)==expected['sha256'] and len(pe)==expected['bytes'],name+' '+source+' readback')
    ids = {**fw.GUIDS, 'StockAMITSE':fw.GUIDS['AMITSE'],'Bds':BDS,**INVENTORY,'MenuData':'fe612b72-203c-47b1-8560-a66d946eb371',
           **{n:v[0] for n,v in DRIVERS.items()}}
    for name in ('StockAMITSE','Bds',*DRIVERS,*INVENTORY):
        file = assess.one((f for f in catalog if f.guid==ids[name]),name)
        files[name]=file.ffs
    manifests = {}
    for name,data in files.items():
        pe=pe_bytes(data)
        manifests[name]={'source':source if name in fw.GUIDS else 'stock 1904',
                         'guid':ids[name],'ffs_sha256':fw.sha(data),'pe_sha256':fw.sha(pe)}
    reviewed=inventory(assess,review)
    menu,=[f for f in reviewed if f.guid==ids['MenuData']]
    stock_menu,=[f for f in catalog if f.guid==menu.guid]
    subtype,=menu.sections(0x18)
    fw.require(subtype[:16]==UUID(menu.guid).bytes_le and b'$SPF' in subtype,'1904 AMITSESetupData subtype')
    if record:
        hii=fw.resources(pe_bytes(files['Setup']))[0]
        fw.require(fw.sha(hii)==record['menu_resources']['Setup_HII'] and
                   fw.sha(menu.ffs)==record['menu_resources']['AMITSESetupData'],
                   'candidate original Setup HII and AMITSESetupData readback')
    files['MenuData']=menu.ffs
    manifests['MenuData']={'source':source,'guid':menu.guid,'fv_guid':menu.volume,'ffs_sha256':fw.sha(menu.ffs),
                           'stock_ffs_sha256':fw.sha(stock_menu.ffs),'freeform_section_body_sha256':fw.sha(subtype)}
    # Both executables must use the same original Get64 and store sequence.
    for name in ('AMITSE','StockAMITSE'):
        pe=pe_bytes(files[name])
        at=fw.map_rva(pe,0x7f1,29)
        fw.require(pe[at:at+5]==bytes.fromhex('ba 0a000000') and pe[at+12:at+15]==bytes.fromhex('ff5020') and
                   pe[at+22:at+29]==bytes.fromhex('488905322b0800'),'AMITSE ECAM call and storage')
    payload,ptr=ptr_defaults(catalog)
    extended,layout=build_platform.build_code(args.code.read_bytes(),pcd['stock']['databases'][0]['mapping'][0]['value'],
        lambda raw,pei,value:with_pointer(raw,pei,value,payload))
    (work/'test-two-pcds.fd').write_bytes(extended)
    original_producers=producers(fw,catalog,DRIVERS,HOBS,pcd['stock']['databases'])
    return files,ids,{'stock_pcd':pcd,'second_stock_pcd':ptr,'two_token_ovmf':layout,'producers':original_producers,
                      'components':manifests,'review_image_sha256':fw.sha(review)}

def build_guest(directory,phases,files,ids,args,env):
    record=getattr(args,'candidate_record',None)
    if record:
        setup=pe_bytes(files['Setup'])
        image_base=fw.u64(setup,fw.u32(setup,60)+48)
        for slot,name in ((0x2bde0,'setup_callback_rva'),(0x2bdd8,'setup_route_rva')):
            rva=int(record[name],16)
            fw.map_rva(setup,rva,1)
            fw.require(fw.u64(setup,fw.map_rva(setup,slot,8))==image_base+rva,'candidate Setup '+name)
        provider=pe_bytes(files['Provider'])
        image_size=fw.u32(provider,fw.u32(provider,60)+80)
        tables=[]
        for revision,length in ((2,64),(3,72)):
            prefix=struct.pack('<QII',0x3430393152504741,revision,length)
            if provider.count(prefix)==1:
                table_at=provider.index(prefix)
                base=fw.u64(provider,fw.u32(provider,60)+48)
                fw.map_rva(provider,fw.u64(provider,table_at+32)-base,1)
                tables.append((revision,length))
        fw.require(len(tables)==1,'unique supported Provider ABI and mapped Query method')
        provider_revision,provider_size=tables[0]
        for name,width in (('setup_hii',8),('manager_state',4)):
            address=int(record['provider_symbols'][name],16)
            fw.require(0<address<=image_size-width and address%width==0,'candidate Provider '+name)
    elif directory.name=='mixed-menu-update':
        provider=pe_bytes(files['Provider'])
        for start,encoding,following,target in (
                (0x78cd,'488905',0x78d4,0xb620), (0x78d4,'c705',0x78de,0xb618)):
            opcode=bytes.fromhex(encoding)
            offset=fw.map_rva(provider,start,following-start)
            fw.require(provider[offset:offset+len(opcode)]==opcode and
                       following+struct.unpack_from('<i',provider,offset+len(opcode))[0]==target,
                       'reviewed Provider success write')
        fw.require(provider[offset+6:offset+10]==b'\x01\x00\x00\x00','manager_state success value')
    boot=directory/'media/EFI/BOOT'
    boot.mkdir(parents=True)
    volumes=[probe.fixture_volume([files[n] for n in names]) for names in phases]
    for i,volume in enumerate(volumes):
        (directory/f'media/FV{i}.FV').write_bytes(volume)
    deps=probe.setup_dependencies(fw,files['Setup'])
    fw.require([deps[i] for i in (2,4,5,9)]==[v[1] for v in DRIVERS.values()],'1904 Setup dependencies')
    def guids(label,values):
        return 'static GUID '+label+'[]={'+','.join(map(probe.guid_c,values))+'};'
    lengths=','.join(str(len(v)) for v in volumes)
    names=','.join('L"\\\\FV'+str(i)+'.FV"' for i in range(len(volumes)))
    timer=next((i for i,phase in enumerate(phases) if {'AMITSE','StockAMITSE','CmosDxe'}.intersection(phase)),99)
    header=[guids('module_ids',[ids[n] for n in probe.NAMES]),guids('tracked_ids',[ids[n] for n in TRACKED]),
            guids('setup_deps',deps),guids('board_hobs',HOBS),
            guids('watched',[v[1] for v in DRIVERS.values()]),'static const UN module_lengths[]={'+
            ','.join(str(len(pe_bytes(files[n]))) for n in probe.NAMES)+'};',
            'static C16 *const fv_names[]={'+names+'};','static const UN fv_lengths[]={'+lengths+'};',
            '#define BASE_BYTES 4096u','#define BROWSER_BYTES 4096u','#define WITH_BROWSER 0','#define WITH_TIMER 0',
            '#define TEST_PCD 1',f'#define TEST_PTR {int(directory.name.startswith("mixed") or directory.name in ("native12-board-defaults","native12-menu-data"))}',
            f'#define CALL_BDS {int(directory.name.startswith("mixed-bds"))}',
            f'#define TRACE_MENU_UPDATE {int(directory.name=="mixed-menu-update")}',
            f'#define RESTORE_TIMER {int(directory.name in ("mixed-bds-restore","mixed-bds-inventory","mixed-bds-setup"))}',
            f'#define REMAP_ON_CONNECT {int(directory.name=="mixed-bds-setup")}',
            f'#define PHASE_COUNT {len(volumes)}',f'#define TIMER_PHASE {timer}']
    if record:
        header.extend(('#define OPTIONAL_PASSWORD_MENU 1',
                       f'#define EXPECTED_PROVIDER_REVISION {provider_revision}',
                       f'#define EXPECTED_PROVIDER_SIZE {provider_size}',
                       '#define SETUP_CALLBACK_RVA '+hex(int(record['setup_callback_rva'],16)),
                       '#define SETUP_ROUTE_RVA '+hex(int(record['setup_route_rva'],16)),
                       '#define PROVIDER_HANDLE_RVA '+hex(int(record['provider_symbols']['setup_hii'],16)),
                       '#define PROVIDER_STATE_RVA '+hex(int(record['provider_symbols']['manager_state'],16)),
                       '#define OPTIONAL_EXPECT_SET '+str(int(bool(args.legacy_vars)))))
    (directory/'inputs.h').write_text('\n'.join(header)+'\n',encoding='ascii')
    obj=directory/'observe.obj'
    app=boot/'BOOTX64.EFI'
    subprocess.run([args.zig,'clang','-target','x86_64-unknown-windows-msvc','-nostdinc','-isystem',
                    args.zig.parent/'lib/include','-I',VALIDATION/'native-menu','-I',BOARD/'native-path-1904',
                    '-I',directory,'-O2','-Wall','-Wextra','-Werror','-ffunction-sections','-ffreestanding',
                    '-fno-builtin','-fno-stack-protector','-mno-red-zone','-mno-stack-arg-probe','-fshort-wchar',
                    '-c',HERE/'observe.c','-o',obj],check=True,env=env,cwd=directory)
    subprocess.run([args.zig,'lld-link','/entry:efi_main','/subsystem:efi_application','/nodefaultlib','/machine:x64',
                    '/dynamicbase','/fixed:no','/nxcompat','/timestamp:0','/opt:ref',f'/out:{app}',obj],
                   check=True,env=env,cwd=directory)
    result={'observer_efi_sha256':fw.sha(app.read_bytes()),'phase_contents':phases,
            'ram_fv_sha256':[fw.sha(v) for v in volumes]}
    if record:
        result['provider_abi']={'revision':provider_revision,'bytes':provider_size}
    return result

def read_qword(monitor,addr):
    reply=monitor.command('human-monitor-command',**{'command-line':f'xp /1gx {addr:#x}'})
    match=re.fullmatch(r'\s*([0-9A-Fa-f]+):\s+0x([0-9A-Fa-f]{16})\s*',reply)
    fw.require(match and int(match[1],16)==addr,'QMP physical memory read')
    return int(match[2],16)

def boot_case(directory,phases,files,ids,args,env,code):
    summary=build_guest(directory,phases,files,ids,args,env)
    record=getattr(args,'candidate_record',None)
    callback_rva=int(record['setup_callback_rva'],16) if record else 0x1a75f8
    route_rva=int(record['setup_route_rva'],16) if record else 0x1a7aa4
    vars_file=directory/'vars.fd'
    shutil.copyfile(args.vars,vars_file)
    debug=directory/'debug.log'
    assembly=directory/'translated.log'
    disk=json.dumps({'driver':'vvfat','dir':str(directory/'media'),'rw':False,'read-only':True,'node-name':'testmedia'})
    cpu=getattr(args,'cpu','max')
    cmd=[args.qemu,'-L',args.qemu.parent/'share','-machine','q35,accel=tcg','-cpu',cpu,'-m','512','-smp','1',
         '-display','none','-monitor','none','-qmp','stdio','-serial','file:'+str(directory/'serial.log'),'-nic','none','-no-reboot',
         '-debugcon','file:'+str(debug),'-global','isa-debugcon.iobase=0x402','-device','isa-debug-exit,iobase=0xf4,iosize=4',
         '-drive','if=pflash,format=raw,unit=0,readonly=on,file='+str(code).replace(',',',,'),
         '-drive','if=pflash,format=raw,unit=1,file='+str(vars_file).replace(',',',,'),
         '-blockdev',disk,'-device','qemu-xhci,id=xhci','-device','usb-storage,bus=xhci.0,drive=testmedia,bootindex=1',
         '-d','in_asm','-D',assembly]
    ecam=None
    setup_read=None
    sampled_pc=None
    sample=None
    keyboard=False
    with (directory/'stderr.txt').open('wb') as stderr, subprocess.Popen(cmd,stdin=subprocess.PIPE,stdout=subprocess.PIPE,
            stderr=stderr,env=env,cwd=directory,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0)) as guest:
        try:
            monitor=probe.Monitor(guest)
            deadline=time.monotonic()+65
            reason='time limit'
            while guest.poll() is None and time.monotonic()<deadline:
                trace=debug.read_bytes() if debug.exists() else b''
                if directory.name.startswith('mixed-bds') and not keyboard and b'NP ORIGINAL_BDS_ENTRY ' in trace:
                    monitor.command('send-key',keys=[{'type':'qcode','data':'f2'}])
                    keyboard=True
                    deadline=min(deadline,time.monotonic()+15)
                if b'ASSERT ' in trace or b'Exception Type' in trace:
                    time.sleep(.2)
                    reason='OVMF assertion' if b'ASSERT ' in trace else 'UEFI exception'
                    break
                serial=directory/'serial.log'
                if serial.exists() and b'Exception Type' in serial.read_bytes():
                    time.sleep(.4)
                    reason='UEFI exception'
                    break
                time.sleep(.12)
            if guest.poll() is None:
                trace=debug.read_bytes()
                browser=probe.image_address(trace,ids['AMITSE'])
                ranges={}
                for line in trace.decode('ascii','replace').splitlines():
                    if line.startswith('NP IMAGE '):
                        j,low,size=(int(v,16) for v in line.split()[2:])
                        ranges[TRACKED[j]]=(low,size)
                if not browser and 'AMITSE' in ranges: browser=ranges['AMITSE']
                if browser:
                    ecam=read_qword(monitor,browser[0]+0x83340)
                if 'Setup' in ranges:
                    sb=ranges['Setup'][0]
                    setup_read={'config_owner_handle_nonzero':bool(read_qword(monitor,sb+0x2bde8)),
                                'hii_package_handle_nonzero':bool(read_qword(monitor,sb+0x2bdf0)),
                                'installer_success_flag':read_qword(monitor,sb+0x43421)&255,
                                'callback_points_to_native12':read_qword(monitor,sb+0x2bde0)==sb+callback_rva,
                                'route_points_to_native12':read_qword(monitor,sb+0x2bdd8)==sb+route_rva}
                registers=monitor.command('human-monitor-command',**{'command-line':'info registers'})
                match=re.search(r'\bRIP=([0-9a-fA-F]+)',registers)
                sampled_pc=int(match[1],16) if match else None
                if sampled_pc is not None:
                    opcodes=monitor.command('human-monitor-command',**{'command-line':f'x /5i {sampled_pc:#x}'})
                    sample={'rdx_low16':next((hex(int(s,16)&0xffff) for s in re.findall(r'\bRDX=([0-9A-Fa-f]+)',registers)),None),
                            'instructions':[s.split(':',1)[-1].strip() for s in opcodes.splitlines() if ':' in s]}
                if keyboard: monitor.command('screendump',filename=str(directory/'console.ppm'))
            else:
                reason=f'QEMU exit {guest.returncode}'
        finally:
            if guest.poll() is None:
                guest.kill()
                guest.wait(timeout=10)
    trace=debug.read_bytes()
    rows=trace.decode('ascii','replace').splitlines()
    events=[s[3:] for s in rows if s.startswith('NP ') and not s.startswith('NP IMAGE ')]
    resident={}
    for row in rows:
        if row.startswith('NP IMAGE '):
            j,low,size=(int(v,16) for v in row.split()[2:])
            resident[TRACKED[j]]=(low,size)
    fw.require(events and not any(s.startswith('FAIL ') for s in events),f'guest observer failure {events[-4:]}')
    loads={}
    for name in (n for phase in phases for n in phase if n!='MenuData'):
        pe=pe_bytes(files[name])
        entry=fw.u32(pe,fw.u32(pe,60)+40)
        loaded=probe.image_address(trace,ids[name])
        evidence='OVMF loader'
        if not loaded and name in resident:
            addr=resident[name][0]
            loaded=(addr,addr+entry)
            evidence='UEFI LoadedImage FV file path'
        if not loaded:
            loads[name]={'loaded':False}
            continue
        size=fw.u32(pe,fw.u32(pe,60)+80)
        hits=probe.executed_instructions(assembly,loaded[0],size)
        entry=loaded[1]-loaded[0]
        details=trace.decode('ascii','replace').partition('Loading driver '+ids[name].upper())[2]
        details=re.split(r'Loading driver [0-9A-F]{8}-|^NP DXE_RETURN',details,maxsplit=1,flags=re.M)[0]
        failure=re.search(r'Error: Image at [0-9A-Fa-f]+ start failed: ([^\r\n]+)',details)
        installs=re.findall(r'InstallProtocolInterface: ([A-F0-9-]{36})',details)
        pivots=PIVOTS['Setup'][:-1]+(callback_rva,) if name=='Setup' and record else PIVOTS.get(name,())
        loads[name]={'loaded':True,'load_evidence':evidence,'resident_after_dispatch':name in resident,
                     'entry_rva':hex(entry),'entry_seen':entry in hits,
                     'start_failure':failure[1] if failure else None,
                     'watched_installs_during_start':[g.lower() for g in installs if g.lower() in [v[1] for v in DRIVERS.values()]],
                     'observed_rvas':{hex(i):i in hits for i in pivots}}
    assertions=[re.sub(r'.*?(?:MdeModulePkg[/\\])','MdeModulePkg/',s).replace('\\','/') for s in rows if 'ASSERT ' in s]
    serial=(directory/'serial.log').read_text(encoding='ascii',errors='replace')
    exception=re.search(r'Exception Type\s*-\s*([^\r\n]*?)\s+CPU Apic',serial)
    ip=re.search(r'\bRIP\s+-\s+([0-9A-Fa-f]+)',serial)
    fault={}
    if exception and ip:
        pc=int(ip[1],16)
        fault={'type':exception[1],'image_rva':[(n,hex(pc-low)) for n,(low,size) in resident.items() if low<=pc<low+size]}
    inside=[(n,hex(sampled_pc-low)) for n,(low,size) in resident.items() if sampled_pc and low<=sampled_pc<low+size]
    summary.update(events=events,stop=reason,assertions=assertions,drivers=loads,keyboard_f2_sent=keyboard,cpu=cpu,exception=fault,
                   sampled_pc_in_resident_image=inside,cpu_sample=sample,setup_install_readback=setup_read,
                   amitse_global_rva='0x83340',amitse_global_ecam_qmp_readback=hex(ecam) if ecam is not None else None)
    return summary

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    root=Path.cwd()
    scratch=root/'.tmp-codex/W790E-SAGE-SE'
    parser.add_argument('--stock',type=Path,default=root/'local/BIOS-build-inputs/required-build-baselines.zip')
    parser.add_argument('--review',type=Path,default=root/'W790E-SAGE-SE/W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip')
    parser.add_argument('--tools',type=Path,default=scratch/'tools')
    parser.add_argument('--work',type=Path,default=scratch/'platform/1904')
    parser.add_argument('--case',choices=CASES,action='append',dest='cases')
    args=parser.parse_args()
    args.work=scratch_root(args.work)
    tools=args.tools.resolve()
    args.zig=tools/'zig-x86_64-windows-0.14.1/zig.exe'
    args.qemu=tools/'qemu/qemu-system-x86_64.exe'
    args.vars=tools/'qemu/share/edk2-i386-vars.fd'
    args.code=tools/'qemu/share/edk2-x86_64-code.fd'
    fw.require(fw.sha(args.vars.read_bytes())==verify_menu.OVMF_VARS_HASH,'pristine OVMF VARS')
    work=Path(tempfile.mkdtemp(prefix='run-',dir=args.work))
    print(work,flush=True)
    env=verify_menu.local_env(work)
    files,ids,stock=prepare(args,work)
    report={'board':'ASUS Pro WS W790E-SAGE SE','version':'1904',
            'base_commit':'ba967f673bfa351ad9e0169d2e38fc2792550b66',**stock,
            'tool_sha256':{n:fw.sha(getattr(args,n).read_bytes()) for n in ('zig','qemu','code','vars')},
            'observed_hobs_bit_order':HOBS,'watched_protocol_order':[v[1] for v in DRIVERS.values()],'runs':{}}
    for name in args.cases or CASES:
        code=work/('test-two-pcds.fd' if name in ('native12-board-defaults','native12-menu-data') else 'test-code.fd')
        run=boot_case(work/name,CASES[name],files,ids,args,env,code)
        check_x64(name,run)
        report['runs'][name]=run
        print(name,run['stop'],run['amitse_global_ecam_qmp_readback'],run['events'][-6:],flush=True)
        dump(work/'result.json',report)

if __name__=='__main__':
    main()

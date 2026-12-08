"""Reproduce the 2003 stock AMITSE boundary and independent HII credential test."""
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
from zipfile import ZipFile

from build_platform import make_test_firmware, require, sha


HERE = Path(__file__).resolve().parent
FIXTURE_GUID = UUID('9e66dad5-19f3-4285-a712-cce74a8f96b0')
GENERIC_SOURCE = '237427539bfbb4d3883dc56d719b1e341ed9c34adf8aa227b08aec5c29a09d5c'


def write_json(path, obj):
    path.write_text(json.dumps(obj,indent=2)+'\n',encoding='utf-8',newline='\n')


def list_package(a,setup):
    def package(kind, data):
        return (len(data)+4).to_bytes(3,'little')+bytes([kind])+data
    def op(kind, data, scope=False):
        return bytes([kind, len(data)+2+(128 if scope else 0)])+data
    blocks,_=a.hii_resource(setup,a.MODULES['Setup'])
    original,=[data for kind,data in blocks if kind==2]
    security=[]
    administrator=[]
    at=4
    while at<len(original):
        ins=original[at:at+(original[at+1]&127)]
        require(len(ins)>=2,'stock IFR opcode')
        if ins[0]==1 and ins[2:4]==struct.pack('<H',0x271e): security.append(bytearray(ins))
        if ins[0]==12 and ins[6:8]==struct.pack('<H',0x271f): administrator.append(bytearray(ins))
        at+=len(ins)
    form,=security
    action,=administrator
    require(form.hex()=='01861e273b00' and action.hex()=='0c8f4b0002001f270000ffff040000','2003 native form and ACTION shape')
    # New test HII GUID and strings, but the entire Security FORM and ACTION headers
    # (including callback flag, varstore zero and VarStoreInfo) come from this CAP.
    struct.pack_into('<H',form,4,2)
    struct.pack_into('<3H',action,2,4,3,0xffe0)
    forms=op(14,FIXTURE_GUID.bytes_le+struct.pack('<HHB',2,3,0),True)+form+action+op(0x29,b'')*3
    names = ('English','2003 credential test','Test program on Q35','Set or change test password')
    strings = struct.pack('<II16HH',52,52,*([0]*16),1)+b'en-US\0'
    strings += b''.join(b'\x14'+s.encode('utf-16-le')+b'\0\0' for s in names)+b'\0'
    body=package(2,forms)+package(4,strings)+package(0xdf,b'')
    return FIXTURE_GUID.bytes_le+struct.pack('<I',20+len(body))+body


def credential_image(args, work, env, boot, package):
    # Only the generic, freestanding verifier and its public declarations are reused.
    # Every board binding and every image being inspected comes from the 2003 CAP.
    source=args.baseline/'persistence'/'native12-source.zip'
    require(sha(source.read_bytes())==GENERIC_SOURCE,'frozen generic credential implementation')
    with ZipFile(source) as z:
        for name in ('password_core.h','password_core.c','password_crypto.c'):
            (work/name).write_bytes(z.read(name))
    (work/'test.hii').write_bytes(package)
    (work/'test.S').write_text('.section .rdata,"dr"\n.p2align 4\n.global test_package\ntest_package: .incbin "test.hii"\n',encoding='ascii')
    return compile_guest(args,work,env,boot,'credential',['test.S'],['password_core.c','password_crypto.c'])


def compile_guest(args,work,env,boot,name,assemblies,extra=()):
    clang=[args.zig,'clang','-target','x86_64-unknown-windows-msvc','-c']
    flags=['-std=c11','-nostdinc','-isystem',args.zig.parent/'lib/include','-I',work,'-I',args.baseline/'native-menu',
           '-I',args.board/'native-path-2003','-O2','-g0','-ffreestanding','-fno-builtin','-fno-stack-protector',
           '-mno-red-zone','-mno-stack-arg-probe','-fshort-wchar','-Wall','-Wextra','-Werror']
    objects=['layout.obj']
    for c in [HERE/(name+'.c'),*[work/s for s in extra]]:
        obj=c.stem+'.obj'
        subprocess.run(clang+flags+[c,'-o',obj],check=True,cwd=work,env=env)
        objects.append(obj)
    for asm in assemblies:
        obj=Path(asm).stem+'.obj'
        subprocess.run(clang+[asm,'-o',obj],check=True,cwd=work,env=env)
        objects.append(obj)
    subprocess.run([args.zig,'lld-link','/subsystem:efi_application','/entry:efi_main','/nodefaultlib','/machine:x64',
                    '/dynamicbase','/fixed:no','/nxcompat','/timestamp:0','/out:'+str(boot),*objects],check=True,cwd=work,env=env)
    return sha(boot.read_bytes())


def launch(args, work, env, media, vars_path, name, observe):
    from probe import Monitor
    log=work/(name+'.debug')
    trace=work/(name+'.tcg')
    disk=json.dumps({'driver':'vvfat','dir':str(media),'rw':False,'read-only':True,'node-name':'bootfs'})
    cmd=[args.qemu,'-L',args.qemu.parent/'share','-machine','q35,accel=tcg','-cpu','max','-m','512','-smp','1',
         '-display','none','-nic','none','-qmp','stdio','-monitor','none','-serial','none','-debugcon','file:'+str(log),
         '-global','isa-debugcon.iobase=0x402','-device','isa-debug-exit,iobase=0xf4,iosize=4']
    if observe=='mixed' and args.only=='mixed-rom':
        cmd+=['-bios',args.stock_rom]
    else:
        cmd+=['-drive','if=pflash,format=raw,unit=0,readonly=on,file='+str(args.code),
              '-drive','if=pflash,format=raw,unit=1,file='+str(vars_path)]
    cmd+=['-blockdev',disk,'-device','qemu-xhci,id=xhci','-device','usb-storage,bus=xhci.0,drive=bootfs,bootindex=1']
    if observe:
        bounds={'services':'0x1c000000..0x1fcfffff','mixed':'0x01000000..0x1fffffff'}
        cmd+=['-d','in_asm','-D',trace,'-dfilter',bounds.get(observe,'0x1c000000..0x1e7fffff')]
    else:
        cmd+=['-object','rng-builtin,id=entropy','-device','virtio-rng-pci,rng=entropy']
    with (work/(name+'.stderr')).open('wb') as err:
        with subprocess.Popen(cmd,cwd=work,env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=err,
                              creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0)) as proc:
            mon=Monitor(proc)
            try:
                if not observe:
                    code=proc.wait(timeout=600)
                    raw=log.read_text(encoding='ascii',errors='replace')
                    require(code==33 and 'S2003 credential.complete 0000000000000001' in raw,
                            'credential guest failed; see '+str(log)+' ('+str(code)+')')
                    return raw
                deadline=time.monotonic()+60
                while time.monotonic()<deadline and proc.poll() is None:
                    raw=log.read_text(encoding='ascii',errors='replace') if log.exists() else ''
                    if 'ASSERT ' in raw or 'Exception Type' in raw or 'S2003 services.complete 0000000000000001' in raw: break
                    time.sleep(0.1)
                if observe=='mixed':
                    addresses=re.findall(r'S2003 services.resident_index 0000000000000002\r?\nS2003 services.resident_image_base ([0-9a-f]+)',raw)
                    require(addresses,'resident 2003 AMITSE on the mixed PI platform')
                    base=int(addresses[-1],16)
                elif observe=='services':
                    from probe import image_address
                    require('S2003 services.enter_amitse 0000000000000001' in raw,'submit stock AMITSE FV')
                    addr=image_address(raw.encode('ascii','replace'),'b1da0adf-4f77-4070-a88e-bffe1c60529a')
                    require(addr,'dispatcher loaded AMITSE')
                    base=addr[0]
                else:
                    require('S2003 enter_start_image 0000000000000001' in raw,'stock AMITSE start')
                    base=int(re.findall(r'^S2003 image_base ([0-9a-f]+)$',raw,re.M)[-1],16)
                mon.command('stop')
                if observe=='mixed':
                    regs=mon.command('human-monitor-command',**{'command-line':'info registers'})
                    (work/'mixed-registers.txt').write_text(regs,encoding='ascii')
                    slot=mon.command('human-monitor-command',**{'command-line':'xp /1gx 0xff114000'})
                    (work/'mixed-flash-qword.txt').write_text(slot,encoding='ascii')
                    tree=mon.command('human-monitor-command',**{'command-line':'info mtree'})
                    (work/'mixed-memory-map.txt').write_text(tree,encoding='ascii')
                memory=mon.command('human-monitor-command',**{'command-line':'xp /1gx '+hex(base+0x838c0)})
                require(re.fullmatch(r'\s*[0-9a-fA-F]+:\s+0x0*80000000\s*',memory),'AMITSE ECAM store readback '+repr(memory))
                mon.command('quit')
                proc.wait(timeout=10)
                return raw,base,trace
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=10)


def stock_run(args,work,env,media,old,pe):
    from probe import executed_instructions
    vars_path=work/'native-vars.fd'
    shutil.copyfile(args.ovmf_vars,vars_path)
    raw,base,trace=launch(args,work,env,media,vars_path,'native',True)
    code=pe['AMITSE']
    old.verify_ops(code,{0x8fd:'ff5020',0x900:'4c3935',0x907:'488905',0x9f9:'bf02000000',
                         0xa05:'8bd7',0xa07:'ff5028',0xa0a:'488bd8',0xa1b:'ff5038'})
    require(old.rip(code,0x907,'488905')==0x838c0,'stock MOV destination')
    space=str(UUID(bytes_le=code[old.rip(code,0x9fe,'488d0d'):][:16]))
    require(space=='e7ccb2db-c180-4b42-8604-4689a7f610ad','second PCD namespace')
    translated=executed_instructions(trace,base,len(code))
    landmarks=(0x6a0,0x8ba,0x8d0,0x8ec,0x3ff37,0x8fd,0x900,0x907,0x9f4,0x9f9,0x9fe,0xa05,0xa07)
    require(set(landmarks)<=translated and {0xa0a,0x11f5,0x1234}.isdisjoint(translated),'TCG call/return landmarks')
    require('Service.c(1623): MatchGuid != ((void *) 0)' in raw and
            'S2003 pcd.board_namespace_matches 0000000000000001' in raw,'original PCD stop')
    require('S2003 q35.timer_advances 0000000000000001' in raw,'Q35 timer condition')
    masks=[int(x,16) for x in re.findall(r'^S2003 missing_depex_mask ([0-9a-f]+)$',raw,re.M)]
    require(masks==[0x234,2,0],'stock dispatch prerequisites on this boot')
    return {'evidence':'original 2003 AMITSE ran on Q35 with fixture OVMF PCD database',
            'q35_timer_advances':'S2003 q35.timer_advances 0000000000000001' in raw,
            'depex_missing_mask':dict(zip(old.MODULE_NAMES,[hex(n) for n in masks])),
            'native_TCG_instruction_rvas':[hex(n) for n in landmarks],
            'Get64':{'call':'0x8fd','returned_to':'0x900','store_instruction':'0x907',
                     'storage_rva':'0x838c0','QMP_physical_memory_readback':'0x0000000080000000'},
            'next_query':{'call':'0xa07','method':'GetPtr','namespace':space,'token':2,
                          'assertion':'OVMF PcdDxe MatchGuid != NULL','returned_to_0xa0a':False,
                          'following_GetSize_static':'0xa1b'},
            'Setup_own_HII_install_observed':False,'Security_keyboard_observed':False}


def credential_run(args,work,env,media,a,setup):
    boot=media/'EFI/BOOT/BOOTX64.EFI'
    package=list_package(a,setup)
    guest=credential_image(args,work,env,boot,package)
    vars_file=work/'credential-vars.fd'
    shutil.copyfile(args.ovmf_vars,vars_file)
    events=[]
    for i in (1,2):
        raw=launch(args,work,env,media,vars_file,'credential-'+str(i),False)
        markers=[(k,int(v,16)) for k,v in re.findall(r'^S2003 (\S+) ([0-9a-f]+)$',raw,re.M)]
        checks={k:v for k,v in markers if k!='test.boot'}
        require(dict(markers)['test.boot']==i and all(v==1 for v in checks.values()),'fixture guest checks')
        require(all(k in checks for k in ('stock.admin_action','stock.user_action','stock.admin_password','stock.user_password',
                    'stock.native_store_binding','test.resolve_own_callback','test.generation_two','test.B_accepted','test.A_rejected',
                    'stock.native_store_after','credential.complete')),'required fixture assertions')
        require(('test.authorized_change_A_to_B' in checks)==(i==1),'change occurs only on initial boot')
        events.append({'boot':i,'successful_checks':list(checks),'assertions_including_package_bounds':len(markers)-1})
    return {'evidence':'2003-specific test program initiates its own HII ConfigAccess callback; separate real OVMF processes, same VARS',
            'native_controls':'read from the actual 2003 Setup image through EFI_HII_PACKAGE_LIST_PROTOCOL before the test',
            'native_Security_keypress':False,'fixture_formset_and_variable_vendor':str(FIXTURE_GUID),'fixture_variable':'AiTweakerPassword2003Test',
            'stock_store':'AMITSESetup / c811fa38-42c8-4579-a9bb-60e94eddfb34, 0xf013 (81 bytes), absent before and after on Q35',
            'fixture_action':'0xffe0','stock_Security_form':'0x271e','stock_Ai_Tweaker_form':'0x2714','guest_sha256':guest,
            'fixture_binding':'separate formset, actual 2003 Security FORM and Administrator ACTION headers, replacement test strings and QID',
            'test_hii_sha256':sha(package),'generic_core_source_archive_sha256':GENERIC_SOURCE,'boots':events}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    root=Path.cwd()
    cache=root/'.tmp-codex/W790E-SAGE-SE'
    parser.add_argument('--stock',type=Path,default=root/'local/BIOS-build-inputs/vendor-baselines/Pro-WS-W790E-SAGE-SE-ASUS-2003.zip')
    parser.add_argument('--baseline',type=Path,default=HERE.parent)
    parser.add_argument('--tools',type=Path,default=cache/'tools')
    parser.add_argument('--work',type=Path,default=cache/'platform/2003')
    parser.add_argument('--report',type=Path)
    parser.add_argument('--only',choices=('all','native','credential','services','mixed','mixed-rom'),default='all')
    parser.add_argument('--deb',type=Path,default=cache/'platform/ovmf-bookworm.deb')
    args=parser.parse_args()
    if args.report is None:
        args.report=args.work/('latest-'+args.only+'.json')
    for key in ('stock','baseline','tools','work','report'):
        setattr(args,key,getattr(args,key).resolve())
    args.board=args.baseline
    if (args.board/'validation-20261208').is_dir():
        args.baseline=args.board/'validation-20261208'
    sys.path[:0]=[str(args.board/'native-path-2003'),str(args.board/'native-path-1904'),str(args.board/'platform-1904')]
    import test_paths as old
    args.qemu=args.tools/'qemu/qemu-system-x86_64.exe'
    args.zig=args.tools/'zig-x86_64-windows-0.14.1/zig.exe'
    args.ovmf_vars=args.qemu.parent/'share/edk2-i386-vars.fd'
    require(old.file_hash(args.ovmf_vars)==old.OVMF[1],'frozen OVMF VARS template')
    require('.tmp-codex' in args.work.parts and (os.name!='nt' or args.work.drive.lower()!='c:'),'use project .tmp-codex')
    args.work.mkdir(parents=True,exist_ok=True)
    work=Path(tempfile.mkdtemp(prefix='run-',dir=args.work))
    print(work,flush=True)
    args.code=work/'fixture-code.fd'
    platform=make_test_firmware(args.qemu.parent/'share/edk2-x86_64-code.fd',args.stock,'2003',args.baseline,args.code)
    a=old.public_parser(args.baseline)
    pe,deps,fv,section,stock=old.stock(a,args.stock)
    media,env,guest=old.build(args,a,work,pe,deps,fv,section,True,True)
    result={'board':'ASUS Pro WS W790E-SAGE SE','version':'2003','baseline_commit':'ba967f673bfa351ad9e0169d2e38fc2792550b66',
            'original_input_sha256':old.file_hash(args.stock),'tool_sha256':{'zig':old.file_hash(args.zig),'qemu':old.file_hash(args.qemu)},
            'stock':platform['stock'],'OVMF_fixture':platform['fixture_platform'],'VARS_template_sha256':old.OVMF[1],
            'factory_drivers':stock['drivers'],'layout':stock['board_layout']}
    if args.only in ('all','native'):
        result['native']=stock_run(args,work,env,media,old,pe)
        result['native']['probe_sha256']=guest
        write_json(work/'native-result.json',result['native'])
        print('2003 stock AMITSE Get64 returned and its store was read back',flush=True)
    if args.only in ('all','credential'):
        result['credential']=credential_run(args,work,env,media,a,pe['Setup'])
    if args.only in ('all','services'):
        import services
        result['services']=services.run(args,work,env,media,a,old,deps,launch,compile_guest)
    if args.only in ('mixed','mixed-rom'):
        from mixed_2003 import run_mixed
        result['mixed']=run_mixed(args,work,env,media,a,old,launch,compile_guest)
    write_json(args.report,result)
    print('2003 '+args.only+' results SHA-256 '+sha(args.report.read_bytes()),flush=True)


if __name__=='__main__':
    main()

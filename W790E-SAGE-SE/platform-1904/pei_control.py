"""Observe the two stock IA32 HOB producers under an IA32 PEI dispatcher on Q35."""
import argparse
import lzma
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time

import run
import build_platform as p

IA32_CODE='c8161f6e8464778e13795297e87f5e83cf97c8987480eea1d80742f6c98c18a9'
PEIMS={'SiliconDataInitPeim':'c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f',
       'CsrPseudoOffsetInitPeim':'8f7f3d20-9823-42dd-9ff7-53dac93ef407'}

def add_original_peims(code,components):
    outer,_,end=p.files(code,0)
    (at,wrapped),=outer.values()
    (sec_at,k,sec),=p.sections(wrapped)
    start=struct.unpack_from('<H',sec,20)[0]
    p.require(k==2 and start>=24 and sec[4:20]==run.UUID('ee4e5898-3914-4259-9d6e-dc7bd79403cf').bytes_le,
              'OVMF LZMA-guided FV section')
    packed=sec[start:]
    inner=bytearray(lzma.decompress(packed,format=lzma.FORMAT_ALONE))
    old,tail,limit=p.files(inner,0x80)
    for data in components:
        p.require(tail+len(data)<=limit,'IA32 PEI volume free space')
        inner[tail:tail+len(data)]=data
        tail=p.align(tail+len(data),8)
    verified=p.files(inner,0x80)[0]
    p.require(all(verified[g]==v for g,v in old.items()) and
              all(verified[str(run.UUID(bytes_le=b[:16]))][1]==b for b in components),'PEI originals read back')
    props=packed[0]
    new=bytearray(lzma.compress(inner,format=lzma.FORMAT_ALONE,filters=[{'id':lzma.FILTER_LZMA1,
          'lc':props%9,'lp':props//9%5,'pb':props//45,'dict_size':p.u32(packed,1)}]))
    new[5:13]=struct.pack('<Q',len(inner))
    p.require(lzma.decompress(new,format=lzma.FORMAT_ALONE)==inner,'PEI decompression readback')
    body=bytearray(sec[:start])+new
    body[:3]=len(body).to_bytes(3,'little')
    ffs=p.change_section(wrapped,sec_at,sec,body)
    p.require(at+len(ffs)<=end,'IA32 outer FV free space')
    return code[:at]+ffs+b'\xff'*(end-at-len(ffs))+code[end:]

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    root=Path.cwd()
    ap.add_argument('--stock',type=Path,default=root/'local/BIOS-build-inputs/required-build-baselines.zip')
    ap.add_argument('--tools',type=Path,default=root/'.tmp-codex/W790E-SAGE-SE/tools')
    ap.add_argument('--work',type=Path,default=root/'.tmp-codex/W790E-SAGE-SE/platform/pei')
    args=ap.parse_args()
    args.work=run.scratch_root(args.work)
    work=Path(tempfile.mkdtemp(prefix='run-',dir=args.work))
    print(work,flush=True)
    files=run.inventory(run.assess,run.assess.load_stock(args.stock,'1904'))
    mods=[run.assess.one((x for x in files if x.guid==g),g) for g in PEIMS.values()]
    binary=args.tools.resolve()/'qemu'
    base=(binary/'share/edk2-i386-code.fd').read_bytes()
    p.require(p.sha(base)==IA32_CODE,'pinned IA32 diagnostic template')
    code=add_original_peims(base,[x.ffs for x in mods])
    (work/'test-ia32.fd').write_bytes(code)
    shutil.copyfile(binary/'share/edk2-i386-vars.fd',work/'vars.fd')
    debug=work/'debug.log'
    report={'board':'ASUS Pro WS W790E-SAGE SE','version':'1904','stock_cap_sha256':run.fw.STOCK,
            'base_ia32_ovmf_sha256':IA32_CODE,'test_ovmf_sha256':p.sha(code),'files':{}}
    args=[binary/'qemu-system-x86_64.exe','-L',binary/'share','-machine','q35,accel=tcg','-cpu','max',
          '-smp','1','-m','512','-nic','none','-display','none','-serial','none','-qmp','stdio','-monitor','none',
          '-no-reboot','-global','isa-debugcon.iobase=0x402','-debugcon','file:'+str(debug),
          '-drive','if=pflash,format=raw,unit=0,readonly=on,file=test-ia32.fd',
          '-drive','if=pflash,format=raw,unit=1,file=vars.fd']
    env=run.verify_menu.local_env(work)
    with (work/'stderr.txt').open('wb') as err,subprocess.Popen(args,cwd=work,env=env,stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,stderr=err,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0)) as vm:
        try:
            qmp=run.probe.Monitor(vm)
            deadline=time.monotonic()+15
            while time.monotonic()<deadline and vm.poll() is None:
                trace=debug.read_bytes() if debug.exists() else b''
                if b'ASSERT ' in trace or b'Exception Type' in trace or b'DxeCore' in trace: break
                time.sleep(.1)
            time.sleep(.1)
            if vm.poll() is None:
                qmp.command('query-status')
        finally:
            if vm.poll() is None:
                vm.kill()
                vm.wait(timeout=10)
    rows=debug.read_text(encoding='ascii',errors='replace').splitlines()
    for name,x in zip(PEIMS,mods,strict=True):
        te,=x.sections(0x12)
        i=next((i for i,s in enumerate(rows) if x.guid.upper() in s.upper() and 'Loading' in s),None)
        report['files'][name]={'guid':x.guid,'fv_guid':x.volume,'ffs_sha256':p.sha(x.ffs),'te_sha256':p.sha(te),
             'te_machine':hex(struct.unpack_from('<H',te,2)[0]),'loading_event':rows[i] if i is not None else None,
             'entry_event':next((s for s in rows[i+1:i+4] if 'EntryPoint=' in s),None) if i is not None else None}
    report['stop_lines']=[s.split('MdeModulePkg')[-1].replace('\\','/') for s in rows if 'ASSERT ' in s or 'Exception Type' in s]
    report['pei_dispatch_started']=any('PEIM' in s for s in rows)
    report['silicon_data_ppi_installed']=any('Install PPI: 4DDE9CDA-8293-4F96-8218-63EA375AD18E' in s for s in rows)
    p.require(report['silicon_data_ppi_installed'] and all(f['entry_event'] for f in report['files'].values()),
              'missing original PEI drivers or board PPI')
    run.dump(work/'result.json',report)
    print(report,flush=True)

if __name__=='__main__':
    main()

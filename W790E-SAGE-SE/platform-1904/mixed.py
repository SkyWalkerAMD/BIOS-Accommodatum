"""Run the original IA32 PEIMs and 1904 x64 DXE files in the same Q35 guest."""
import argparse
import io
from pathlib import Path
import tarfile
import tempfile

import run
import build_platform as p
from pei_control import PEIMS,add_original_peims
from pcd_next import ptr_defaults,with_pointer

DEB='e73d3d1a8799f7f6fc16b73501d913edcdd86237556fbff30693e747e6dc262e'
MIXED_CODE='b157d97b1f69729514feb7f201d2cbe4957f23ab77920e361fe9f822ba49ca4c'

def templates(path):
    deb=path.read_bytes()
    p.require(p.sha(deb)==DEB and deb.startswith(b'!<arch>\n'),'Debian bookworm ovmf package SHA-256')
    pos=8
    while pos+60<=len(deb):
        name=deb[pos:pos+16].rstrip(b' /')
        length=int(deb[pos+48:pos+58])
        start=pos+60
        p.require(deb[pos+58:start]==b'`\n' and start+length<=len(deb),'ar member bounds')
        if name.startswith(b'data.tar.'):
            with tarfile.open(fileobj=io.BytesIO(deb[start:start+length])) as package:
                code,variables=[package.extractfile('./usr/share/OVMF/'+n).read()
                    for n in ('OVMF_CODE_4M.fd','OVMF_VARS_4M.fd')]
            p.require(p.sha(code)==MIXED_CODE and p.sha(variables)==run.verify_menu.OVMF_VARS_HASH,'Debian templates')
            return code,variables
        pos=start+p.align(length,2)
    raise ValueError('missing OVMF files')

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    root=Path.cwd()
    base=root/'.tmp-codex/W790E-SAGE-SE'
    ap.add_argument('--deb',type=Path,default=base/'platform/ovmf-bookworm.deb')
    ap.add_argument('--tools',type=Path,default=base/'tools')
    ap.add_argument('--work',type=Path,default=base/'platform/mixed')
    ap.add_argument('--stock',type=Path,default=root/'local/BIOS-build-inputs/required-build-baselines.zip')
    ap.add_argument('--bds',action='store_true',help='also dispatch stock BDS and run its installed PI architectural entry')
    ap.add_argument('--restore-timer',action='store_true',help='restore ICH9 timer to the Q35 firmware base before BDS')
    ap.add_argument('--inventory',action='store_true',help='also dispatch the board SMBIOS services, then run stock BDS')
    ap.add_argument('--setup',action='store_true',help='return the Q35 timer to the board I/O base on the authentic BDS notification')
    ap.add_argument('--menu-update',action='store_true',help='call the 1904 Setup HII installer in isolation and observe its package after Provider discovery')
    ap.add_argument('--cpu',choices=('max','SapphireRapids-v4'),default='max')
    ap.add_argument('--review',type=Path,default=root/'W790E-SAGE-SE/W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip')
    args=ap.parse_args()
    if args.menu_update and (args.setup or args.bds or args.restore_timer or args.inventory):
        ap.error('--menu-update runs the isolated installer before BDS')
    args.work=run.scratch_root(args.work)
    work=Path(tempfile.mkdtemp(prefix='run-',dir=args.work))
    print(work,flush=True)
    tools=args.tools.resolve()
    args.zig=tools/'zig-x86_64-windows-0.14.1/zig.exe'
    args.qemu=tools/'qemu/qemu-system-x86_64.exe'
    args.code=tools/'qemu/share/edk2-x86_64-code.fd'
    args.vars=work/'template-vars.fd'
    code,variables=templates(args.deb)
    args.vars.write_bytes(variables)
    files,ids,manifest=run.prepare(args,work)
    catalog=run.inventory(run.assess,run.assess.load_stock(args.stock,'1904'))
    originals=[run.assess.one((c for c in catalog if c.guid==guid),guid) for guid in PEIMS.values()]
    payload,_=ptr_defaults(catalog)
    ecam=manifest['stock_pcd']['stock']['databases'][0]['mapping'][0]['value']
    intermediate,layout=p.build_code(code,ecam,lambda raw,count,v:with_pointer(raw,count,v,payload),MIXED_CODE)
    final=add_original_peims(intermediate,[c.ffs for c in originals])
    fd=work/'mixed-test.fd'
    fd.write_bytes(final)
    phases=[('MenuData','Provider'),('CmosDxe','SiliconDataInitDxe','CsrPseudoOffsetInitDxe','RegAccessDxe'),
            ('AMITSE',),('Setup',)]
    if args.inventory or args.setup: phases.insert(2,tuple(run.INVENTORY))
    if args.bds or args.restore_timer or args.inventory or args.setup: phases.append(('Bds',))
    name='mixed-bds-setup' if args.setup else ('mixed-bds-inventory' if args.inventory else
        ('mixed-bds-restore' if args.restore_timer else ('mixed-bds' if args.bds else 'mixed')))
    if args.menu_update:
        name='mixed-menu-update'
    result=run.boot_case(work/name,phases,files,ids,args,run.verify_menu.local_env(work),fd)
    events=lambda label:run.values(result,label)
    p.require(events('BOARD_HOB_MASK')==[3] and set(range(4)).issubset(events('PROTOCOL_NOTIFICATION')) and
              0x3ff in events('SETUP_DEPENDENCY_MASK') and 7 in events('LOADED_FFS_MASK') and
              1 in events('AMITSE_OWNS_FORM_BROWSER2'),'original HOBs, four protocols and resident Setup/browser')
    if args.setup:
        p.require(4 in events('PROTOCOL_NOTIFICATION') and 1 in events('REAL_SETUP_CONFIG_ACCESS') and
                  1 in events('SECURITY_FORM_IN_PACKAGE') and result['setup_install_readback'] and
                  all(result['setup_install_readback'].values()),'original BDS, Security forms and owner chain')
    if args.menu_update:
        p.require(result['stop']=='QEMU exit 33' and events('NATIVE_MENU_VERIFIED')==[1],
                  'same Setup HII package updated and read back')
    report={'board':'ASUS Pro WS W790E-SAGE SE','version':'1904','stock_cap_sha256':run.fw.STOCK,
            'review_image_sha256':manifest['review_image_sha256'],'debian_package_sha256':DEB,
            'mixed_base_code_sha256':MIXED_CODE,'template_vars_sha256':p.sha(variables),
            'dual_pcd_ovmf':layout,'mixed_test_code_sha256':p.sha(final),
            'stock_peim_ffs_sha256':{n:p.sha(c.ffs) for n,c in zip(PEIMS,originals,strict=True)},'run':result}
    run.dump(work/'result.json',report)
    print(result['events'][-12:],result['stop'],flush=True)

if __name__=='__main__':
    main()

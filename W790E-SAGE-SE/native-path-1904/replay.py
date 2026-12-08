"""Reproduce the NATIVE12 native-dispatch observation and four-boot regression on Windows x64."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
BOARD = 'W790E-SAGE-SE'


def main():
    cache = Path.cwd()/'.tmp-codex'/BOARD
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, default=HERE.parent/'validation-20261208')
    parser.add_argument('--review', type=Path, default=HERE.parent/(BOARD+'-1904-NATIVE12-INTERNAL-UNSIGNED.zip'))
    parser.add_argument('--tools', type=Path, default=cache/'tools')
    parser.add_argument('--work', type=Path, default=cache/'native-path'/'replays')
    args = parser.parse_args()
    baseline, review, tools, work = (p.resolve() for p in (args.baseline,args.review,args.tools,args.work))
    work.mkdir(parents=True,exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='verified-',dir=work))
    print(out, flush=True)
    qemu = tools/'qemu/qemu-system-x86_64.exe'
    zig = tools/'zig-x86_64-windows-0.14.1/zig.exe'
    code = qemu.parent/'share/edk2-x86_64-code.fd'
    template = qemu.parent/'share/edk2-i386-vars.fd'
    sys.path.insert(0,str(baseline/'native-menu'))
    import verify_menu
    sys.path.insert(0,str(baseline))
    import verify_ovmf_vars
    env = verify_menu.local_env(out)
    env['PYTHONDONTWRITEBYTECODE']='1'
    env['XDG_CACHE_HOME']=str(out/'xdg-cache')

    def run(script, *options):
        subprocess.run([sys.executable,'-B',script,*options],env=env,check=True)

    run(HERE/'bindings.py','--review',review,'--baseline',baseline,'--out',out/'bindings.json')
    run(baseline/'storage/check_storage.py','--zig',zig,'--work',out/'storage','--out',out/'storage.json')
    run(baseline/'persistence/run.py','--review-zip',review,'--zig',zig,'--qemu',qemu,
        '--ovmf-code',code,'--ovmf-vars',template,'--scratch',out/'regression')
    regression, = (out/'regression').glob('run-*')
    fields = verify_ovmf_vars.verify(template,regression)
    (out/'vars.json').write_bytes((json.dumps(fields,indent=2)+'\n').encode())
    run(HERE/'probe.py','--review',review,'--baseline',baseline,'--zig',zig,'--qemu',qemu,'--code',code,
        '--vars',template,'--seed',regression/'boot1-after.fd','--work',out/'dispatch','--out',out/'dispatch.json')
    print('PASS: 1904 image bindings, storage, four-boot regression, three normal-dispatch observations.',flush=True)
    print(out,flush=True)


if __name__ == '__main__':
    main()

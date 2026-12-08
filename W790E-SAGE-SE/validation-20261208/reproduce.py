"""Run the published W790E-SAGE SE checks from the repository root (Windows x64, Python 3.11+)."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from verify_ovmf_vars import verify


HERE = Path(__file__).resolve().parent
BOARD = 'W790E-SAGE-SE'


def main():
    root = Path.cwd()
    cache = root / '.tmp-codex' / BOARD
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--stock-1904', type=Path, required=True, help='board-original 1904 CAP or ZIP')
    parser.add_argument('--stock-2003', type=Path, required=True, help='board-original 2003 CAP or ZIP')
    parser.add_argument('--review', type=Path, default=root / BOARD / f'{BOARD}-1904-NATIVE12-INTERNAL-UNSIGNED.zip')
    parser.add_argument('--qemu', type=Path, default=cache / 'tools/qemu/qemu-system-x86_64.exe')
    parser.add_argument('--zig', type=Path, default=cache / 'tools/zig-x86_64-windows-0.14.1/zig.exe')
    parser.add_argument('--work', type=Path, default=cache / 'reproductions', help='project .tmp-codex directory')
    args = parser.parse_args()
    qemu = args.qemu.resolve()
    zig = args.zig.resolve()
    ovmf_code = qemu.parent / 'share/edk2-x86_64-code.fd'
    ovmf_vars = qemu.parent / 'share/edk2-i386-vars.fd'
    for path in (args.stock_1904, args.stock_2003, args.review, qemu, zig, ovmf_code, ovmf_vars):
        if not path.is_file():
            parser.error(f'missing input: {path}')
    work = args.work.resolve()
    if '.tmp-codex' not in work.parts or work.drive.lower() == 'c:':
        parser.error('use .tmp-codex on the project drive for --work')
    work.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix='replay-', dir=work))
    print(f'Run directory: {out}', flush=True)
    env = os.environ.copy()
    for key, name in {
        'TMP': 'tmp', 'TEMP': 'tmp', 'TMPDIR': 'tmp', 'ZIG_GLOBAL_CACHE_DIR': 'zig-global',
        'ZIG_LOCAL_CACHE_DIR': 'zig-local', 'CARGO_TARGET_DIR': 'cargo-target', 'CARGO_HOME': 'cargo-home',
        'GOCACHE': 'go-build', 'GOMODCACHE': 'go-mod', 'GARBLE_CACHE': 'garble-cache',
        'UV_CACHE_DIR': 'uv-cache', 'PIP_CACHE_DIR': 'pip-cache', 'npm_config_cache': 'npm-cache',
        'XDG_CACHE_HOME': 'xdg-cache',
    }.items():
        env[key] = str(out / name)
    (out / 'tmp').mkdir()
    env['PYTHONDONTWRITEBYTECODE'] = '1'

    def run(script, *args):
        subprocess.run([sys.executable, '-B', HERE / script, *args], check=True, env=env)

    stock = args.stock_1904.resolve()
    review = args.review.resolve()
    run('stock-2003/assess.py', '--capsule', args.stock_2003.resolve(), '--compare-1904', stock,
        '--out', out / 'stock-2003.json')
    run('storage/check_storage.py', '--zig', zig, '--work', out / 'storage', '--out', out / 'storage.json')
    run('native-menu/verify_menu.py', '--candidate', review, '--stock', stock, '--zig', zig, '--qemu', qemu,
        '--ovmf-code', ovmf_code, '--ovmf-vars', ovmf_vars, '--work', out / 'native-menu',
        '--report', out / 'native-menu.json')
    run('persistence/run.py', '--review-zip', review, '--zig', zig, '--qemu', qemu,
        '--ovmf-code', ovmf_code, '--ovmf-vars', ovmf_vars, '--scratch', out / 'persistence')
    run_dir, = (out / 'persistence').glob('run-*')
    disk_report = verify(ovmf_vars, run_dir)
    (out / 'ovmf-vars.json').write_text(json.dumps(disk_report, indent=2) + '\n', encoding='utf-8', newline='\n')
    print(f'PASS: 2003 assessment, 1904 storage, HII, four-boot lifecycle and post-exit VARS.\n{out}')


if __name__ == '__main__':
    main()

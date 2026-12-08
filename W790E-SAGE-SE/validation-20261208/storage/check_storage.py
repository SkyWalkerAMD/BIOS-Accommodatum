"""Exercise the frozen NATIVE12 variable adapter against an in-memory UEFI service on Windows x64."""

import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import zipfile


HERE = Path(__file__).resolve().parent
SOURCE_ZIP = '237427539bfbb4d3883dc56d719b1e341ed9c34adf8aa227b08aec5c29a09d5c'
ADAPTER_SHA = '7486bb93f6909c4273214340bdbba6625d3966418d659a2d78756666314b490e'
ORIGINAL_SERVICES_SHA = '7efc026921ab8456ca350182f16387a506ea8ec8cb7873dd30535765dded1a70'


class Result(ctypes.Structure):
    _fields_ = [(field, ctypes.c_uint32) for field in
                ('status', 'mode', 'active', 'unlocked', 'writes', 'reads', 'original_intact', 'old_authenticates')]


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check(zig, scratch):
    archive = HERE.parent / 'persistence/native12-source.zip'
    fixture = HERE / 'storage_test.c'
    if sha(archive) != SOURCE_ZIP or sha(HERE / 'storage-functions.inc') != ADAPTER_SHA:
        raise ValueError('Unexpected frozen NATIVE12 source')
    scratch.mkdir(exist_ok=True, parents=True)
    work = Path(tempfile.mkdtemp(prefix='storage-', dir=scratch))
    env = os.environ.copy()
    for key in ('TEMP', 'TMP', 'TMPDIR', 'ZIG_LOCAL_CACHE_DIR', 'ZIG_GLOBAL_CACHE_DIR'):
        folder = work / ('tmp' if key in ('TEMP', 'TMP', 'TMPDIR') else key.lower())
        folder.mkdir(exist_ok=True)
        env[key] = str(folder)
    with zipfile.ZipFile(archive) as sources:
        for name in ('efi.h', 'provider.h', 'password_core.h', 'password_core.c', 'password_crypto.c'):
            (work / name).write_bytes(sources.read(name))
    objects = []
    for source in (fixture, work / 'password_core.c', work / 'password_crypto.c'):
        obj = work / (source.stem + '.obj')
        subprocess.run([zig, 'clang', '-target', 'x86_64-unknown-windows-msvc', '-nostdinc', '-isystem',
                        zig.parent / 'lib/include', '-I', work, '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
                        '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-c', source, '-o', obj],
                       check=True, cwd=work, env=env)
        objects.append(obj)
    dll = work / 'storage-test.dll'
    subprocess.run([zig, 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/timestamp:0',
                    f'/out:{dll}', *objects], check=True, cwd=work, env=env)
    test = ctypes.CDLL(str(dll)).run_storage_case
    test.argtypes = [ctypes.c_uint32, ctypes.POINTER(Result)]
    test.restype = ctypes.c_int
    # AP_STORAGE_FAILED = 8. Enabled, explicitly disabled and fault modes are 1, 2 and 3.
    cases = [
        ('confirmed_write',             (0, 2, 1, 0, 1, 2, 0, 0)),
        ('clean_refusal',               (8, 1, 1, 0, 1, 2, 1, 1)),
        ('error_after_committing',      (8, 3, 0, 0, 1, 2, 0, 0)),
        ('reported_success_no_commit',  (8, 3, 0, 0, 1, 2, 1, 0)),
        ('unreadable_after_write',      (8, 3, 0, 0, 1, 2, 0, 0)),
        ('prior_read_disagrees',        (8, 3, 0, 0, 0, 1, 1, 0)),
    ]
    rows = []
    for number, (name, expected) in enumerate(cases):
        result = Result()
        if test(number, ctypes.byref(result)):
            raise RuntimeError(f'{name}: test enrollment failed')
        values = {field: getattr(result, field) for field, _ in Result._fields_}
        if tuple(values.values()) != expected:
            raise ValueError(f'{name}: {values} did not match {expected}')
        if name != 'clean_refusal':
            values['old_authenticates'] = None  # Only the clean refusal is followed by an old-password login.
        rows.append({'case': name, **values})
    return {'status': 'PASS', 'scope': 'host x64; in-memory UEFI service; frozen read_record and persist_record',
            'original_services_c_sha256': ORIGINAL_SERVICES_SHA, 'included_service_source_sha256': ADAPTER_SHA,
            'core_source_zip_sha256': SOURCE_ZIP, 'test_source_sha256': sha(fixture), 'test_dll_sha256': sha(dll),
            'scenarios': rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--zig', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--out', type=Path, help='write a JSON report')
    args = parser.parse_args()
    data = json.dumps(check(args.zig.resolve(), args.work.resolve()), indent=2) + '\n'
    if args.out:
        args.out.write_text(data, encoding='utf-8', newline='\n')
    else:
        print(data, end='')


if __name__ == '__main__':
    main()

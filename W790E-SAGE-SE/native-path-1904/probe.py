"""Observe normal DXE dispatch of the image-pinned W790E-SAGE SE NATIVE12 drivers in OVMF."""
import argparse
import hashlib
import json
from pathlib import Path
import queue
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid

HERE = Path(__file__).resolve().parent
NAMES = ('Provider', 'Setup', 'AMITSE')
CONTAINER = '9e21fd93-9c72-4c15-8c4b-e77f1db2d792'


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def source_files(fw, cap):
    """Take the three complete FFS byte strings, including their original DEPEX and checksums."""
    outer = dict(fw.ffs(cap, 0x3181000))
    compressed, = [b for t, b in fw.sections(outer[CONTAINER]) if t == 2]
    inner_volume = fw.unpack_lzma(compressed)
    files = {}
    for data, base, names in ((cap, 0x3181000, ['Provider']), (inner_volume, 16, ['Setup', 'AMITSE'])):
        pos = base + fw.u16(data, base + 48)
        limit = base + fw.u64(data, base + 32)
        while pos + 24 <= limit and data[pos:pos+24] != b'\xff' * 24:
            header = data[pos:pos+24]
            length = int.from_bytes(header[20:23], 'little')
            require(24 <= length <= limit-pos, 'invalid FFS extent')
            for name in names:
                if header[:16] == uuid.UUID(fw.GUIDS[name]).bytes_le:
                    require(name not in files and header[18] == 7, 'expected a unique DXE driver')
                    require((sum(header)-header[17]-header[23]) % 256 == 0, 'invalid FFS checksum')
                    files[name] = data[pos:pos+length]
            pos = (pos + length + 7) & ~7
    require(set(files) == set(NAMES), 'missing OEM driver')
    return files


def fixture_volume(files):
    # PI FFS2 RAM volume for the test guest. Only validated, original files go in it.
    content = bytearray(72)
    for data in files:
        content.extend(b'\xff' * (-len(content) % 8))
        content.extend(data)
    length = (len(content) + 4095) & ~4095
    content.extend(b'\xff' * (length-len(content)))
    content[16:32] = uuid.UUID('8c8ce578-8a3d-4f1c-9935-896185c32dd3').bytes_le
    struct.pack_into('<Q4sIHHHBBIIII', content, 32, length, b'_FVH', 0x4feff, 72, 0, 0, 0, 2,
                     length // 4096, 4096, 0, 0)
    struct.pack_into('<H', content, 50, -sum(struct.unpack_from('<36H', content)) & 65535)
    return content


def setup_dependencies(fw, file):
    expr, = [sec[4:] for kind, sec in fw.sections(file[24:]) if kind == 0x13]
    deps = []
    while expr[:1] == b'\x02':
        deps.append(str(uuid.UUID(bytes_le=expr[1:17])))
        expr = expr[17:]
    require(len(deps) == 10 and expr == b'\x03' * 9 + b'\x08', 'unexpected Setup DEPEX')
    return deps


def guid_c(text):
    g = uuid.UUID(text)
    return '{%#x,%#x,%#x,{%s}}' % (g.time_low, g.time_mid, g.time_hi_version,
                                     ','.join(hex(i) for i in g.bytes[8:]))


class Monitor:
    """Read-only QMP observations. Bound every wait even on a stalled guest."""
    def __init__(self, proc):
        self.proc = proc
        self.replies = queue.Queue()
        def read():
            for line in proc.stdout:
                self.replies.put(line)
            self.replies.put(b'')
        threading.Thread(target=read, daemon=True).start()
        require('QMP' in json.loads(self.replies.get(timeout=15)), 'QMP greeting missing')
        self.command('qmp_capabilities')

    def command(self, name, **arguments):
        self.proc.stdin.write(json.dumps({'execute': name, 'arguments': arguments, 'id': 1}).encode() + b'\n')
        self.proc.stdin.flush()
        while True:
            line = self.replies.get(timeout=10)
            require(line, 'QEMU closed its monitor')
            reply = json.loads(line)
            if reply.get('id') == 1:
                require('return' in reply, 'QMP failed: ' + str(reply.get('error')))
                return reply['return']


def image_address(trace, guid):
    text = trace.decode('ascii', 'replace')
    segment = text.partition('Loading driver ' + guid.upper())[2]
    segment = re.split(r'Loading driver [0-9a-fA-F]{8}-', segment, maxsplit=1)[0]
    found = re.search(r'Loading driver at (0x[0-9A-Fa-f]+) EntryPoint=(0x[0-9A-Fa-f]+)', segment)
    return tuple(int(x, 16) for x in found.groups()) if found else None


def executed_instructions(path, base, size):
    hits = set()
    with path.open('rb') as log:
        for line in log:
            if line.startswith(b'0x') and b':' in line:
                pc = int(line.split(b':', 1)[0], 16)
                if base <= pc < base + size:
                    hits.add(pc-base)
    return hits


def one_boot(args, deps, fw, base, browser, modules, mode, work, env):
    has_browser = mode != 'provider-setup'
    has_timer = mode == 'with-q35-timer'
    directory = work / mode
    boot = directory / 'media/EFI/BOOT'
    boot.mkdir(parents=True)
    (directory/'media/BASE.FV').write_bytes(base)
    (directory/'media/BROWSER.FV').write_bytes(browser)
    header = ('static GUID module_ids[] = {' + ','.join(guid_c(fw.GUIDS[k]) for k in NAMES) + '};\n'
              'static GUID setup_deps[] = {' + ','.join(map(guid_c, deps)) + '};\n'
              'static const UN module_lengths[] = {' + ','.join(str(len(modules[k])) for k in NAMES) + '};\n'
              f'#define BASE_BYTES {len(base)}u\n#define BROWSER_BYTES {len(browser)}u\n'
              f'#define WITH_BROWSER {int(has_browser)}\n#define WITH_TIMER {int(has_timer)}\n')
    (directory/'inputs.h').write_bytes(header.encode('ascii'))
    obj = directory / 'dispatch.obj'
    app = boot / 'BOOTX64.EFI'
    subprocess.run([args.zig, 'clang', '-target', 'x86_64-unknown-windows-msvc', '-isystem', args.zig.parent/'lib/include',
                    '-nostdinc', '-I', args.baseline/'native-menu', '-I', directory, '-O2', '-Wall', '-Wextra', '-Werror',
                    '-ffreestanding', '-fno-builtin', '-fno-stack-protector', '-mno-red-zone', '-mno-stack-arg-probe',
                    '-fshort-wchar', '-c', HERE/'dispatch.c', '-o', obj], check=True, cwd=directory, env=env)
    subprocess.run([args.zig, 'lld-link', '/entry:efi_main', '/subsystem:efi_application', '/nodefaultlib',
                    '/machine:x64', '/dynamicbase', '/fixed:no', '/nxcompat', '/timestamp:0', f'/out:{app}', obj],
                   check=True, cwd=directory, env=env)
    vars_file = directory/'guest-vars.fd'
    initial_vars = args.seed if has_browser else args.vars
    shutil.copyfile(initial_vars, vars_file)
    raw = directory/'debug.log'
    disk = json.dumps({'driver':'vvfat', 'dir':str(directory/'media'), 'rw':False, 'read-only':True, 'node-name':'testmedia'})
    cmd = [args.qemu, '-L', args.qemu.parent/'share', '-machine', 'q35,accel=tcg', '-cpu', 'max', '-m', '512',
           '-smp', '1', '-display', 'none', '-monitor', 'none', '-qmp', 'stdio', '-serial', 'none', '-nic', 'none', '-no-reboot',
           '-debugcon', 'file:'+str(raw), '-global', 'isa-debugcon.iobase=0x402',
           '-device', 'isa-debug-exit,iobase=0xf4,iosize=4',
           '-drive', 'if=pflash,format=raw,unit=0,readonly=on,file='+str(args.code).replace(',',',,'),
           '-drive', 'if=pflash,format=raw,unit=1,file='+str(vars_file).replace(',',',,'),
           '-blockdev', disk, '-device', 'qemu-xhci,id=xhci', '-device', 'usb-storage,bus=xhci.0,drive=testmedia,bootindex=1']
    asm_log = directory/'translated.log'
    if has_browser:
        cmd.extend(['-d', 'in_asm', '-D', asm_log])
    samples = []
    browser_load = None
    started = time.monotonic()
    observed = None
    with (directory/'stderr.log').open('wb') as stderr:
        with subprocess.Popen(cmd, cwd=directory, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=stderr, creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0)) as proc:
            try:
                qmp = Monitor(proc)
                fault = False
                while proc.poll() is None and time.monotonic()-started < 75:
                    trace = raw.read_bytes() if raw.exists() else b''
                    browser_load = image_address(trace, fw.GUIDS['AMITSE'])
                    if browser_load and observed is None:
                        observed = time.monotonic()
                    if observed is not None and time.monotonic()-observed >= 2 + 3 * len(samples):
                        registers = qmp.command('human-monitor-command', **{'command-line':'info registers'})
                        pc = int(re.search(r'\bRIP=([0-9A-Fa-f]+)', registers)[1], 16)
                        offset = pc - browser_load[0]
                        samples.append({'in_amitse':0 <= offset < len(modules['AMITSE']),
                                        'rva':hex(offset) if 0 <= offset < len(modules['AMITSE']) else None})
                        low = {k:int(v,16) & 0xffffffff for k,v in re.findall(r'\b(RAX|RDX|RDI)=([0-9A-Fa-f]+)',registers)}
                        if 0 <= offset < len(modules['AMITSE']):
                            samples[-1]['io_port_0508'] = low.get('RDX') == 0x508
                            samples[-1]['io_read_all_ones'] = low.get('RAX') == 0xffffffff
                        if len(samples) == 4:
                            qmp.command('screendump', filename=str(directory/'console.ppm'))
                            break
                    if b'Exception Type' in trace or b'ASSERT ' in trace:
                        time.sleep(.5)
                        fault = True
                        break
                    time.sleep(.15)
                exited = proc.poll()
            finally:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=10)
    trace = raw.read_bytes().decode('ascii','replace') if raw.exists() else ''
    markers = [s.removeprefix('NP ') for s in trace.splitlines() if s.startswith('NP ')]
    require(markers and not any(m.startswith('FAIL ') for m in markers), f'{mode}: guest fixture failure: {markers[-5:]}')
    error_not_found = 0x800000000000000e
    def values(name):
        return [int(row.split()[1],16) for row in markers if row.split()[0] == name]
    require(values('SETUP_DEPENDENCY_MASK') == [0x1cb,0x1cb] and values('LOADED_FFS_MASK') == [0,1],
            'Setup dispatch conditions or loaded image set changed')
    require(values('ASUS_HII_PACKAGE_LISTS') == [0,0] and values('ASUS_CONFIG_ACCESS_OWNERS') == [0,0],
            'native HII owner outcome changed')
    require(values('PCD_NAMESPACES') == [1] and values('BOARD_PCD_NAMESPACE') == [0],
            'platform PCD token-space inventory changed')
    require(values('PROVIDER_ABSENT') == [error_not_found] and values('PROVIDER_FLAGS') == [1]
            and values('DISPATCH_RETURN') == [0] and values('DISPATCH_SETTLED') == [error_not_found],
            'Provider or normal DXE dispatch behavior changed')
    require(values('PROCESS_FV') == ([0,0] if has_browser else [0]) and
            values('DISPATCH_BEGIN') == ([3,4] if has_browser else [3]), 'volume dispatch incomplete')
    require([row for row in markers if row.startswith('READ_SECTION ')] ==
            [f'READ_SECTION {n.upper()} {0:016x} {len(modules[n]):016x}' for n in (NAMES if has_browser else NAMES[:2])],
            'FV2 readback differs')
    before = args.stores.active_record(initial_vars.read_bytes(), args.vars.read_bytes())
    after = args.stores.active_record(vars_file.read_bytes(), args.vars.read_bytes())
    require(before == after, 'persistent credential changed during observation')
    wanted_status = error_not_found if before is None else 0
    require(values('READ_CREDENTIAL_STATUS') == [wanted_status]*2, 'unexpected credential access')
    if before is not None:
        require(values('CREDENTIAL_ENABLED') == [1,1], 'seed credential not enabled')
    summary = {'run':mode, 'guest_efi_sha256':sha(app.read_bytes()), 'events':markers,
               'qemu_debug_exit':exited, 'guest_cpu_exception_or_assert_observed':fault,
               'vars_before_sha256':sha(initial_vars.read_bytes()), 'vars_after_sha256':sha(vars_file.read_bytes()),
               'active_credential':args.stores.describe(after), 'active_credential_bytes_unchanged':True}
    if has_browser:
        require(browser_load and not values('COMPLETE') and exited is None,
                'original browser startup outcome changed; inspect the guest trace')
        hits = executed_instructions(asm_log, browser_load[0], len(modules['AMITSE']))
        entry = browser_load[1]-browser_load[0]
        points = (entry, 0x5f8, 0x786, 0xc40, 0x790, 0x7aa, 0x7ba, 0x3f0, 0x7ec, 0x3f970, 0x7fd, 0x800, 0x1034)
        require({entry,0x5f8,0x786,0xc40,0x790,0x7aa,0x7ba} <= hits and 0x1034 not in hits,
                'unexpected AMITSE constructor / HOB / I/O / main execution')
        if has_timer:
            require(values('Q35_PMBASE_BEFORE') == [0x601] and values('Q35_PMBASE_AFTER') == [0x501]
                    and values('Q35_TIMER_ADVANCES') == [1], 'simulated timer control did not advance')
            require(fault and re.search(r'PCD[/\\]Dxe[/\\]Service\.c\(1623\): MatchGuid !=', trace)
                    and all(r in hits for r in (0x7ec,0x3f970,0x7fd))
                    and 0x800 not in hits, 'unexpected PCD lookup outcome')
        else:
            require(not fault and len(samples)==4 and any(s['in_amitse'] and s.get('io_port_0508') and
                    s.get('io_read_all_ones') for s in samples) and 0x7ec not in hits,
                    'timer loop did not reproduce')
        summary['browser'] = {'entry_rva':hex(entry), 'entry_translated':True,
                              'translated_instruction_addresses_in_image':len(hits),
                              'translated_rvas':{hex(r):r in hits for r in points},
                              'register_samples':samples, 'sample_seconds_from_load':[2+3*i for i in range(len(samples))],
                              'ovmf_assert':'PCD/Dxe/Service.c(1623): MatchGuid != NULL' if has_timer else None}
    else:
        require(exited == 33 and not fault and values('COMPLETE') == [0], 'control guest did not complete')
    print(f"{mode}: {exited=}, {fault=}, {markers[-8:]}", flush=True)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('review','baseline','zig','qemu','code','vars','seed','work','out'):
        parser.add_argument('--'+name, required=True, type=lambda s: Path(s).resolve())
    args = parser.parse_args()
    sys.path.insert(0,str(args.baseline/'native-menu'))
    import firmware as fw
    import verify_menu as previous
    sys.path.insert(0,str(args.baseline))
    import verify_ovmf_vars
    args.stores = verify_ovmf_vars
    require(sha(args.code.read_bytes()) == previous.OVMF_CODE_HASH and sha(args.vars.read_bytes()) == previous.OVMF_VARS_HASH,
            'use the pinned OVMF CODE and blank VARS template')
    require(args.stores.describe(args.stores.active_record(args.seed.read_bytes(), args.vars.read_bytes())) ==
            {'state':'enabled', 'generation':2}, 'seed must be the enabled boot1-after.fd from the four-boot regression')
    args.work.mkdir(parents=True,exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix='dispatch-',dir=args.work))
    print(f'Work directory: {work}',flush=True)
    env=previous.local_env(work)
    cap=fw.read_image(args.review)
    modules=fw.modules(cap)
    files=source_files(fw,cap)
    deps=setup_dependencies(fw,files['Setup'])
    base=fixture_volume([files['Provider'],files['Setup']])
    browser=fixture_volume([files['AMITSE']])
    runs=[one_boot(args,deps,fw,base,browser,modules,k,work,env) for k in ('provider-setup','with-browser','with-q35-timer')]
    report={'board':'ASUS Pro WS W790E-SAGE SE', 'review_image_sha256':sha(cap), 'base_commit':'40270c1e5cd46860e49f1776af124b22318399f9',
            'original_ffs_sha256':{n:sha(b) for n,b in files.items()}, 'original_pe_sha256':fw.MODULE_HASHES,
            'tools_sha256':{k:sha(getattr(args,k).read_bytes()) for k in ('qemu','zig','code','vars')},
            'setup_depex_in_bit_order':deps, 'status':'PASS: observed dispatch boundary', 'runs':runs}
    args.out.write_text(json.dumps(report,indent=2)+'\n',encoding='utf-8',newline='\n')


if __name__=='__main__':
    main()

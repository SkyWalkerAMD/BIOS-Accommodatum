"""Check the board's OEM permission scope and native F10/Esc bindings from a built CAP."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import uuid

HERE = Path(__file__).resolve().parent
BOARD = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
from build import fw, probe

ADMIN = bytes.fromhex('08914b004c00180013f0280000030014002902')
USER = bytes.fromhex('08914d004e00190013f0000000030014002902')
ROLE = bytes.fromhex('19821206ab060100')
END = bytes.fromhex('2902')
GROUP = ROLE + ADMIN + END
SYSTEM_ACCESS = uuid.UUID('e770bb69-bcb4-4d04-9e97-23ff9456feac')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def candidate_modules(cap):
    modules = {}
    for label, ffs in probe.source_files(fw, cap).items():
        sections = ffs[24:]
        if sections[3] == 2:
            sections = fw.unpack_lzma(sections)
        pe, = (data[4:] for kind, data in fw.sections(sections) if kind == 16)
        modules[label] = pe
    return modules


def stock_ifr(forms, english):
    question = []
    stores = []
    at = 4
    while at < len(forms):
        op, flags = forms[at:at+2]
        length = flags & 127
        require(2 <= length <= len(forms)-at, 'IFR instruction extent')
        ins = forms[at:at+length]
        if op in fw.QUESTIONS and fw.u16(ins, 6) == 0x06ab:
            question.append(ins)
        if op == 0x24 and fw.u16(ins, 18) == 0xf000:
            stores.append(ins)
        at += length
    require(question == [bytes.fromhex('079100000000ab0600f00000001000ff00')],
            'Stock role question must read byte zero of varstore f000')
    require(len(stores) == 1 and stores[0][2:18] == SYSTEM_ACCESS.bytes_le and
            fw.u16(stores[0], 20) == 1 and stores[0][22:] == b'SystemAccess\0', 'SystemAccess binding')
    _, ends, questions, _ = fw.form_info(forms)
    require([(op, q) for form, op, q, _ in questions if form == 0x271e and op == 8] ==
            [(8, 0x18), (8, 0x19)], 'stock Security administrator and user')
    require(forms.count(GROUP+USER) == 1, 'OEM gray-out encloses Administrator and ends before User')
    # Native Main displays one of two Access Level texts via SUPPRESS_IF.
    role_labels = bytes.fromhex('0a821206ab06000003081b0002001c002902'
                                '0a821206ab06010003081b0002001d002902')
    main = forms.index(b'\x01\x86\x13\x27')
    require(forms[main:ends[0x2713]].count(role_labels) == 1, 'native Main role-label conditions')
    at = fw.u32(english, 8)
    labels = {}
    for token in range(1, 0x1e):
        require(english[at] == 0x14, 'stock English UCS-2 HII string block')
        begin = at + 1
        at = begin
        while at+2 <= len(english) and english[at:at+2] != b'\0\0':
            at += 2
        require(at+2 <= len(english), 'unterminated HII string')
        labels[token] = english[begin:at].decode('utf-16-le')
        at += 2
    require([labels[i] for i in (0x1b, 0x1c, 0x1d)] == ['Access Level', 'User', 'Administrator'],
            'native Main roles: value 0 displays Administrator and value 1 displays User')


def make_dll(obj, compiler, cache, source):
    """Link the release's policy.obj into a native test DLL with two freestanding libc helpers."""
    cache.mkdir(exist_ok=True, parents=True)
    env = dict(os.environ, TMP=str(cache), TEMP=str(cache), TMPDIR=str(cache),
               ZIG_LOCAL_CACHE_DIR=str(cache/'zig-local'), ZIG_GLOBAL_CACHE_DIR=str(cache/'zig-global'))
    zig = compiler[0]
    def run(cmd):
        subprocess.run([str(a) for a in cmd], cwd=cache, env=env, check=True)
    if source:
        obj = cache/'policy-smoke.obj'
        cc = list(compiler)
        cc[cc.index('-I')+1] = str(source.resolve())
        run([*cc[:-3], source/'policy.c', '-o', obj])
    stub = cache/'oem-memory.c'
    stub.write_text('''#include <stddef.h>
void *memcpy(void *dst, const void *src, size_t count) {
    unsigned char *d = dst; const unsigned char *s = src;
    for (size_t i = 0; i < count; i++) d[i] = s[i];
    return dst;
}
int memcmp(const void *one, const void *two, size_t count) {
    const unsigned char *a = one, *b = two;
    for (size_t i = 0; i < count; i++) if (a[i] != b[i]) return (int)a[i]-(int)b[i];
    return 0;
}
''', encoding='ascii')
    run([*compiler[:-3], stub, '-o', cache/'oem-memory.obj'])
    dll = cache/'oem-policy.dll'
    run([zig, 'lld-link', '/dll', '/noentry', '/nodefaultlib', '/machine:x64', '/timestamp:0',
         '/export:policy_ifr_insert', '/export:policy_question', '/out:'+str(dll), obj, cache/'oem-memory.obj'])
    return ctypes.CDLL(str(dll))


def run_policy(dll, package, forms):
    insert = dll.policy_ifr_insert
    insert.argtypes = [ctypes.c_void_p, ctypes.c_uint64, *[ctypes.c_uint16]*4,
                       ctypes.c_void_p, ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint64)]
    insert.restype = ctypes.c_int
    dll.policy_question.argtypes = [ctypes.c_uint16]
    dll.policy_question.restype = ctypes.c_int
    require(not dll.policy_question(0x18) and not dll.policy_question(0x19), 'OEM password dispatch')
    require(package.count(forms) == 1, 'unique forms package')
    forms_at = package.index(forms)
    place = forms_at + forms.index(GROUP+USER)
    original = package[place:place+len(GROUP)]
    require(original == GROUP, 'anchor inside original package list')
    def transform(payload, capacity=None):
        out = (ctypes.c_ubyte * (len(payload)+30))()
        ctypes.memset(out, 0xa5, len(out))
        written = ctypes.c_uint64(987)
        result = insert(payload, len(payload), 101, 102, 103, 104, out,
                        len(out) if capacity is None else capacity, ctypes.byref(written))
        return result, written.value, bytes(out)
    ok, count, changed = transform(package)
    require(ok == 1 and count == len(package)+30, 'append two actions')
    pos = place + len(ROLE+ADMIN)
    def action(qid, prompt, help_id):
        return struct.pack('<BBHHHHHBH', 0x0c, 15, prompt, help_id, qid, 0, 0xffff, 4, 0)
    require(changed[pos:pos+30] == action(0xffe0, 101, 102)+action(0xffe1, 103, 104),
            'both callback actions follow Administrator inside its existing condition')
    require(changed[pos+30:pos+30+len(END+USER)] == END+USER, 'User remains outside gray-out')
    restored = bytearray(changed[:pos]+changed[pos+30:])
    for at in (16, forms_at):
        require(fw.u32(restored, at) == fw.u32(package, at)+30, 'updated package lengths')
        struct.pack_into('<I', restored, at, fw.u32(restored, at)-30)
    require(restored == package, 'all original package bytes and opcode order survive')
    def mutate(offset, value):
        return package[:place+offset]+bytes((value,))+package[place+offset+1:]
    bad = {
        'foreign_condition': mutate(0, 0x0a), 'changed_role_question': mutate(4, 0xac),
        'changed_role_value': mutate(6, 2), 'changed_admin_varstore': mutate(len(ROLE)+8, 0x12),
        'missing_admin_qid': mutate(len(ROLE)+6, 0x20),
        'duplicate_admin_qid': mutate(len(GROUP)+6, 0x18),
        'invalid_scope_end': mutate(len(GROUP)-1, 0x82),
        'already_published': changed,
        'malformed_package_length': package[:-1],
    }
    for name, data in bad.items():
        ok, written, output = transform(data)
        require(not ok and not written and output == b'\xa5'*len(output), name)
    ok, written, output = transform(package, len(package)+29)
    require(not ok and not written and output == b'\xa5'*len(output), 'insufficient destination')
    return [*bad, 'insufficient_destination']


def native_bindings(stock, actual, guard):
    def code(pe, rva, size):
        at = fw.map_rva(pe, rva, size)
        return pe[at:at+size]
    def pointer(pe, rva):
        return int.from_bytes(code(pe, rva, 8), 'little')-fw.u64(pe, fw.u32(pe, 60)+48)
    def relative(pe, rva, opcode):
        raw = code(pe, rva, 5)
        require(raw[0] == opcode, 'native branch opcode')
        return rva+5+struct.unpack_from('<i', raw, 1)[0]
    old, new = stock['AMITSE'], actual['AMITSE']
    syms = guard['AMITSE']['payload_symbols']
    for pe in (old, new):
        require(code(pe, 0x6ccb8, 2) == b'\x14\0' and pointer(pe, 0x6ccc0) == 0x330a8, 'OEM F10 binding')
        for src, dst in [(0x330b1, 0x1422c), (0x14237, 0x1425c), (0x1484a, 0x11164), (0x111c7, 0x1d8d8)]:
            require(relative(pe, src, 0xe8) == dst, 'OEM save dispatch')
        for addr, ins in [(0x1dc08, b'\xff\x50\x10'), (0x111e8, b'\xff\x50\x58')]:
            require(code(pe, addr, len(ins)) == ins, 'OEM ConfigRouting / SetVariable')
    require(relative(new, 0x1425c, 0xe9) == int(syms['gate_save'], 16), 'validated save guard')
    tr = int(guard['AMITSE']['trampoline_rvas']['save'], 16)
    require(code(new, tr, 13) == code(old, 0x1425c, 13) and relative(new, tr+13, 0xe9) == 0x14269,
            'ordinary save trampoline resumes native code')
    require(pointer(old, 0x6b930) == 0x16c20 and pointer(new, 0x6b930) == int(syms['gate_page_input'], 16),
            'Esc PageInput binding')
    for address, length in ((0x16c20, 0x100), (0x1012c, 0xa0), (0x10220, 0xc0)):
        require(code(new, address, length) == code(old, address, length), 'Esc native PageInput / history code')
    native = fw.setup_config_pe(stock['Setup'])
    routed = fw.setup_config_pe(actual['Setup'])
    table = guard['Setup']['payload_symbols']
    require(native == [0x1524, 0x152c, 0x1534] and routed ==
            [native[0], int(table['gate_route'], 16), int(table['gate_callback'], 16)], 'ConfigAccess table')
    for pe in (stock['Setup'], actual['Setup']):
        require(relative(pe, 0x152c, 0xe9) == 0x2568 and code(pe, 0x27ec, 3) == b'\xff\x50\x58',
                'ordinary Setup original RouteConfig and SetVariable')
    require(code(stock['Setup'], 0x1524, 0x20) == code(actual['Setup'], 0x1524, 0x20),
            'OEM ConfigAccess entry code')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-run', type=Path, required=True, help='run directory containing guard/ and provider/')
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('--cap', type=Path, default=HERE.parent/'candidate/PWW790SG.CAP')
    parser.add_argument('--stock', type=Path, default=BOARD/'recovery-1904/PWW790SG.CAP')
    parser.add_argument('--smoke-source', type=Path, help='test a newer policy.c before packing, without a release report')
    parser.add_argument('--out', type=Path, default=HERE/'oem-result.json')
    args = parser.parse_args()
    run = args.build_run.resolve()
    provider = run/'provider/build'
    prod = json.loads((provider/'build.json').read_bytes())
    compiler, = (cmd for cmd in prod['commands'] if '-c' in cmd and Path(cmd[-3]).name == 'policy.c')
    obj = provider/'policy.obj'
    stockcap = args.stock.read_bytes()
    require(fw.sha(stockcap) == fw.STOCK, 'ASUS 1904 recovery hash')
    stock = fw.modules(stockcap, stock=True)
    package, forms, strings = fw.resources(stock['Setup'])
    stock_ifr(forms, strings['en-US'])
    dll = make_dll(obj, compiler, args.cache.resolve(), args.smoke_source.resolve() if args.smoke_source else None)
    rejected = run_policy(dll, package, forms)
    if args.smoke_source:
        print('Source passes stock HII, original permissions, complete round trip and', len(rejected), 'refusal cases.')
        return
    cap = args.cap.read_bytes()
    actual = candidate_modules(cap)
    guard = json.loads((run/'guard/build/build.json').read_bytes())['modules']
    require(fw.sha(actual['Provider']) == prod['efi_sha256'] and fw.sha(obj.read_bytes()) == prod['objects']['policy.obj'],
            'production policy object must be from the delivered Provider build')
    for label in ('Setup', 'AMITSE'):
        require(fw.sha(actual[label]) == guard[label]['sha256'], 'guard build image must equal actual CAP')
    actual_package, actual_forms, _ = fw.resources(actual['Setup'])
    require(actual_package == package and actual_forms == forms, 'all stock Setup HII resources must match')
    native_bindings(stock, actual, guard)
    result = {
        'board': 'ASUS Pro WS W790E-SAGE SE 1904', 'cap_sha256': fw.sha(cap), 'stock_sha256': fw.sha(stockcap),
        'actual_pe_sha256': {name: fw.sha(pe) for name, pe in actual.items()},
        'policy_obj_sha256': fw.sha(obj.read_bytes()), 'stock_and_candidate_forms_sha256': fw.sha(forms),
        'scope': 'Security 0x271e: Administrator 0x18, Ai Tweaker 0xffe0, Clear 0xffe1 share GRAY_OUT_IF(EQ_ID_VAL(0x06ab,1)); User 0x19 retains its original position outside.',
        'role_storage': {'question': '0x06ab', 'varstore': '0xf000', 'name': 'SystemAccess', 'guid': str(SYSTEM_ACCESS), 'offset': 0, 'width': 1,
                         'values': {'0': 'Administrator', '1': 'User'},
                         'source': 'Main 0x2713: suppress User (0x1c) on value 0, suppress Administrator (0x1d) on value 1, both labelled Access Level (0x1b).'},
        'policy_executed_on': 'Windows x64 test DLL linked from the production Provider policy.obj; original Setup HII input, test string IDs.',
        'original_bytes_restored_after_removing_actions_and_adjusting_two_lengths': True,
        'malformed_or_inapplicable_inputs_refused_without_output': rejected,
        'ordinary_key_paths': 'Static CAP check: native F10 registration, native save dispatch and guard trampoline, native routing / SetVariable branch, Esc PageInput slot and original PageInput / parent-history code windows.',
        'hardware_pending': ['Administrator/User logins, menu rendering and permissions', 'physical F10/Esc and ordinary-setting persistence'],
    }
    args.out.write_text(json.dumps(result, ensure_ascii=False, indent=2)+'\n', encoding='utf8', newline='\n')
    print('PASS', result['cap_sha256'], len(rejected), 'refusal cases')


if __name__ == '__main__':
    main()

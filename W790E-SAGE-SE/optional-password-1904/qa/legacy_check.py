"""Exercise the final Provider's credential objects using legacy OVMF records, in memory."""
import argparse
import ctypes as ct
import hashlib
import hmac
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zipfile

sys.dont_write_bytecode = True
FEATURE = Path(__file__).resolve().parents[1]
BOARD = FEATURE.parent
VALIDATION = BOARD / "validation-20261208" if (BOARD / "validation-20261208").is_dir() else BOARD
OBJECTS = ("password_core", "password_crypto", "services")
OK, DENIED, CREDENTIAL_ERROR, UNCONFIGURED, STORAGE_FAILED = 0, 1, 5, 6, 8
ENABLED, DISABLED, FAULT = 1, 2, 3

# The linked services.obj supplies the actual read-before/write/read-after adapter.
# Only the in-memory EFI store, timer, entropy and session ownership are supplied here.
FIXTURE = r"""
#include "provider.h"
#define API __declspec(dllexport)
extern int initialize_native_services(ST *);
AP_CORE password_core;
int boot_services_ended;
static int initialized, reads, writes, misrouted, read_mode, write_mode;
static uint8_t nv[129], random_bytes[32];
static uint32_t attrs, nv_size;
static uint64_t token, clock_ms;
static const C16 name[] = L"AiTweakerPassword1904";
static const GUID guid = {0x750e9d9d,0xf2d8,0x4e14,{0x9b,0x53,0x89,0x23,0xa7,0x19,0x04,0x61}};
static int target(C16 *key, GUID *vendor) {
    if (!key || !vendor || c16len(key) != sizeof(name)/sizeof(*name)-1 ||
        memcmp(name,key,sizeof(name)) || memcmp(&guid,vendor,sizeof(guid))) {
        misrouted++;
        return 0;
    }
    return 1;
}
static ES EA get_var(C16 *key, GUID *vendor, uint32_t *at, UN *size, void *data) {
    reads++;
    if (!target(key,vendor) || read_mode==2) return ERR(7);
    if (read_mode==1) return ERR(14);
    *at=attrs;
    if (*size<nv_size) { *size=nv_size; return ERR(5); }
    *size=nv_size;
    memcpy(data,nv,nv_size);
    return 0;
}
static ES EA set_var(C16 *key, GUID *vendor, uint32_t at, UN size, void *data) {
    writes++;
    if (!target(key,vendor) || at!=3 || size!=AP_RECORD_BYTES) { misrouted++; return ERR(2); }
    if (write_mode==1) return ERR(8);
    memcpy(nv,data,size); attrs=at; nv_size=(uint32_t)size;
    if (write_mode==2) read_mode=2;
    return 0;
}
static UN EA tpl(UN n) { return 4; }
static void EA restore(UN n) {}
static ES EA pool(uint32_t t,UN n,void **p) { return ERR(9); }
static ES EA free_pool(void *p) { return ERR(2); }
static ES EA locate(GUID *g,void *r,void **p) { return ERR(14); }
static ES EA stall(UN n) { return 0; }
static int entropy(void *v,uint8_t *out,size_t n) {
    if (n!=sizeof(random_bytes)) return 1;
    memcpy(out,random_bytes,n);
    return 0;
}
static int now(void *v,uint64_t *ms) { *ms=clock_ms; return 0; }
static RT rt={.get_variable=get_var,.set_variable=set_var};
static BS bs={.raise_tpl=tpl,.restore_tpl=restore,.allocate_pool=pool,.free_pool=free_pool,
              .locate_protocol=locate,.stall=stall};
static ST st={.rt=&rt,.bs=&bs};
AP_STATUS provider_initialize(const AP_ENV *env,const PROVIDER_HOST *host) {
    AP_ENV test_env=*env;
    test_env.entropy=entropy;
    test_env.now_ms=now;
    initialized=ap_init(&password_core,&test_env);
    return (AP_STATUS)initialized;
}
void provider_fault(void) { ap_fault(&password_core); }
int platform_session_owned(void) { return password_core.active; }
/* Required by other code in services.obj, outside this credential-only test. */
int verify_owner_caller(void *p,unsigned op,uint64_t *t,uint64_t old,uint32_t depth) {return 0;}
int verify_owner_active(uint64_t t,uint32_t d) {return 0;}
int cpu_entropy(uint8_t *out,size_t n) {return 1;}
int manage_password(int op) {return 0;}
int ensure_unlocked(void) {return 0;}
int refresh_management_status(void) {return 0;}
void retry_management_status(void) {}

API int qa_reset(const uint8_t *record,unsigned size,unsigned attributes,int status,const uint8_t *random) {
    if (size>sizeof(nv)) return -2;
    memset(nv,0,sizeof(nv)); memcpy(nv,record,size);
    memcpy(random_bytes,random,sizeof(random_bytes));
    nv_size=size; attrs=attributes; read_mode=status; write_mode=0;
    token=clock_ms=0; reads=writes=misrouted=0;
    initialized=-1;
    return initialize_native_services(&st) ? initialized : -2;
}
API int qa_open(void) { token=ap_session_begin(&password_core); return token!=0; }
API int qa_enter(void) { return ap_can_enter(&password_core); }
API int qa_unlock(const uint8_t *password,unsigned size) {
    clock_ms+=AP_RETRY_DELAY_MS+1;
    return ap_unlock(&password_core,token,password,size);
}
API int qa_change(const uint8_t *old,unsigned old_n,const uint8_t *next,unsigned next_n,int mode) {
    clock_ms+=AP_RETRY_DELAY_MS+1; write_mode=mode;
    return ap_set_password(&password_core,token,old,old_n,next,next_n);
}
API int qa_snapshot(uint8_t *out) { memcpy(out,nv,nv_size); return (int)nv_size; }
API int qa_mode(void) { return password_core.mode; }
API int qa_reads(void) { return reads; }
API int qa_writes(void) { return writes; }
API int qa_misrouted(void) { return misrouted; }
"""


def require(value, message):
    if not value:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def build_test(zig, env, directory, sources, objects):
    directory.mkdir(parents=True)
    fixture = directory / "fixture.c"
    fixture.write_text(FIXTURE, encoding="ascii")
    command = [str(zig), "clang", "-target", "x86_64-unknown-windows-msvc", "-nostdinc",
               "-isystem", str(zig.parent / "lib/include"), "-I", str(sources), "-O2",
               "-ffreestanding", "-fno-builtin", "-fno-stack-protector", "-mno-red-zone",
               "-mno-stack-arg-probe", "-fshort-wchar", "-c"]
    fixture_obj = directory / "fixture.obj"
    subprocess.run([*command, str(fixture), "-o", str(fixture_obj)], cwd=directory, env=env, check=True)
    if objects is None:
        objects = []
        for name in OBJECTS:
            obj = directory / (name + ".obj")
            subprocess.run([*command, str(sources / (name + ".c")), "-o", str(obj)], cwd=directory,
                           env=env, check=True)
            objects.append(obj)
    library = directory / "fixture.dll"
    subprocess.run([str(zig), "lld-link", "/dll", "/noentry", "/nodefaultlib", "/machine:x64",
                    "/dynamicbase", "/fixed:no", "/timestamp:0", "/out:" + str(library),
                    str(fixture_obj), *map(str, objects)], env=env, cwd=directory, check=True)
    return library


class Host:
    def __init__(self, path):
        self.library = ct.WinDLL(str(path))
        ptr, u32 = ct.c_void_p, ct.c_uint32
        for fn, args in {
            "reset": (ptr, u32, u32, ct.c_int, ptr), "open": (), "enter": (), "mode": (),
            "unlock": (ptr, u32), "change": (ptr, u32, ptr, u32, ct.c_int),
            "snapshot": (ptr,), "reads": (), "writes": (), "misrouted": ()
        }.items():
            func = getattr(self.library, "qa_" + fn)
            func.argtypes = args
            func.restype = ct.c_int
            setattr(self, fn, func)

    def initialize(self, data, attrs=3, read=0):
        return self.reset(data, len(data), attrs, read, os.urandom(32))

    def bytes(self):
        out = ct.create_string_buffer(129)
        size = self.snapshot(out)
        return out.raw[:size]

    def close(self):
        import _ctypes
        _ctypes.FreeLibrary(self.library._handle)


def expected_credentials(host, wrong, correct):
    require(host.open() and not host.enter(), "record did not start locked")
    require(host.unlock(wrong, len(wrong)) == DENIED and not host.enter(), "superseded alias accepted")
    require(host.unlock(correct, len(correct)) == OK and host.enter(), "current alias rejected")


def invalid_records(enabled, cleared):
    def modified(data, field, value):
        altered = bytearray(data)
        altered[field:field+4] = struct.pack("<I", value)
        altered[96:] = hashlib.sha256(altered[:96]).digest()
        return bytes(altered)
    return {
        "wrong_attributes": (enabled, 7, 0),
        "device_read_error": (enabled, 3, 2),
        "present_zero_bytes": (b"", 3, 0),
        "short_record": (enabled[:-1], 3, 0),
        "too_large_record": (enabled + b"\0", 3, 0),
        "bad_integrity": (enabled[:-1] + bytes([enabled[-1] ^ 1]), 3, 0),
        "unknown_algorithm_with_valid_checksum": (modified(enabled, 16, 2), 3, 0),
        "too_few_rounds_with_valid_checksum": (modified(enabled, 20, 599999), 3, 0),
        "clear_with_nonzero_credential_fields": (modified(cleared, 32, 1), 3, 0),
    }


def examine(host, upgraded, a, b, enabled, cleared):
    require(host.initialize(enabled) == OK and host.mode() == ENABLED, "legacy enabled init")
    expected_credentials(host, a, b)
    require(host.misrouted() == host.writes() == 0 and host.bytes() == enabled, "old record changed")
    require(host.initialize(cleared) == OK and host.mode() == DISABLED and host.open() and host.enter()
            and host.bytes() == cleared and host.writes() == host.misrouted() == 0, "legacy clear")
    require(host.initialize(b"", read=1) == UNCONFIGURED and host.open() and bool(host.enter()) == upgraded
            and host.writes() == host.misrouted() == 0, "absent-variable policy")
    for label, (data, attr, read) in invalid_records(enabled, cleared).items():
        require(host.initialize(data, attr, read) == CREDENTIAL_ERROR and host.mode() == FAULT and
                host.open() and not host.enter() and host.unlock(b, len(b)) == CREDENTIAL_ERROR and
                host.writes() == host.misrouted() == 0, label)
    require(host.initialize(enabled) == OK and host.open(), "before refused write")
    require(host.change(b, len(b), a, len(a), 1) == STORAGE_FAILED and host.reads() == 3 and
            host.writes() == 1 and host.mode() == ENABLED and host.bytes() == enabled, "explicit refusal")
    expected_credentials(host, a, b)
    require(host.misrouted() == 0, "refusal address")
    require(host.initialize(enabled) == OK and host.open(), "before ambiguous write")
    require(host.change(b, len(b), a, len(a), 2) == STORAGE_FAILED and host.reads() == 3 and
            host.writes() == 1 and host.mode() == FAULT and not host.enter() and host.misrouted() == 0,
            "unreadable after successful write")
    return {"legacy_enabled": {"mode": "locked", "A": "denied", "B": "accepted", "writes": 0},
            "legacy_cleared": {"mode": "open", "writes": 0},
            "missing_record": "open" if upgraded else "locked",
            "fail_closed": list(invalid_records(enabled, cleared)),
            "explicit_write_refusal": {"record_unchanged": True, "A": "denied", "B": "accepted"},
            "post_write_read_error": "credential fault, access denied; persistence indeterminate"}


def change_and_reopen(current, legacy, record, old, new, generation):
    require(current.initialize(record) == OK and current.open() and
            current.change(old, len(old), new, len(new), 0) == OK and current.reads() == 3 and
            current.writes() == 1 and current.misrouted() == 0, "successful upgrade change")
    updated = current.bytes()
    require(struct.unpack_from("<Q", updated, 24)[0] == generation, "generation after change")
    for test in (current, legacy):
        require(test.initialize(updated) == OK and test.mode() == ENABLED, "reopen upgraded record")
        expected_credentials(test, old, new)
        require(test.writes() == test.misrouted() == 0, "rereading upgraded record")
    return updated


def verify(root, build_root, scratch):
    import build as candidate
    oldvars = load("legacy_vars", VALIDATION / "verify_ovmf_vars.py")
    fixture = load("legacy_inputs", VALIDATION / "persistence/run.py")
    a, b = fixture.A.encode("ascii"), fixture.B.encode("ascii")
    cache = root / ".tmp-codex/W790E-SAGE-SE"
    tools = cache / "tools"
    template = (tools / "qemu/share/edk2-i386-vars.fd").read_bytes()
    require(sha(template) == oldvars.TEMPLATE_SHA256 and oldvars.active_record(template, template) is None,
            "legacy VARS template")
    prior = json.loads((BOARD / "capsule-1904/regression/vars.json").read_bytes())
    verified_snapshots = []
    records = []
    for n in (1, 2):
        img = (cache / f"cap1904-cold-vars/boot{n}-after.fd").read_bytes()
        pinned = prior["snapshots"][n-1]
        require(sha(img) == pinned["vars_sha256"], "legacy VARS digest")
        record = oldvars.active_record(img, template)
        require(oldvars.describe(record) == {k:v for k,v in pinned.items() if k not in ("after_boot","vars_sha256")},
                "legacy record description")
        records.append(record)
        verified_snapshots.append(pinned)
    enabled, cleared = records
    require(struct.unpack_from("<I", enabled, 20)[0] == 600000, "legacy KDF iteration count")
    for alias, match in ((a, False), (b, True)):
        derived = hashlib.pbkdf2_hmac("sha256", alias, enabled[32:64], 600000)
        require(hmac.compare_digest(derived, enabled[64:96]) == match, "independent old KDF check")

    release = json.loads((FEATURE / "readback.json").read_bytes())
    cap = (FEATURE / "candidate/PWW790SG.CAP").read_bytes()
    require(sha(cap) == release["sha256"], "final CAP digest")
    pe = candidate.executable(candidate.probe.source_files(candidate.fw, cap)["Provider"])
    provider_hash = sha(pe)
    require(provider_hash == release["components"]["Provider"]["sha256"], "extracted Provider")
    if build_root is None:
        manifests = sorted((cache / "optional-1904").glob("*/run-*/provider/build/build.json"))
    else:
        build_root = build_root.resolve()
        exact = build_root / "provider/build/build.json"
        manifests = [exact] if exact.is_file() else sorted(build_root.glob("run-*/provider/build/build.json"))
    for path in manifests:
        manifest = json.loads(path.read_bytes())
        if manifest.get("efi_sha256") == provider_hash:
            break
    else:
        raise ValueError("no preserved Provider build matches the CAP")
    output = path.parent
    require(pe == (output / "AiTweakerNativeProvider1904.UNSIGNED.review.efi").read_bytes(),
            "stored Provider differs from CAP")
    objects = [output / (name + ".obj") for name in OBJECTS]
    hashes = {obj.name: sha(obj.read_bytes()) for obj in objects}
    require(all(manifest["objects"][name] == digest for name, digest in hashes.items()), "object hash")

    frozen = root / "local/BIOS-private-current-evidence/W790E-SAGE-SE/INTERNAL-source-and-evidence.zip"
    require(sha(frozen.read_bytes()) == candidate.rebuild.SOURCE_ARCHIVE, "frozen source archive")
    env = dict(os.environ, TMP=str(scratch), TEMP=str(scratch), TMPDIR=str(scratch),
               ZIG_LOCAL_CACHE_DIR=str(scratch/"zig-local"), ZIG_GLOBAL_CACHE_DIR=str(scratch/"zig-global"),
               UV_CACHE_DIR=str(scratch/"uv"), PIP_CACHE_DIR=str(scratch/"pip"), PYTHONDONTWRITEBYTECODE="1")
    zig = tools / "zig-x86_64-windows-0.14.1/zig.exe"
    with tempfile.TemporaryDirectory(dir=scratch) as folder:
        work = Path(folder)
        original = work / "reference-src"
        original.mkdir()
        with zipfile.ZipFile(frozen) as archive:
            for name in ("efi.h", "provider.h", "password_core.h", *(n + ".c" for n in OBJECTS)):
                (original / name).write_bytes(archive.read("provider/source/" + name))
        legacy = Host(build_test(zig, env, work/"old", original, None))
        try:
            current = Host(build_test(zig, env, work/"new", output.parent/"source", objects))
            try:
                results = {"legacy_frozen_source": examine(legacy, False, a, b, enabled, cleared),
                           "final_provider_objects": examine(current, True, a, b, enabled, cleared)}
                temporary_a = change_and_reopen(current, legacy, enabled, b, a, 3)
                restored_b = change_and_reopen(current, legacy, temporary_a, a, b, 4)
                require(oldvars.describe(temporary_a) == {"state":"enabled","generation":3} and
                        oldvars.describe(restored_b) == {"state":"enabled","generation":4},
                        "independent decoding after both upgrade changes")
            finally:
                current.close()
        finally:
            legacy.close()
    return {"status":"PASS", "board":"ASUS Pro WS W790E-SAGE SE 1904",
            "actor":"Windows x64 host test; synthetic EFI variable services and session, clock and RNG",
            "inputs":"Frozen NATIVE12 prior-source archive, prior OVMF VARS snapshots, final CAP and Provider build",
            "source_archive_sha256":candidate.rebuild.SOURCE_ARCHIVE, "snapshots":verified_snapshots,
            "cap_sha256":release["sha256"], "provider_sha256":provider_hash, "actual_objects_sha256":hashes,
            "variable":{"name":"AiTweakerPassword1904","vendor_guid":"750e9d9d-f2d8-4e14-9b53-8923a7190461",
                        "attributes":3,"record_bytes":128,"version":1,"kdf":"PBKDF2-HMAC-SHA256","rounds":600000},
            "independent_python_kdf":{"A":"denied","B":"accepted"}, "results":results,
            "changes_on_copy_of_legacy_B":{
                "get_before_each_write":1,"set_per_change":1,"get_after_each_write":1,
                "outcomes_on_fresh_legacy_and_updated_core":[
                    {"generation":3,"changed_from":"B","changed_to":"A","B":"denied","A":"accepted"},
                    {"generation":4,"changed_from":"A","changed_to":"B","A":"denied","B":"accepted"}]},
            "scope":"Records stayed in memory. Physical NVRAM, full ASUS browser, flash update, and power loss require hardware."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="project root containing local/ and .tmp-codex/")
    parser.add_argument("--build", "--build-root", dest="build_root", type=Path,
                        help="specific build run or its parent; default searches local optional-password builds")
    parser.add_argument("--output", type=Path, default=Path(__file__).with_name("legacy-result.json"))
    args = parser.parse_args()
    root = args.root.resolve()
    cache = root / ".tmp-codex/W790E-SAGE-SE"
    scratch = cache / "optional-compat"
    scratch.mkdir(parents=True, exist_ok=True)
    sys.path[:0] = [str(FEATURE), str(cache / "tools/pefile-2024.8.26")]
    result = verify(root, args.build_root, scratch)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8", newline="\n")
    print("PASS: prior OVMF records, old and new native credential objects, EFI write/readback and fault tests.")


if __name__ == "__main__":
    main()

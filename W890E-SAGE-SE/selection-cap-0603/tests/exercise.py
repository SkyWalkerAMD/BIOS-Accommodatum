"""Test the production callback objects with a host-only, scripted Setup owner."""
import ctypes as C
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BOARD = HERE.parents[1]
sys.path.insert(0,str(BOARD / "history-0603"))
from verify_history import BASE, require, stock

CASES = ("success","User","unknown","logout","switch-user","new-admin-login","change-control","refresh",
         "change-control-at-prewrite","wrong-current","confirmation-mismatch","cancel","write-denied","bad-readback")


def execute_case(dll_path, case):
    # Only the aliases A and B appear in reports. Every process has fresh host
    # firmware state, a synthetic seed record and no hardware access.
    dll = C.CDLL(str(dll_path))
    buf = C.c_uint8 * 128
    ptr = C.c_void_p
    dll.start_case.argtypes = (ptr,ptr,ptr,C.c_int)
    dll.test_keys.argtypes = (ptr,C.c_size_t)
    dll.test_text.restype = C.c_wchar_p
    dll.action.argtypes, dll.action.restype = (C.c_uint,), C.c_uint64
    dll.observe_result.argtypes = (ptr,ptr)
    event_fn = C.CFUNCTYPE(None)
    dll.test_key_event.argtypes = (C.c_size_t,event_fn)
    secret = lambda label: hashlib.sha256(("A5709 review fixture " + label).encode()).hexdigest()[:16]
    a,b,x = [secret(label) for label in ("A","B","invalid")]
    salt = hashlib.sha256(b"A5709 public synthetic record").digest()
    head = struct.pack("<8sHHIIIQ",b"AITWKP01",1,128,1,1,600000,1)
    seed = head+salt+hashlib.pbkdf2_hmac("sha256",a.encode(),salt,600000)
    seed += hashlib.sha256(seed).digest()
    role = {"User":1,"unknown":0}.get(case,2)
    require(dll.start_case(buf.from_buffer_copy(seed),bytes.fromhex(stock.SETUP_SHA),bytes.fromhex(stock.TSE_SHA),role),
            "Fixture could not begin a browser visit with existing A")
    first = x if case=="wrong-current" else a
    confirm = x if case=="confirmation-mismatch" else b
    keys = first+'\r'+b+'\r'+confirm+'\r\r'
    if case=="cancel":
        keys=first+'\r'+b+'\r'+'\x1b'
    require(dll.test_keys(C.create_unicode_buffer(keys),len(keys)), "Keys rejected")
    events={"logout":1,"switch-user":2,"new-admin-login":3,"change-control":4,"refresh":5}
    fired=[]
    if case in events:
        def revoke():
            fired.append(1)
            dll.apply_event(events[case])
        event=event_fn(revoke)
        dll.test_key_event(len(keys)-2,event)
    dll.set_io({"write-denied":1,"bad-readback":2}.get(case,0),4 if case=="change-control-at-prewrite" else 0)
    status = dll.action(0)  # CHANGING
    record, metrics=buf(), (C.c_int*5)()
    done=bool(dll.observe_result(record,metrics))
    dialogs=dll.test_dialogs()
    prompts=dll.test_text()
    if case in events:
        require(fired==[1], "Expected a session event before confirmation")
    reads,writes,postlen,early,other=metrics
    require(other==0 and not early, "Unexpected variable or premature success")
    if case=="success":
        require(status==0 and done and writes==1 and postlen==128 and dialogs==1 and
                all(prompts.count(label)==1 for label in ("Current password: ","New password: ","Confirm password: ")),
                "Expected one complete authenticated change")
        data=bytes(record)
        require(hashlib.sha256(data[:96]).digest()==data[96:] and struct.unpack_from("<Q",data,24)[0]==2 and
                hashlib.pbkdf2_hmac("sha256",b.encode(),data[32:64],600000)==data[64:96] and
                hashlib.pbkdf2_hmac("sha256",a.encode(),data[32:64],600000)!=data[64:96], "Incorrect stored verifier")
        require(dll.action(1)==0 and dll.observe_result(record,metrics) and metrics[1]==1 and
                dll.test_dialogs()==1, "CHANGED repeated the operation")
    else:
        require(status!=0 and not done, "Denied or unverified change produced success")
        require(writes==(1 if case in ("write-denied","bad-readback") else 0), "Unexpected SetVariable count")
        if case!="bad-readback":
            require(bytes(record)==seed, "A's complete stored record changed")
        if case in ("User","unknown"):
            require(dialogs==0, "A non-admin opened the password dialog")
    return {"role":{0:"unknown",1:"User",2:"Administrator"}[role],"event":case,
            "result":{"status":"completed" if case=="success" else "denied or unverified",
                      "dialogs":dialogs,"SetVariable_calls":writes,"postwrite_read_bytes":postlen,
                      "Done":done,"Done_before_readback":bool(early),
                      "record":"B verified" if case=="success" else
                               ("readback mismatch; success withheld" if case=="bad-readback" else "A byte-identical")}}


def run_suite(base, work, env, zig, fixture=None, extra_sources=(), extra_objects=()):
    integration = base / "integration05"
    source = (integration / "observer_static05.c").read_text(encoding="ascii")
    target = work / "host-cases"
    target.mkdir()
    ticket = source[source.index("static uintptr_t selected_management_control("):source.index("static int EA host_profile")]
    ticket += source[source.index("static int EA host_active("):source.index("W890_HOST EA no_host(")]
    (target/"ticket-functions.inc").write_text(ticket,encoding="ascii")
    services=(base/"password_runtime02/source/services.c").read_text(encoding="ascii")
    names=services[services.index("GUID w890_credential_guid="):services.index("static GUID rng_guid")]
    record=services[services.index("AP_READ_RESULT w890_read_record("):services.index("int w890_entropy(")]
    (target/"record-functions.inc").write_text(names+record,encoding="ascii")
    flags=[zig,"clang","-target","x86_64-unknown-windows-msvc","-nostdinc","-isystem",zig.parent/"lib/include",
           "-I",integration,"-I",target,"-std=c11","-O2","-Wall","-Wextra","-Werror","-ffreestanding",
           "-fno-builtin","-fno-stack-protector","-mno-red-zone","-mno-stack-arg-probe","-fshort-wchar"]
    def run(args):
        proc=subprocess.run(args,cwd=target,env=env,capture_output=True,timeout=180)
        if proc.returncode:
            raise RuntimeError((proc.stderr+proc.stdout).decode("utf-8","replace")[-3600:])
        return proc.stdout
    objects=[]
    for source_path in (fixture or HERE/"host_fixture.c",BASE/"tests/host/console.c",*extra_sources):
        obj=target/(source_path.stem+".obj")
        run([*flags,"-c",source_path,"-o",obj]); objects.append(obj)
    production=("bridge_static05","static_calls","provider","ui","w890_policy","w890_management",
                "password_core","password_crypto","admin_visit",*extra_objects)
    for name in production:
        matches=list((integration/"aggregate_build").glob("*_"+name+".obj"))
        require(len(matches)==1,"Nonunique production object: "+name)
        objects.append(matches[0])
    dll=target/"offline-selection-tests.dll"
    run([zig,"lld-link","/dll","/noentry","/nodefaultlib","/timestamp:0","/out:"+str(dll),*objects])
    return {"source":"host-provided authenticated visit, browser callsite/tree, keyboard, console and variable service",
            "production_objects_from_firmware_link":list(production),
            "events":[json.loads(run([sys.executable,"-B",__file__,str(dll),case])) for case in CASES]}


if __name__=="__main__":
    print(json.dumps(execute_case(Path(sys.argv[1]),sys.argv[2])))

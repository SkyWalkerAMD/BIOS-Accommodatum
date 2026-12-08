"""Replay the independent credential engine from the A5709 0603 CAP in Unicorn.

No firmware entry point, native console, hardware or host variable store is used.
The browser-lifetime and EFI callbacks exist only in the emulator.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path
from uuid import UUID

HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
sys.path[:0] = [str(BOARD / "inputs-0603/pei"), str(BOARD / "history-0603")]
from stock_pei import stock, volumes, volume_files
from inspect_image import firmware_ids

GUID = UUID("7aa1505b-ef11-4c41-9002-427f826903e6").bytes_le
NAME = ("AiTweakerPasswordW890V1" + "\0").encode("utf-16le")
MEM = 0x60000000
CALLBACKS = MEM + 0x10000
STOP = CALLBACKS + 0xff0
STACK = MEM + 0xef08
PTR = "<Q"
OK, DENIED, BAD, CREDENTIAL_ERROR, ABSENT, STORAGE = 0, 1, 2, 5, 6, 8
EFI_ERROR = 1 << 63


def require(condition, message):
    if not condition:
        raise ValueError(message)


def extract(path, report):
    raw = path.read_bytes()
    require(stock.sha(raw) == report["capsule_sha256"] and len(raw) == stock.CAP_LENGTH, "Wrong CAP")
    require([(x["project"], x["version"]) for x in firmware_ids(raw)] == [("A5709","0603")], "Wrong board")
    outer = 0x1841090
    data = stock.expand(raw[outer:outer + stock.u24(raw, outer)])
    volume, = (entry for entry in volumes(data) if entry[0] == 16)
    ffs, = (at for at, file, _ in volume_files(data, *volume) if file[:16] == stock.TSE_GUID.bytes_le)
    return stock.driver(data, ffs, stock.TSE_GUID, report["module_sha256"])


class Replay:
    def __init__(self, pe_bytes, symbols, record=None):
        import pefile
        from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_PROT_READ, UC_PROT_WRITE, UC_PROT_EXEC
        from unicorn.x86_const import (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9,
                                       UC_X86_REG_RAX, UC_X86_REG_RIP, UC_X86_REG_RSP)
        self.cpu = Uc(UC_ARCH_X86, UC_MODE_64)
        self.args = (UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9)
        self.rax, self.rip, self.rsp = UC_X86_REG_RAX, UC_X86_REG_RIP, UC_X86_REG_RSP
        self.symbols = symbols
        self.record, self.denied, self.bad_readback = record, False, False
        self.read_error = False
        self.clock, self.entropy_call = 500, 0
        self.events, self.methods = [], {}
        pe = pefile.PE(data=pe_bytes, fast_load=True)
        mapped = []
        for section in pe.sections:
            if section.Name.rstrip(b"\0") not in (b".lk0", b".lk1", b".lk2"):
                continue
            base = section.VirtualAddress
            size = (max(section.Misc_VirtualSize, section.SizeOfRawData) + 4095) & ~4095
            flags = UC_PROT_READ
            if section.Characteristics & 0x80000000:
                flags |= UC_PROT_WRITE
            if section.Characteristics & 0x20000000:
                flags |= UC_PROT_EXEC
            self.cpu.mem_map(base, size, flags)
            self.cpu.mem_write(base, section.get_data())
            mapped.append((base, base + size))
        require(all(any(lo <= loc < hi for lo, hi in mapped) for loc in symbols.values()),
                "A replay symbol is outside the AMITSE extension")
        self.cpu.mem_map(MEM, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
        self.cpu.mem_map(CALLBACKS, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        self.cpu.mem_write(CALLBACKS, b"\xc3" * 0x1000)
        self.cpu.hook_add(UC_HOOK_CODE, self.service, begin=CALLBACKS, end=CALLBACKS+0xe00)
        self.kdf_hook = None

    def putq(self, at, value):
        self.cpu.mem_write(at, struct.pack(PTR, value))

    def getq(self, at):
        return struct.unpack(PTR, self.cpu.mem_read(at, 8))[0]

    def fixed_inputs(self):
        return [hashlib.sha256(("A5709 isolated opt-in test " + s).encode()).hexdigest()[:16].encode()
                for s in ("A","B","other")]

    def callback(self, fn):
        address = CALLBACKS + 16 * len(self.methods)
        self.methods[address] = fn
        return address

    def argument(self, i):
        if i < 4:
            return self.cpu.reg_read(self.args[i])
        return self.getq(self.cpu.reg_read(self.rsp) + 40 + (i-4)*8)

    def service(self, cpu, at, size, _):
        result = self.methods[at]()
        cpu.reg_write(self.rax, result)

    def call(self, name, *args, limit=5_000_000):
        self.cpu.reg_write(self.rsp, STACK)
        self.putq(STACK, STOP)
        for i, value in enumerate(args):
            if i < 4:
                self.cpu.reg_write(self.args[i], value)
            else:
                self.putq(STACK + 40 + (i-4)*8, value)
        self.cpu.emu_start(self.symbols[name], STOP, timeout=20_000_000, count=limit)
        require(self.cpu.reg_read(self.rip) == STOP, "Execution did not finish in " + name)
        return self.cpu.reg_read(self.rax)

    def get_variable(self):
        name, guid, attrs, size, out = (self.argument(i) for i in range(5))
        require(self.cpu.mem_read(name,len(NAME)) == NAME and self.cpu.mem_read(guid,16) == GUID
                and self.getq(size) == 128, "Unexpected GetVariable")
        if self.read_error:
            self.events.append("read error")
            return EFI_ERROR | 7
        if self.record is None:
            self.events.append("read absent")
            return EFI_ERROR | 14
        self.cpu.mem_write(attrs, struct.pack("<I",3))
        self.putq(size,128)
        data = self.record
        if self.bad_readback and self.events and self.events[-1] == "write":
            data = data[:-1] + bytes([data[-1]^1])
        self.cpu.mem_write(out,data)
        self.events.append("read 128")
        return 0

    def set_variable(self):
        name, guid, attrs, size, src = (self.argument(i) for i in range(5))
        require(self.cpu.mem_read(name,len(NAME)) == NAME and self.cpu.mem_read(guid,16) == GUID
                and attrs == 3 and size == 128, "Unexpected SetVariable")
        self.events.append("write refused" if self.denied else "write")
        if self.denied:
            return EFI_ERROR | 8
        self.record = bytes(self.cpu.mem_read(src,size))
        return 0

    def entropy(self):
        out, n = self.argument(1), self.argument(2)
        require(n == 32, "Unexpected salt size")
        self.entropy_call += 1
        self.cpu.mem_write(out,hashlib.sha256(f"A5709 salt fixture {self.entropy_call}".encode()).digest())
        return 0

    def now(self):
        self.clock += 1
        self.putq(self.argument(1), self.clock)
        return 0

    def accelerate_kdf(self, cpu, at, size, _):
        pw, length, salt, size_salt, iterations, out = (self.argument(i) for i in range(6))
        require(8 <= length <= 128 and size_salt == 32 and iterations == 600000, "Unexpected record KDF")
        digest = hashlib.pbkdf2_hmac("sha256", bytes(cpu.mem_read(pw,length)),
                                     bytes(cpu.mem_read(salt,size_salt)), iterations)
        cpu.mem_write(out,digest)
        rsp = cpu.reg_read(self.rsp)
        cpu.reg_write(self.rax,0)
        cpu.reg_write(self.rip,self.getq(rsp))
        cpu.reg_write(self.rsp,rsp+8)

    def configure(self):
        from unicorn import UC_HOOK_CODE
        self.cpu.mem_write(MEM,b"passwordsalt")
        require(self.call("ap_pbkdf2_sha256",MEM,8,MEM+8,4,2,MEM+32)==0 and
                bytes(self.cpu.mem_read(MEM+32,32))==hashlib.pbkdf2_hmac("sha256",b"password",b"salt",2),
                "CAP PBKDF2-HMAC-SHA256 known answer failed")
        kdf = self.symbols["ap_pbkdf2_sha256"]
        self.kdf_hook = self.cpu.hook_add(UC_HOOK_CODE,self.accelerate_kdf,begin=kdf,end=kdf)
        # The platform owner is the one actually linked in this image. No Administrator
        # or role is supplied. Later calls enter the isolated credential core directly.
        require(self.call("w890_0603_platform_owner")==0, "Review unexpected native owner separately")
        env, host, self.token_ptr = MEM+0x100, MEM+0x200, MEM+0x400
        self.cpu.mem_write(env,struct.pack("<5Q",0,self.symbols["w890_read_record"],self.symbols["w890_persist_record"],
                                           self.callback(self.entropy),self.callback(self.now)))
        browser_life = self.callback(lambda: 1)
        no_interaction = self.callback(lambda: 0)
        self.cpu.mem_write(host,struct.pack("<II7Q",1,64,browser_life,browser_life,browser_life,browser_life,
                                            browser_life,no_interaction,no_interaction))
        self.putq(self.symbols["w890_system_table"], MEM+0x900)
        self.putq(self.symbols["original_get"], self.callback(self.get_variable))
        self.putq(self.symbols["original_set"], self.callback(self.set_variable))
        self.cpu.mem_write(MEM+0x300, bytes.fromhex(stock.SETUP_SHA+stock.TSE_SHA))
        self.core = self.symbols["w890_password_core"]
        self.provider = self.symbols["w890_provider"]
        return self.call("w890_provider_initialize",env,host,MEM+0x300,MEM+0x320)

    def begin(self):
        require(self.call("w890_provider_begin",self.provider,self.token_ptr)==0, "Begin browser visit failed")
        self.token = self.getq(self.token_ptr)
        require(self.token != 0, "Missing visit token")

    def reopen(self):
        old = self.token
        require(self.call("w890_provider_end",self.provider,old)==0, "End browser visit failed")
        self.begin()
        require(self.token != old, "Old core visit was reused")

    def action(self, qid, *aliases):
        inputs = dict(zip(("A","B","other"),self.fixed_inputs()))
        args = []
        for i, name in enumerate(aliases):
            value = inputs.get(name,b"")
            addr = MEM+0x500+i*128
            self.cpu.mem_write(addr,value)
            args.extend((addr if value else 0,len(value)))
        return self.call("w890_management_action",self.core,self.token,qid,*args)

    def enters(self):
        return bool(self.call("ap_can_enter",self.core))


def replay(pe, symbols, legacy_digest=None):
    observations = []
    def check(value, label):
        require(value,label)
        observations.append(label)

    run = Replay(pe,symbols)
    check(run.configure()==ABSENT,"EFI_NOT_FOUND leaves the independent credential unset")
    run.begin()
    check(run.enters() and run.events==["read absent"],"default entry without a write")
    run.events.clear()
    check(run.action(0xffd0,None,"A","other")==BAD and not run.events and run.enters(),"enrollment mismatch keeps empty store")
    check(run.action(0xffd0,None,"A","A")==OK and run.events==["read absent","write","read 128"],
          "enrollment takes one write and full readback")
    a=run.record
    run.reopen()
    check(not run.enters() and run.action(0xffd2,"A",None,None)==OK and run.enters(),"fresh visit accepts A")
    run.events.clear()
    check(run.action(0xffd0,"other","B","B")==DENIED and run.record==a and not run.events,"wrong current credential retains A")
    run.clock+=6000
    check(run.action(0xffd0,"A","B","other")==BAD and run.record==a and not run.events,"mismatched B retains A")
    run.denied=True
    check(run.action(0xffd0,"A","B","B")==STORAGE and run.record==a and
          run.events==["read 128","write refused","read 128"],"explicit write refusal leaves A byte-identical")
    run.denied=False
    run.events.clear()
    check(run.action(0xffd0,"A","B","B")==OK and run.record!=a and run.events==["read 128","write","read 128"],
          "change writes B exactly once and reads back all 128 bytes")
    run.reopen()
    check(not run.enters() and run.action(0xffd2,"A",None,None)==DENIED,"new visit rejects A")
    run.clock+=6000
    check(run.action(0xffd2,"B",None,None)==OK and run.enters(),"new visit accepts B")
    cold = Replay(pe,symbols,run.record)
    check(cold.configure()==OK,"fresh AMITSE emulator loads the persisted record")
    cold.begin()
    check(not cold.enters() and cold.action(0xffd2,"A",None,None)==DENIED,"fresh instance rejects A")
    cold.clock+=6000
    check(cold.action(0xffd2,"B",None,None)==OK and cold.enters(),"fresh instance accepts B")
    cold.events.clear()
    check(cold.action(0xffd1,"B",None,None)==OK and cold.events==["read 128","write","read 128"],"clear requires B and verified persistence")
    cleared = Replay(pe,symbols,cold.record)
    require(cleared.configure()==OK,"Cleared startup")
    cleared.begin()
    check(cleared.enters() and cleared.events==["read 128"],"cleared record remains password-free in a fresh instance")
    salt=bytes(range(27,59))
    header=struct.pack("<8sHHIIIQ",b"AITWKP01",1,128,1,1,600000,1)
    old=header+salt+hashlib.pbkdf2_hmac("sha256",run.fixed_inputs()[0],salt,600000)
    old+=hashlib.sha256(old).digest()
    if legacy_digest:
        check(stock.sha(old)==legacy_digest,"legacy fixture equals the previous firmware issuer output")
    upgraded=Replay(pe,symbols,old)
    require(upgraded.configure()==OK,"Upgrade initialization")
    upgraded.begin()
    check(not upgraded.enters() and upgraded.action(0xffd2,"A",None,None)==OK and upgraded.record==old and
          upgraded.events==["read 128"],"existing V1 accepts A with zero migration writes")
    upgraded.bad_readback=True
    check(upgraded.action(0xffd0,"A","B","B")==STORAGE and not upgraded.enters(),
          "mismatch in readback byte 128 withholds success")
    for damaged, io_error, label in ((bytes(128),False,"present corrupt record"),
                                     (old,True,"EFI variable read error")):
        fault=Replay(pe,symbols,damaged)
        fault.read_error=io_error
        check(fault.configure()==CREDENTIAL_ERROR and
              fault.call("w890_provider_begin",fault.provider,fault.token_ptr)!=0 and
              not fault.enters() and fault.record==damaged and len(fault.events)==1,
              label+" does not grant default access")
    return observations


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capsule",type=Path,nargs="?",default=HERE/"offline-review/A5709-0603-OPT-IN-OFFLINE-REVIEW.CAP")
    parser.add_argument("--report",type=Path,help="matching build report with opt_in_from_capsule.symbol_rvas")
    parser.add_argument("--packages",type=Path,help="local Python directory containing Unicorn and pefile")
    args=parser.parse_args()
    project=next((p for p in (HERE,*HERE.parents) if (p/"local/BIOS-build-inputs").is_dir()),None)
    if args.packages:
        sys.path.insert(0,str(args.packages))
    elif project:
        sys.path.insert(0,str(project.parent/"octool/build/firmware-tools/python"))
    report=json.loads((args.report or args.capsule.with_name("validation.json")).read_bytes())
    module=extract(args.capsule,report)
    symbols=report["opt_in_from_capsule"]["symbol_rvas"]
    events=replay(module,symbols,report["ovmf"].get("legacy_fixture_sha256"))
    print(json.dumps({"board":"A5709","version":"0603","capsule_sha256":report["capsule_sha256"],
                      "module_sha256":stock.sha(module),"native_platform_owner":None,
                      "scope":"Extracted credential, provider and persistence code in Unicorn. Browser lifetime, EFI variable services, clock and entropy supplied by the harness. The extracted KDF performs a known-answer test; hashlib executes the 600000-iteration calls. No native menu or Administrator login executes.",
                      "checks":events},indent=2))


if __name__=="__main__":
    main()

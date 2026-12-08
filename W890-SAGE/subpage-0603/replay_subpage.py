"""Execute the stock REF3, page history, and a separately published A5710 ACTION using original PE code."""
import argparse
import json
from pathlib import Path
import struct
import sys
from uuid import UUID

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from unicorn import UC_HOOK_CODE

from build_subpage import ACTION, BOARD, CHILD, DB, DEFAULT_INPUT, DRIVER, EFI, FFS, FORM, HII_STRING, LINK, PE, PROBE, SPF, artifacts
from build_review import CONTAINER, FV_BYTES, OUTER, guid_file, inventory
from native.verify_native import expand_guided, u16, u24, u32
from verify_baseline import digest, require, stock_cap
from verify_menu import directory, language_table
sys.path.insert(0, str(BOARD/"security-action"))
from check_counter import AMITSE, SETUP, CounterReplay, factory_owner
from check_factory_session import CONFIG_ACCESS, CREDENTIAL, DEVICE_PATH, FORMSET, NOT_FOUND, PACKAGE_LIST, VAR_NAME, hii_resource
from check_security_dispatch import map_pe

NVFILE = UUID("668706b2-bcfc-4ad4-a185-75e79f3fe169")
NVFORM = UUID("5e39cf2e-6712-45ab-84c4-35d3c6a3686d")
LOADED_IMAGE = UUID("5b1b31a1-9562-11d2-8e3f-00a0c969723b")
NV_BASE, CHILD_BASE = 0x8000000, 0x8100000


def parts(blob):
    offset = 20
    while offset < len(blob):
        size = u24(blob, offset)
        require(4 <= size <= len(blob)-offset, "Invalid HII package extent")
        yield offset, blob[offset:offset+size]
        offset += size


def components(stock, output):
    cap = stock_cap(stock)
    _, outer = guid_file(inventory(cap[OUTER:OUTER+FV_BYTES]),CONTAINER)
    _, nvfile = guid_file(inventory(expand_guided(outer[24:])[16:]),NVFILE)
    pos = 24
    while pos < len(nvfile) and nvfile[pos+3] != 0x10:
        pos += (u24(nvfile,pos)+3)&~3
    nv = nvfile[pos+4:pos+u24(nvfile,pos)]
    require(digest(nv) == "aa01c02c47bb8cca3d32698545e8ec320f8cdc46573424b8c2bf578066e8320d",
            "Wrong NVMe form publisher")
    ffs = (output/FFS).read_bytes()
    require(ffs[:16] == DRIVER.bytes_le and ffs[18] == 7 and u24(ffs,20) == len(ffs) and
            (sum(ffs[:24])-ffs[17]-ffs[23])%256 == 0, "Child DXE FFS header")
    dep = ffs[24:24+u24(ffs,24)]
    require(dep[3:] == b"\x13\x02"+DB.bytes_le+b"\x02"+HII_STRING.bytes_le+b"\x03\x08","DXE HII dependencies")
    at = 24+((len(dep)+3)&~3)
    require(ffs[at+3] == 0x10 and at+u24(ffs,at)==len(ffs),"Child PE32 section")
    driver = ffs[at+4:]
    require(driver == (output/EFI).read_bytes() and pefile.PE(data=driver).OPTIONAL_HEADER.Subsystem == 11,
            "Child FFS differs from the released EFI boot service driver")
    return nv, driver


class Navigation(CounterReplay):
    def __init__(self, setup, browser, spf, image=None):
        super().__init__(setup,browser,menu_image=image)
        self.spf = spf
        self.records = {}
        self.text_updates = {}
        self.storage = None
        self.subscriptions = []
        self.events = {}
        self.package_images = {self.package_address:"Setup"}
        self.trace = []
        self.bind(self.boot+0x118,self.open_protocol)
        self.bind(self.boot+0x58,self.set_timer)
        self.bind(self.boot+0x68,self.signal)
        self.bind(self.db+0x18,self.list_packages)
        self.bind(self.db+0x28,self.subscribe)
        self.publish(*factory_owner(setup)[:2])

    def list_packages(self,this,kind,guid,size):
        require(this==self.db and kind&255==2 and guid==0,"Unexpected package list filter")
        return self.sized(b"".join(struct.pack("<Q",h) for h in self.packages),size,self.stack_arg(4))

    def subscribe(self,this,kind,guid,callback):
        require(this==self.db and kind&255==2 and not guid and self.stack_arg(4) in (1,8),"Unexpected package notification")
        self.subscriptions.append(callback)
        self.put(self.stack_arg(5),self.alloc(8))
        return 0

    def event(self,kind,tpl,callback,ctx):
        result=super().event(kind,tpl,callback,ctx)
        self.events[self.get(self.stack_arg(4))]=(callback,ctx)
        return result

    def signal(self,event,*_):
        require(event in self.events,"Unknown event")
        self.pending_event=event
        return 0

    def set_timer(self,event,kind,interval,_):
        require(event in self.events and kind&0xffffffff == 1 and interval==100000,"Unexpected timer setup")
        return 0

    def get_variable(self,name,guid,attrs,size):
        if self.wide(name)!=VAR_NAME:
            return super().get_variable(name,guid,attrs,size)
        require(self.guid(guid)==CREDENTIAL,"Unexpected credential namespace")
        self.variable_reads.append(VAR_NAME)
        if self.storage is None:
            return NOT_FOUND
        if isinstance(self.storage,int):
            return self.storage
        self.uc.mem_write(attrs,struct.pack("<I",3))
        return self.sized(self.storage,size,self.stack_arg(4))

    def open_protocol(self, image, protocol, out, agent):
        require(image == agent and self.stack_arg(5) == 2,"Unexpected OpenProtocol request")
        return self.handle_protocol(image,protocol,out,0)

    def install(self, out, first, path, second):
        if self.guid(path+4) == FORMSET:
            return super().install(out,first,path,second)
        require(self.get(out) == 0 and self.guid(first) == DEVICE_PATH and self.guid(second) == CONFIG_ACCESS
                and self.stack_arg(5) == 0, "Unexpected HII owner installation")
        handle = self.alloc(16)
        self.put(out,handle)
        self.protocols[handle,DEVICE_PATH] = path
        self.protocols[handle,CONFIG_ACCESS] = self.stack_arg(4)
        self.trace.append(("install",self.get(self.reg("RSP"))))
        return 0

    def new_package(self, this, pkg, driver, out):
        if pkg == self.package_address:
            super().new_package(this,pkg,driver,out)
        else:
            require(this == self.db and pkg in self.package_images and (driver,CONFIG_ACCESS) in self.protocols,
                    "Package publication outside its loaded image or ConfigAccess installation")
            handle = self.alloc(16)
            self.packages[handle] = driver
            self.put(out,handle)
            self.trace.append(("publish",self.get(self.reg("RSP"))))
        handle = self.get(out)
        data = bytes(self.uc.mem_read(pkg,u32(bytes(self.uc.mem_read(pkg,20)),16)))
        forms_at, forms = next((p, f) for p,f in parts(data) if f[3] == 2)
        require(forms[4] == 0x0e,"First IFR opcode is not FORM_SET")
        self.records[UUID(bytes_le=forms[6:22])] = (handle,driver,pkg+forms_at,data,self.package_images[pkg])
        return 0

    def publish_nvme(self, image):
        map_pe(self.uc,image,NV_BASE)
        image_handle, loaded, volume = (self.alloc(n) for n in (8,128,8))
        end, path = self.alloc(4), self.alloc(24)
        self.uc.mem_write(end,bytes.fromhex("7fff0400"))
        self.uc.mem_write(path,bytes.fromhex("04061400")+NVFILE.bytes_le+bytes.fromhex("7fff0400"))
        address = NV_BASE + hii_resource(image)[0]
        self.package_images[address] = str(NVFILE)
        self.protocols[image_handle,LOADED_IMAGE] = loaded
        self.protocols[volume,DEVICE_PATH] = end
        self.protocols[image_handle,PACKAGE_LIST] = address
        self.put(loaded+0x18,volume)
        self.put(loaded+0x20,path)
        self.call(NV_BASE+0x10e4,image_handle,self.sys)
        require(self.call(NV_BASE+0x6538) == 0 and NVFORM in self.records,"NVMe driver did not publish the page")

    def publish_child(self, image):
        binary = pefile.PE(data=image)
        marker = image.find(DRIVER.bytes_le)
        require(marker >= 0 and image.find(DRIVER.bytes_le,marker+1) < 0,"Child package list identity")
        self.package_images[CHILD_BASE+binary.get_rva_from_offset(marker)] = str(DRIVER)
        map_pe(self.uc,image,CHILD_BASE)
        require(self.call(CHILD_BASE+binary.OPTIONAL_HEADER.AddressOfEntryPoint,self.alloc(16),self.sys)==0
                and CHILD in self.records,"DXE entry did not publish its own package")
        owner = self.records[CHILD][1]
        self.access = self.protocols[owner,CONFIG_ACCESS]
        self.callback = self.get(self.access+16)
        rva = self.callback-CHILD_BASE
        decoder = Cs(CS_ARCH_X86,CS_MODE_64)
        decoder.detail = True
        writes = [ins for ins in decoder.disasm(binary.get_data(rva,384),rva)
                  if ins.mnemonic == "inc" and ins.operands[0].mem.base == X86_REG_RIP]
        require(len(writes)==1, "Expected one firmware counter increment")
        inc, = writes
        self.counter = CHILD_BASE+inc.address+inc.size+inc.operands[0].mem.disp
        self.phases, self.returns = [], []
        self.action_pending = False
        def on_callback(*_):
            if self.reg("R8") & 0xffff == ACTION:
                require(self.reg("RCX")==self.access,"Incorrect child ACTION owner")
                if self.reg("RDX") < 2:
                    require(self.reg("R9")&255 == 10,"Wrong ACTION type")
                self.phases.append(self.reg("RDX"))
                self.action_pending = True
        self.uc.hook_add(UC_HOOK_CODE,on_callback,begin=self.callback,end=self.callback)
        def on_return(*_):
            if self.action_pending:
                self.returns.append({"phase":self.phases[-1],"status":hex(self.reg("RAX")),
                                     "count":self.dword(self.counter)})
                self.action_pending=False
        self.bp.instruction(0x3eb39,"ff5010")
        self.uc.hook_add(UC_HOOK_CODE,on_return,begin=AMITSE+0x3eb3c,end=AMITSE+0x3eb3c)

    def load_pages(self):
        spf = self.spf
        self.mount_directory(spf)
        owners = u32(spf,0x40)
        self.put(AMITSE+self.bp.relative(0x44698,"4c8b1d"),self.directory+owners)
        self.put(AMITSE+self.bp.relative(0x4426c,"488b05"),self.boot)
        _, self.pages = directory(spf)
        self.views = self.alloc(8*len(self.pages))
        self.app = self.alloc(0x100)
        self.put(self.app+0x30,self.views)
        self.uc.mem_write(self.app+0x2c,struct.pack("<I",len(self.pages)))
        self.put(AMITSE+self.bp.relative(0x22d58,"488b0d"),self.app)
        table = self.get(AMITSE+self.bp.relative(0x240cf,"488b0d"))
        self.main_slot, = [i for i in range(6) if self.dword(table+24*i)==0]
        for index,(owner,form,page,rows) in enumerate(self.pages):
            p = owners+u32(spf,owners+4+4*owner)
            formset = UUID(bytes_le=spf[p:p+16])
            if formset not in self.records:
                continue
            hii,_,forms,_,_ = self.records[formset]
            self.put(self.directory+page,hii)
            view, frames, empty = self.alloc(0xa0),self.alloc(48),self.alloc(0xa0)
            self.put(self.views+8*index,view)
            self.uc.mem_write(view+0x20,bytes(self.uc.mem_read(self.directory+page,28)))
            self.put(view+0x50,frames)
            for j in range(6):
                self.put(frames+8*j,empty)
            for row in rows:
                at,delta = struct.unpack_from("<Qq",spf,row+40)
                self.put(self.directory+row,hii)
                self.put(self.directory+row+40,forms+at)
                self.put(self.directory+row+48,forms+at+delta if delta else 0)
        root, = [i for i,p in enumerate(self.pages) if p[:2]==(1,0x2710)]
        self.uc.mem_write(self.app+0x28,struct.pack("<I",root))
        # Begin at the displayed root. Its first native history record has no predecessor.
        self.call(AMITSE+0x1bf74,0,root)
        self.page_key = self.get(AMITSE+self.bp.relative(0x19f1f,"ff15"))
        require(self.page_key == AMITSE+0x23f08,"Page input table changed")
        self.resolutions = []
        def on_lookup(*_):
            self.resolutions.append({"formset":str(self.guid(self.reg("RCX"))),"form":hex(self.reg("RDX")&0xffff)})
        self.uc.hook_add(UC_HOOK_CODE,on_lookup,begin=AMITSE+0x44660,end=AMITSE+0x44660)

    def dword(self, addr):
        return u32(bytes(self.uc.mem_read(addr,4)),0)

    def selected(self):
        index = self.dword(self.app+0x28)
        _,form,page,_ = self.pages[index]
        hii = self.get(self.directory+page)
        set_id, = [g for g,r in self.records.items() if r[0]==hii]
        return {"index":index,"form":hex(form),"formset":str(set_id),"hii":hex(hii),
                "publisher":self.records[set_id][4]}

    def focus(self, question):
        index = self.dword(self.app+0x28)
        rows = self.pages[index][3]
        slot = self.alloc(8)
        require(self.call(AMITSE+0x34ed4,index,question,slot)==0,"Original browser did not find the selected question")
        ordinal = self.get(slot)
        frame, array = self.alloc(0x100),self.alloc(8*len(rows))
        self.uc.mem_write(frame+0x3c,struct.pack("<IIIQ",len(rows),0,0xffffffff,array))
        for n,row in enumerate(rows):
            obj,_,_,_ = self.factory_control(self.spf,row)
            self.uc.mem_write(obj+32,bytes(self.uc.mem_read(self.directory+row,64)))
            self.put(array+8*n,obj)
        self.obj = self.get(array+8*ordinal)
        require(self.call(AMITSE+0x233a0,frame,ordinal)&255==1 and self.dword(frame+0x44)==ordinal,
                "Native focus failed")
        view = self.get(self.views+8*index)
        self.uc.mem_write(view+0x4c,struct.pack("<I",1))
        self.put(self.get(view+0x50)+8*self.main_slot,frame)
        return rows[ordinal]

    def key(self, scan, char):
        index = self.dword(self.app+0x28)
        event = self.alloc(48)
        self.uc.mem_write(event+8,struct.pack("<4H",1,0,scan,char))
        # Run page, frame, control, resolver, access check, history and page notification.
        return self.call(self.page_key,self.get(self.views+8*index),event)

    def go(self, question):
        row = self.focus(question)
        source = self.selected()
        lookup = len(self.resolutions)
        require(self.key(0,13)==0,"Factory page did not handle Enter")
        return {"source":source,"question":hex(question),"source_spf_destination":u16(self.spf,row+24),
                "browser_guid_lookups":self.resolutions[lookup:],"selected":self.selected()}

    def languages(self,this,hii,out,size):
        require(this==self.string and hii in self.packages,"Unknown HII string owner")
        package, = [record[3] for record in self.records.values() if record[0]==hii]
        tags = [p[46:p.index(0,46)] for _,p in parts(package) if p[3]==4]
        return self.sized(b";".join(tags)+b"\0",size,out)

    def get_string(self,this,lang,hii,token):
        token &= 0xffff
        language = bytes(self.uc.mem_read(lang,12)).split(b"\0")[0].decode()
        for handle,_,_,package,_ in self.records.values():
            if hii==handle:
                table = dict(language_table(p) for _,p in parts(package) if p[3]==4)
                if language not in table or token>=len(table[language]) or table[language][token] is None:
                    return NOT_FOUND
                text=self.text_updates.get((hii,language,token),table[language][token])
                return self.sized((text+"\0").encode("utf-16-le"),self.stack_arg(5),self.stack_arg(4))
        return super().get_string(this,lang,hii,token)

    def set_string(self,this,hii,token,language):
        require(this==self.string and hii in self.packages,"SetString owner")
        lang=bytes(self.uc.mem_read(language,12)).split(b"\0")[0].decode()
        self.text_updates[hii,lang,token&0xffff]=self.wide(self.stack_arg(4))
        return 0


def run(stock,out,probe_dir=None):
    setup,spf,browser=artifacts(stock)
    extracted_browser = out/"A5710-0603-AMITSE.pe"
    if extracted_browser.is_file():
        original_browser = browser
        browser = extracted_browser.read_bytes()
        require(browser == original_browser,"Extracted AMITSE differs from pinned A5710 0603")
    nv,driver=components(stock,out)
    m=Navigation(setup,browser,spf)
    m.publish_nvme(nv)
    m.load_pages()
    require(m.go(4)["selected"]["form"]=="0x2714","Factory path to Advanced")
    nvme=m.go(0x056b)
    require(nvme["source_spf_destination"]==0 and nvme["selected"]["index"]==80 and
            nvme["selected"]["formset"]==str(NVFORM) and nvme["selected"]["form"]=="0x1" and
            nvme["browser_guid_lookups"]==[{"formset":str(NVFORM),"form":"0x1"}],"Incorrect resolved REF3")
    require(m.key(0x17,0)==0 and m.selected()==nvme["source"],"NVMe Esc did not return to source")
    nvme["escape_return"]=m.selected()
    # Omit only the target publisher. The very same IFR, Enter and resolver still run.
    missing=Navigation(setup,browser,spf)
    missing.load_pages()
    missing.go(4)
    absent=missing.go(0x056b)
    require(absent["selected"]==absent["source"] and absent["browser_guid_lookups"][0]==nvme["browser_guid_lookups"][0],
            "Missing target publisher did not keep the original page")

    built_spf=(out/SPF).read_bytes()
    child=Navigation(setup,browser,built_spf,(out/PE).read_bytes())
    # Execute the count-only diagnostic separately from the policy-linked FFS in the review CAP.
    probe=(probe_dir or out)/PROBE
    child.publish_child(probe.read_bytes())
    child.load_pages()
    require(child.go(2)["selected"]["form"]=="0x2712","Factory root to Main")
    require(child.go(0x12)["selected"]["form"]=="0x271d","Factory Main to Security")
    link=child.go(LINK)
    require(link["source_spf_destination"]==0 and link["selected"]["formset"]==str(CHILD) and
            link["selected"]["form"]==hex(FORM),"Child REF3 did not resolve")
    row=child.focus(ACTION)
    ifr=bytes(child.uc.mem_read(child.get(child.obj+72),15))
    rec=child.records[CHILD]
    tables=dict(language_table(p) for _,p in parts(rec[3]) if p[3]==4)
    child.prepare_drawing(ifr,tables["zh-chs"][u16(ifr,2)])
    child.draw()
    counts=[child.dword(child.counter)]
    child.phases.clear()
    child.returns.clear()
    require(child.key(0,13)==0,"Child action selection failed")
    phases=list(child.phases)
    counts.append(child.dword(child.counter))
    for _ in range(2):
        child.draw()
        counts.append(child.dword(child.counter))
    require(phases==child.phases==[0,1] and counts==[0,1,1,1] and
            child.returns==[{"phase":0,"status":"0x0","count":1},{"phase":1,"status":"0x0","count":1}],
            "CHANGING, CHANGED or redraw counter")
    native_probe_returns=list(child.returns)
    require(child.key(0x17,0)==0 and child.selected()==link["source"],"Child Esc did not return to Security")
    actual=Navigation(setup,browser,built_spf,(out/PE).read_bytes())
    actual.publish_child(driver)
    actual.load_pages()
    actual.go(2)
    actual.go(0x12)
    actual_link=actual.go(LINK)
    actual.focus(ACTION)
    actual.returns.clear()
    # These addresses are from the deterministic link map for the production DXE.
    # Observe the page argument and the actual test of the role-provider pointer.
    binary = pefile.PE(data=driver)
    require(binary.get_data(0x499c,10)==bytes.fromhex("488b91280100004885d2"),"Role query code differs")
    policy_calls = []
    def observe_policy(_, address, *args):
        if address == CHILD_BASE+0x49a3:
            policy_calls.append({"function":"administrator", "provider_installed":bool(actual.reg("RDX"))})
            return
        page = actual.reg("RDX")
        require(actual.get(page)==actual.records[CHILD][0] and actual.guid(actual.get(page+8))==CHILD and
                int.from_bytes(actual.uc.mem_read(page+16,2),"little")==FORM,"Policy did not receive its own published page")
        if address == CHILD_BASE+0x48d0:
            require(actual.reg("R8")==0 and actual.reg("R9")&0xffff==ACTION,"Policy did not receive the selected ACTION")
        policy_calls.append({"function":"w890_enter_page" if address==CHILD_BASE+0x4650 else "w890_security_action",
                             "form":hex(FORM),"hii":hex(actual.get(page))})
    for rva in (0x4650,0x48d0,0x49a3):
        actual.uc.hook_add(UC_HOOK_CODE,observe_policy,begin=CHILD_BASE+rva,end=CHILD_BASE+rva)
    start=actual.dword(actual.counter)
    actual.key(0,13)
    release_returns=list(actual.returns)
    require(start==0 and actual.dword(actual.counter)==1 and release_returns and
            release_returns[0]=={"phase":0,"status":"0x800000000000000f","count":1} and
            "unexpected_write" not in actual.requests,"Unknown role did not preserve the credential")
    require([item["function"] for item in policy_calls]==["w890_enter_page","w890_security_action","administrator"] and
            policy_calls[-1]["provider_installed"] is False,"Unexpected native selection or role provider")
    return {"board":"A5710","version":"0603","stock_cap":digest(stock_cap(stock)),
            "stock_nvme":nvme,"stock_nvme_publisher_pe_sha256":digest(nv),"without_nvme_publication":absent,
            "subpage":link,"child_escape_return":child.selected(),"child_action":hex(u16(built_spf,row+12)),
            "child_config_access_callback_rva":hex(child.callback-CHILD_BASE),
            "child_phases":["CHANGING","CHANGED"],"counts_initial_enter_draw_draw":counts,
            "counter_probe_sha256":digest(probe.read_bytes()),"counter_probe_phase_returns":native_probe_returns,
            "policy_driver_sha256":digest(driver),"policy_driver_selected":actual_link["selected"],
            "policy_driver_callback_rva":hex(actual.callback-CHILD_BASE),
            "policy_driver_phase_returns_without_login_provider":release_returns,
            "policy_driver_observed_calls":policy_calls,
            "policy_driver_credential_writes":0,
            "enter_publisher":"DXE PE entry installs ConfigAccess and publishes its HII on the same handle",
            "host_target_page_assignments":0,"host_handler_registrations":0,
            "fixture":"EFI services and live published package to SPF relocations, page/frame allocations, root history, input and glyphs",
            "physical_machine":False,"flashback_candidate":False}


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--stock",type=Path,default=DEFAULT_INPUT)
    p.add_argument("--out",type=Path,required=True)
    p.add_argument("--report",type=Path,required=True)
    p.add_argument("--probe-dir",type=Path,help="Separate directory of the count-only diagnostic EFI")
    a=p.parse_args()
    result=run(a.stock,a.out,a.probe_dir)
    a.report.write_bytes((json.dumps(result,ensure_ascii=False,indent=2)+"\n").encode())
    print("NVMe and child REF3, both Esc returns and native one-action counter verified")

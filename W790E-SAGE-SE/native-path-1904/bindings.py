"""Read normal menu, password and F10 bindings from the complete reviewed image."""
import argparse
import json
from pathlib import Path
import struct
import sys
import uuid


class Image:
    def __init__(self, fw, data):
        self.fw, self.data = fw, data
        self.base = fw.u64(data, fw.u32(data, 60)+48)
        self.checks = []

    def read(self, rva, size):
        start = self.fw.map_rva(self.data, rva, size)
        return self.data[start:start+size]

    def expect(self, rva, value, name):
        if self.read(rva, len(value)) != value:
            raise ValueError(f'{name} differs at RVA {rva:#x}')
        self.checks.append({'rva':hex(rva), 'check':name})

    def op(self, rva, code, name):
        self.expect(rva, bytes.fromhex(code), name)

    def target(self, rva, prefix, name):
        opcode = bytes.fromhex(prefix)
        data = self.read(rva, len(opcode)+4)
        if not data.startswith(opcode):
            raise ValueError(f'{name} instruction differs at {rva:#x}')
        return rva + len(data) + struct.unpack_from('<i', data, len(opcode))[0]

    def link(self, rva, opcode, dest, name):
        if self.target(rva, opcode, name) != dest:
            raise ValueError(f'{name} destination differs at {rva:#x}')
        self.checks.append({'rva':hex(rva), 'check':name, 'target_rva':hex(dest)})

    def guid(self, rva, prefix, guid, name):
        self.expect(self.target(rva,prefix,name), uuid.UUID(guid).bytes_le, name)

    def pointer(self, rva, dest, name):
        self.expect(rva, struct.pack('<Q', self.base+dest), name)


def bindings(archive, baseline):
    sys.path.insert(0,str(baseline/'native-menu'))
    import firmware as fw
    import verify_menu as prior
    review = fw.read_image(archive)
    modules = fw.modules(review)
    hii, _, _ = prior.native_binding(modules, None)
    setup, browser, provider = (Image(fw,modules[k]) for k in ('Setup','AMITSE','Provider'))

    # Registration from the PE resource, including the driver handle passed to NewPackageList.
    setup.link(0x5ab,'e8',0x136c,'Setup entry calls initializer')
    setup.link(0x13c4,'488d15',0x1078,'protocol notification callback')
    setup.guid(0x13cb,'488d0d','dbc9fd21-fad8-45b0-9e78-27158867cc93','Setup notification GUID')
    setup.link(0x13d2,'e8',0x1d680,'register notification helper')
    setup.op(0x1d6ac,'ff5050','BootServices.CreateEvent')
    setup.op(0x1d6c6,'ff90a8000000','BootServices.RegisterProtocolNotify')
    setup.link(0x11fd,'e8',0xc34,'notified routine calls native HII installer')
    setup.guid(0xcad,'488d0d','ef9fc172-a1b2-4693-b327-6d32fc416042','HII Database')
    setup.guid(0xcd5,'488d15','6a1ee763-d47a-43b4-aabe-ef1de2ab56fc','PE HII Package List')
    setup.guid(0xd9a,'4c8d0d','330d4706-f2a0-4e4f-a369-b66fa8d54385','installed ConfigAccess GUID')
    setup.guid(0xda1,'488d15','09576e91-6d3f-11d2-8e39-00a0c969723b','installed Device Path GUID')
    setup.link(0xd8e,'488d0d',0x2bdd0,'native ConfigAccess vtable')
    setup.link(0xda8,'488d0d',0x2bde8,'address of native owner handle')
    setup.op(0xdaf,'ff9048010000','BootServices.InstallMultipleProtocolInterfaces')
    setup.link(0xdc9,'4c8b05',0x2bde8,'same owner handle supplied to NewPackageList')
    setup.op(0xdd7,'ff10','HiiDatabase.NewPackageList')

    # Provider updates the identified handle. AMITSE resolves its real owner for Callback.
    provider.op(0x7552,'ff5150','HiiDatabase.GetPackageListHandle')
    provider.op(0x7592,'ff9098000000','BootServices.HandleProtocol')
    provider.op(0x75cf,'488d88f8751a00','compare with Setup.Callback')
    provider.op(0x75dc,'4805a47a1a00','compare with Setup.RouteConfig')
    provider.link(0x773c,'e8',0x7ea0,'insert management ACTION opcodes')
    provider.op(0x7773,'ff5110','HiiDatabase.UpdatePackageList')
    for rva, word in zip((0x283c5,0x283d0,0x283da,0x283e4),
                         struct.iter_unpack('<I',uuid.UUID('330d4706-f2a0-4e4f-a369-b66fa8d54385').bytes_le)):
        browser.expect(rva+3,struct.pack('<I',word[0]),'ConfigAccess GUID in browser callback adapter')
    browser.op(0x283eb,'ff5050','browser resolves HII package owner')
    browser.op(0x2840d,'ff9098000000','open ConfigAccess on this handle')
    browser.op(0x28431,'450fb7c6','pass question ID to ConfigAccess')
    browser.op(0x28456,'ff5010','call ConfigAccess.Callback')
    setup.pointer(0x2bde0,0x1a75f8,'installed Setup.Callback')
    setup.op(0x1a7609,'25feff00006683f8e0','classify QIDs 0xffe0 and 0xffe1')
    setup.op(0x1a7643,'49832600','write EFI_BROWSER_ACTION_REQUEST_NONE when output is supplied')
    setup.op(0x1a7657,'a802','require owned browser session')
    setup.op(0x1a765f,'4885ff7474','CHANGING selects credential management')
    setup.op(0x1a766a,'4883ff01480f44d8','CHANGED returns success in owned session')
    setup.op(0x1a76d8,'31d26683fee10f94c2498b4630','clear flag from QID; select Provider.Manage')
    provider.pointer(0xb030,0x1370,'Provider.Manage implementation')
    provider.pointer(0x91a8,0x5350,'platform prompt hook')
    provider.link(0x53b6,'e9',0x6b70,'prompt enters manage_password')
    provider.link(0x6ead,'e8',0x23d0,'authorized clear calls ap_clear_password')
    provider.link(0x6f76,'e8',0x1f50,'authorized set/change calls ap_set_password')
    provider.link(0x2202,'e8',0x22b0,'set/change enters the common commit routine')
    provider.link(0x24f1,'e8',0x22b0,'clear enters the common commit routine')
    provider.op(0x22c5,'ff5610','call the credential environment persistence method')
    provider.pointer(0x9170,0x4870,'credential storage callback')
    provider.op(0x4694,'4d8b4058','capture RuntimeServices.SetVariable')
    provider.link(0x46f0,'4c8905',0xb490,'save SetVariable pointer')
    provider.op(0x490d,'ff5048','read original credential using GetVariable')
    provider.link(0x49d5,'488d0d',0xb050,'write credential name')
    provider.link(0x49dc,'488d15',0xb040,'write credential GUID')
    provider.expect(0xb050,'AiTweakerPassword1904\0'.encode('utf-16le'),'credential name')
    provider.expect(0xb040,uuid.UUID('750e9d9d-f2d8-4e14-9b53-8923a7190461').bytes_le,'credential namespace')
    provider.op(0x49e3,'41b98000000041b803000000','write 128 bytes; NV | BOOTSERVICE_ACCESS')
    provider.link(0x49ef,'ff15',0xb490,'invoke the captured SetVariable')
    provider.op(0x4a8d,'ff5048','read the result using GetVariable')
    provider.link(0x4bb9,'e8',0x2680,'compare readback with candidate bytes')

    # F10 follows a separate save path for ordinary Setup varstores.
    browser.expect(0x6ccb8,struct.pack('<H',0x14),'EFI_SCAN_F10 hotkey record')
    browser.pointer(0x6ccc0,0x330a8,'F10 callback')
    browser.link(0x330b1,'e8',0x1422c,'F10 invokes save/exit helper')
    browser.link(0x14237,'e8',0x1425c,'call scoped save')
    browser.link(0x1425c,'e9',0xa210f,'NATIVE12 save wrapper')
    browser.link(0x1484a,'e8',0x11164,'ordinary native varstore iterator')
    browser.link(0x111c7,'e8',0x1d8d8,'routed varstore branch')
    browser.op(0x1dc08,'ff5010','HII ConfigRouting.RouteConfig')
    browser.op(0x111e8,'ff5058','direct varstore RuntimeServices.SetVariable branch')
    setup.pointer(0x2bdd8,0x1a7aa4,'installed Setup.RouteConfig')
    setup.link(0x152c,'e9',0x2568,'original Setup route body')
    setup.op(0x274d,'ff5020','HII ConfigToBlock branch 1')
    setup.op(0x27c2,'ff5020','HII ConfigToBlock branch 2')
    setup.op(0x27ec,'ff5058','ordinary Setup variable commit')

    # Match the constructor path independently of the QEMU trace.
    browser.guid(0x77f,'488d0d','3fca54f6-e1a2-4b20-be76-926b4b48bfaa','GUID HOB sought by AMITSE')
    browser.op(0x7a3,'be08050000','fallback timer port')
    browser.guid(0x3f990,'488d0d','13a3f0f6-264a-3ef0-f2e0-dec512342f34','EFI PCD protocol')
    browser.guid(0x7f6,'488d0d','914aebe7-4635-459b-aa1c-11e219b03a10','board PCD token space')
    browser.op(0x7f1,'ba0a000000','PCD token 0x0a')
    browser.op(0x7fd,'ff5020','PI PCD.Get64')
    return {'status':'PASS', 'evidence':'static readback of the digest-pinned review image',
            'review_image_sha256':fw.sha(review), 'pe_sha256':fw.MODULE_HASHES,
            'security_form':hii['Security_form_id'], 'ai_tweaker_form':hii['Ai_Tweaker_root'],
            'native_security_passwords':hii['original_Security_PASSWORD_qids'],
            'runtime_actions':hii['new_Security_ACTION_qids'],
            'checks':{n:m.checks for n,m in [('Setup',setup),('AMITSE',browser),('Provider',provider)]}}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--review', type=Path, required=True)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    args.out.write_text(json.dumps(bindings(args.review,args.baseline.resolve()),indent=2)+'\n',
                        encoding='utf-8',newline='\n')

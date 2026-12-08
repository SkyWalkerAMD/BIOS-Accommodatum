"""Read the stock module identities and verify both sides of the Setup-enter notification."""
import argparse
import json
from pathlib import Path
import struct
import sys
from uuid import UUID


BOARD = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BOARD / "native-0603/dependencies"))
from stock_dependencies import section_tree, stock, stock_files


ENTER = UUID("71202eee-5f53-40d9-ab3d-9e0c26d96657")


class PeImage:
    def __init__(self, data):
        self.data = data
        pe = struct.unpack_from("<I", data, 60)[0]
        stock.require(data[pe:pe + 4] == b"PE\0\0", "Invalid PE signature")
        machine, count, self.timestamp = struct.unpack_from("<HHI", data, pe + 4)
        optional = pe + 24
        stock.require(machine == 0x8664 and stock.u16(data, optional) == 0x20b, "Expected x64 PE32+")
        self.debug = struct.unpack_from("<II", data, optional + 112 + 6 * 8)
        table = optional + stock.u16(data, pe + 20)
        self.sections = [struct.unpack_from("<III", data, table + 40 * index + 12) for index in range(count)]

    def read(self, rva, size):
        for start, raw_size, raw_offset in self.sections:
            if start <= rva and rva + size <= start + raw_size:
                offset = raw_offset + rva - start
                return self.data[offset:offset + size]
        raise ValueError("RVA does not fit a PE section")

    def check(self, rva, hex_bytes):
        expected = bytes.fromhex(hex_bytes)
        stock.require(self.read(rva, len(expected)) == expected, f"Unexpected instruction at RVA {rva:#x}")

    def relative(self, rva, opcode):
        self.check(rva, opcode)
        end = rva + len(bytes.fromhex(opcode)) + 4
        return end + struct.unpack("<i", self.read(end - 4, 4))[0]

    def identity(self):
        rva, size = self.debug
        stock.require(size == 28 and self.read(rva, size) == bytes(28), "Unexpected PE debug directory")
        return {"pe_sha256": stock.sha(self.data), "coff_timestamp": self.timestamp,
                "debug_directory_bytes": size, "debug_directory_all_zero": True,
                "codeview_identity_in_directory": None}


def setup_enter(setup, browser):
    # The original publisher passes the GUID to a common helper at both sites.
    # Verify both service lookups against the saved SystemTable->BootServices.
    publisher = browser.relative(0x579AB, "e9")
    stock.require(browser.relative(0x7CA4A, "e8") == publisher, "Different AMITSE notification helpers")
    for ref in (0x579A4, 0x7CA43):
        stock.require(browser.read(browser.relative(ref, "48 8d 0d"), 16) == ENTER.bytes_le,
                      "AMITSE notification GUID differs")
    browser.check(0x64F6, "48 8b 5a 60")
    boot_services = browser.relative(0x6501, "48 89 1d")
    stock.require(all(browser.relative(publisher + offset, "48 8b 05") == boot_services
                      for offset in (6, 0x2a)), "AMITSE uses an unexpected service table")
    # Save incoming GUID and handle, use a NULL interface on publication and withdrawal.
    browser.check(publisher + 0x0d, "48 8b d9")
    browser.check(publisher + 0x16, "48 8b d1 45 33 c9")
    browser.check(publisher + 0x21, "45 33 c0 ff 90 80 00 00 00")
    browser.check(publisher + 0x31, "45 33 c0 48 8b 4c 24 38 48 8b d3 ff 90 90 00 00 00")

    # The subscriber preserves its incoming GUID, creates a notify event and
    # passes that GUID and event to the Boot Services registration operation.
    stock.require(setup.read(setup.relative(0x20AE, "48 8d 0d"), 16) == ENTER.bytes_le,
                  "Setup subscription GUID differs")
    setup.relative(0x20A7, "48 8d 15")  # NotifyFunction argument to the helper.
    subscribe = setup.relative(0x20B5, "e8")
    setup.check(0x133A, "48 8b 5a 60")
    boot_services = setup.relative(0x1345, "48 89 1d")
    stock.require(all(setup.relative(subscribe + offset, "48 8b 05") == boot_services
                      for offset in (0x38, 0x4b)), "Setup uses an unexpected service table")
    setup.check(subscribe + 0x17, "48 8b f1")
    setup.check(subscribe + 0x1e, "b9 00 02 00 00")
    setup.check(subscribe + 0x2c, "4c 8b c2 ba 08 00 00 00")
    setup.check(subscribe + 0x43, "ff 50 50 48 85 c0 78 18")
    setup.check(subscribe + 0x52, "48 8b ce")
    setup.check(subscribe + 0x5a, "48 8b 13 ff 90 a8 00 00 00")
    return {"guid": str(ENTER), "evidence": "static cross-module references and boot service arguments",
            "publisher": "AMITSE", "subscriber": "Setup",
            "publisher_operations": ["InstallProtocolInterface", "UninstallProtocolInterface"],
            "published_interface": None, "subscriber_operations": ["CreateEvent", "RegisterProtocolNotify"],
            "runtime_notification_observed_this_round": False,
            "platform_role_or_form_id_from_this_interface": False, "pre_paint_or_input_veto_verified": False}


def examine(firmware):
    files = stock_files(firmware)
    result, modules = {}, {}
    for name in ("setup", "amitse"):
        ffs = files[name]
        versions, ui_names, images = [], [], []
        for path, data in section_tree(ffs[24:]):
            if path[-1] == "VERSION":
                versions.append({"build_number": stock.u16(data, 0),
                                 "text": data[2:].decode("utf-16-le").rstrip("\0")})
            elif path[-1] == "USER_INTERFACE":
                ui_names.append(data.decode("utf-16-le").rstrip("\0"))
            elif path[-1] == "PE32":
                images.append(data)
        data, = images
        modules[name] = PeImage(data)
        result[name] = {"ffs_guid": str(UUID(bytes_le=ffs[:16])), "ffs_sha256": stock.sha(ffs),
                        "ffs_version_sections": versions, "ffs_ui_names": ui_names, **modules[name].identity()}
    return {"board": "ASUS Pro WS W890E-SAGE SE", "bios_version": "0603", "cap_sha256": stock.CAP_SHA,
            "modules": result, "setup_enter_notification": setup_enter(modules["setup"], modules["amitse"])}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path, help="original SE 0603 CAP or its ZIP")
    parser.add_argument("--check", type=Path)
    args = parser.parse_args()
    result = examine(args.firmware)
    if args.check:
        stock.require(result == json.loads(args.check.read_bytes()), "SDK matching identities changed")
        print("PASS stock Setup and AMITSE identities and Setup-enter notification")
    else:
        print(json.dumps(result, indent=2))

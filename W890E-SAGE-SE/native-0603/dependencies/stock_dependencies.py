"""Read the original W890E-SAGE SE 0603 DXE files and their PI dependency expressions."""

import argparse
import importlib.util
import json
from pathlib import Path
import struct
from uuid import UUID


def _load_stock_reader():
    board = Path(__file__).resolve().parents[2]
    for source in (board / "verify-stock.py", board / "0603-menu" / "verify-stock.py"):
        if source.is_file():
            spec = importlib.util.spec_from_file_location("w890e_stock_reader", source)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise FileNotFoundError("The 0603-menu verify-stock.py reader is required")


stock = _load_stock_reader()

# Offsets are in the digest-checked CAP's expanded DXE firmware volume.
# The final field pins the full FFS file including its DEPEX, UI and encapsulation.
FILES = {
    "setup": (0x129408, "899407d7-99fe-43d8-9a21-79ec328cac21", 7,
              "ed9667b836c6853e22dcc0a9bf26205dba39f2c25f08d3c4f65152f938ae1cae"),
    "amitse": (0x19000F0, "b1da0adf-4f77-4070-a88e-bffe1c60529a", 7,
               "63da8234d42a672411081b14a9e898407d0f17f5bd1f135030515629a176a082"),
    "setup_data": (0x194C918, "fe612b72-203c-47b1-8560-a66d946eb371", 2,
                   "e4b9b58170fa2f3a7705c89826846ec4b112cc457a4ab558cefb6704d62c27e2"),
    "platform_topology": (0x17D9F38, "fe9af6aa-17f9-4a67-b009-e37579385de5", 7,
                          "5b531e4668254663e02a32c0eb438b96059214e3559f16e09b5d807b5f365ebb"),
    "platform_registers": (0x17DC1E8, "56d60ee4-5ccf-485c-bbbb-fedae2b24146", 7,
                           "e2368d2e7d9597d74648251beac5359276bbc4dc30eee38449cadf3a8085696c"),
}

PI_PCD = "13a3f0f6-264a-3ef0-f2e0-dec512342f34"
BOARD_83 = "83e72b1e-6842-407c-96c3-6bdee8255034"
BOARD_FD = "fd480a76-b134-4ef7-adfe-b0e054639807"
HOB_LIST = "7739f24c-93d7-11d4-9a3a-0090273fc14d"
BOARD_HOB = "7650a0f2-0d91-4b0c-923b-bdcf22d16435"
PROTOCOLS = {
    "6441f818-6362-4e44-b570-7dba31dd2453": "EFI_VARIABLE_WRITE_ARCH_PROTOCOL",
    "1e5668e2-8481-11d4-bcf1-0080c73c8881": "EFI_VARIABLE_ARCH_PROTOCOL",
    BOARD_FD: "OEM interface fd480a76",
    PI_PCD: "EFI_PCD_PROTOCOL",
    BOARD_83: "OEM interface 83e72b1e",
    "0fd96974-23aa-4cdc-b9cb-98d17750322a": "EFI_HII_STRING_PROTOCOL",
    "ef9fc172-a1b2-4693-b327-6d32fc416042": "EFI_HII_DATABASE_PROTOCOL",
    "587e72d7-cc50-4f79-8209-ca291fc1a10f": "EFI_HII_CONFIG_ROUTING_PROTOCOL",
    "3152bca5-eade-433d-862e-c01cdc291f44": "EFI_RNG_PROTOCOL",
}
SECTION = {2: "GUID_DEFINED_LZMA", 0x10: "PE32", 0x13: "DXE_DEPEX",
           0x14: "VERSION", 0x15: "USER_INTERFACE", 0x18: "FREEFORM_SUBTYPE_GUID"}


def stock_files(firmware):
    """Return complete original FFS bytes keyed by FILES, suitable for a scratch PI volume."""
    cap = stock.read_cap(firmware)
    at = 0x1841090
    volume = stock.expand(cap[at:at + stock.u24(cap, at)])
    stock.require(len(volume) == 27_533_328 and volume[56:60] == b"_FVH",
                  "Unexpected stock firmware volume")
    found = {}
    for name, (at, guid, kind, digest) in FILES.items():
        length = stock.u24(volume, at + 20)
        blob = volume[at:at + length]
        stock.require(len(blob) >= 24 and len(blob) == length
                      and blob[:16] == UUID(guid).bytes_le and blob[18] == kind,
                      f"Unexpected FFS file {name}")
        stock.require((sum(blob[:24]) - blob[17] - blob[23]) % 256 == 0
                      and stock.sha(blob) == digest, f"Stock FFS checksum mismatch for {name}")
        found[name] = blob
    return found


def section_tree(data, parents=()):
    for section in stock.sections(data):
        kind = section[3]
        path = (*parents, SECTION.get(kind, hex(kind)))
        yield path, section[4:]
        if kind == 2:
            yield from section_tree(stock.expand(section), path)


def parse_dependency(expr):
    """Decode the actual PUSH/AND/END subset observed in these pinned files."""
    pos = depth = 0
    operands, operators = [], []
    while pos < len(expr):
        op = expr[pos]
        pos += 1
        if op == 2 and pos + 16 <= len(expr):
            guid = str(UUID(bytes_le=expr[pos:pos + 16]))
            operands.append({"guid": guid, "name": PROTOCOLS[guid]})
            operators.append("PUSH " + guid)
            pos += 16
            depth += 1
        elif op == 3 and depth >= 2:
            operators.append("AND")
            depth -= 1
        elif op == 8 and depth == 1 and pos == len(expr):
            return {"condition": "all_listed_protocols", "required": operands,
                    "postfix": [*operators, "END"], "bytes": len(expr),
                    "sha256": stock.sha(expr)}
        else:
            raise ValueError("Unexpected opcode or invalid DXE dependency stack")
    raise ValueError("DXE dependency expression missing END")


def provider_evidence(name, image):
    """Check firmware service calls in the two hash-pinned original support PEs."""
    pe = struct.unpack_from("<I", image, 0x3C)[0]
    stock.require(image[pe:pe + 4] == b"PE\0\0", "Expected a PE image")
    count = struct.unpack_from("<H", image, pe + 6)[0]
    optional = struct.unpack_from("<H", image, pe + 20)[0]
    headers = [struct.unpack_from("<IIII", image, pe + 24 + optional + 40 * i + 8)
               for i in range(count)]

    def read(rva, length):
        for vsize, base, raw_size, file_offset in headers:
            relative = rva - base
            if 0 <= relative and relative + length <= min(vsize, raw_size):
                return image[file_offset + relative:file_offset + relative + length]
        raise ValueError("RVA outside stock section")

    def operand(rva, opcode):
        # x64 RIP-relative data reference or conditional branch with a rel32 displacement.
        end = rva + len(opcode) + 4
        stock.require(read(rva, len(opcode)) == opcode, "Unexpected stock x64 instruction")
        return end + int.from_bytes(read(end - 4, 4), "little", signed=True)

    def guid(rva, opcode):
        return str(UUID(bytes_le=read(operand(rva, bytes.fromhex(opcode)), 16)))

    def service_call(rva, offset):
        stock.require(read(rva, 6) == b"\xff\x90" + struct.pack("<I", offset),
                      "Unexpected EFI_BOOT_SERVICES call")

    if name == "platform_topology":
        table_guid = guid(0x1357, "48 8d 0d")
        hob_low = operand(0x11B7, bytes.fromhex("48 8b 15"))
        hob_high = operand(0x11AA, bytes.fromhex("4c 8b 05"))
        hob = str(UUID(bytes_le=read(hob_low, 8) + read(hob_high, 8)))
        installs = guid(0x1252, "48 8d 15")
        stock.require((table_guid, hob, installs) == (HOB_LIST, BOARD_HOB, BOARD_83),
                      "Unexpected HOB or installed GUID")
        stock.require(read(0x11CB, 4) == bytes.fromhex("66 83 f9 04")
                      and read(0x11B1, 6) == bytes.fromhex("41 b9 ff ff 00 00")
                      and read(0x11C1, 4) == bytes.fromhex("66 41 3b c9"),
                      "Unexpected GUID-extension or end-of-HOB-list comparison")
        on_end = operand(0x11C5, bytes.fromhex("0f 84"))
        stock.require(read(on_end, 10) == b"\x48\xb8" + struct.pack("<Q", 0x800000000000000E),
                      "Unexpected end-of-HOB-list return")
        service_call(0x1264, 0x80)
        return {"scope": "static original x64 path", "configuration_table": table_guid,
                "guid_extension_hob": hob, "on_end_without_matching_hob": "EFI_NOT_FOUND",
                "publication_call": "EFI_BOOT_SERVICES.InstallProtocolInterface",
                "published_guid_operand": installs}

    consumes = guid(0x12D3, "48 8d 0d")
    installs = guid(0x1150, "48 8d 15")
    stock.require((consumes, installs) == (BOARD_83, BOARD_FD), "Unexpected protocol operands")
    service_call(0x12DA, 0x140)
    service_call(0x115E, 0x148)
    return {"scope": "static original x64 path", "lookup_call": "EFI_BOOT_SERVICES.LocateProtocol",
            "lookup_guid_operand": consumes,
            "publication_call": "EFI_BOOT_SERVICES.InstallMultipleProtocolInterfaces",
            "published_guid_operand": installs}


def inspect_file(name, blob):
    _, guid, kind, digest = FILES[name]
    report = {"guid": guid, "type": "DXE_DRIVER" if kind == 7 else "FREEFORM",
              "bytes": len(blob), "sha256": digest, "sections": []}
    for path, body in section_tree(blob[24:]):
        report["sections"].append(list(path))
        if path[-1] == "PE32":
            report["pe"] = {"bytes": len(body), "sha256": stock.sha(body)}
            # A GUID literal by itself does not establish publication, discovery or timing.
            report["pe"]["oem_guid_literals"] = [
                g for g in (BOARD_83, BOARD_FD) if UUID(g).bytes_le in body]
            if name in ("platform_topology", "platform_registers"):
                report["provider_evidence"] = provider_evidence(name, body)
        elif path[-1] == "USER_INTERFACE":
            report["ui_name"] = body.decode("utf-16-le").rstrip("\x00")
        elif path[-1] == "DXE_DEPEX":
            stock.require("depex" not in report, "Multiple DXE dependency expressions")
            report["depex"] = parse_dependency(body)
    if "depex" not in report:
        report["depex"] = {"condition": "implicit_all_required_architectural_protocols"
                           if kind == 7 else "not_a_driver"}
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path, help="stock 0603 CAP or a ZIP containing it")
    parser.add_argument("--report", type=Path, help="save the JSON inventory at this path")
    args = parser.parse_args()
    inventory = {"model": "ASUS Pro WS W890E-SAGE SE", "version": "0603",
                 "scope": "readback of original FFS and nested sections", "cap_sha256": stock.CAP_SHA,
                 "files": {key: inspect_file(key, blob) for key, blob in stock_files(args.firmware).items()}}
    result = json.dumps(inventory, indent=2, ensure_ascii=False) + "\n"
    if args.report:
        args.report.write_bytes(result.encode("utf-8"))
    else:
        print(result, end="")


if __name__ == "__main__":
    main()

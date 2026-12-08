"""Check stock PI dependencies, protocol calls, descriptors and later board-data writes."""
import argparse
import json
from pathlib import Path
import struct
from uuid import UUID

from pcd import PRIVATE_PCD, pcd_sections
from stock import (DATA_PROTOCOL, DEFAULT_CAP, FUNCTION_PROTOCOL, HOB, METADATA, PCD, PEIM_GUID,
                   component_sections, digest, ffs, main_fv, pe_image, require, stock_cap, u16, u32)

DEBUG_SERVICE_PPI = UUID("999e699c-b013-475e-b17b-f3a8ae5c4875")
SEC_MARKER = UUID("a1eeab87-c859-479d-89b5-1461f4061a3e")
BOARD_INIT = UUID("4dde9cda-8293-4f96-8218-63ea375ad18e")
PCD_FILE = UUID("9b3ada4f-ae56-4c24-8dea-f03b7558ae50")
DEBUG_SERVICE_FILE = UUID("b73f81b9-1dfc-487c-824c-0509ee2b0128")
WRITER = UUID("2c6cacc6-6c3c-4aa7-b2de-384dae2b0352")
SEC_FILE = UUID("c2f9ae46-3437-4fef-9cb1-9a568b282fee")


def check(image, offset, expected):
    data = bytes.fromhex(expected)
    require(image[offset:offset + len(data)] == data, f"Unexpected instruction at RVA {offset:#x}")


def rip_target(image, offset, prefix):
    check(image, offset, prefix)
    p = offset + len(bytes.fromhex(prefix))
    return p + 4 + struct.unpack_from("<i", image, p)[0]


def guid_at(image, addr):
    return UUID(bytes_le=image[addr:addr + 16])


def ppi(image, base, descriptor, expected, flags=0x80000010):
    actual_flags, guid, interface = struct.unpack_from("<III", image, descriptor)
    require(actual_flags == flags and guid_at(image, guid - base) == expected, "Wrong PPI descriptor")
    return interface


def te_image(raw):
    require(raw[:2] == b"VZ" and u16(raw, 2) == 0x14c, "Expected IA32 TE")
    return struct.unpack_from("<Q", raw, 16)[0], u32(raw, 8), bytes(u16(raw, 6) - 40) + raw


def peim(cap, guid, pos, kind, deps, sha, file_type=6):
    sections = ffs(cap, pos, guid, file_type)
    if deps is None:
        require(0x1b not in sections, "SEC has unexpected PEI DEPEX")
    else:
        predicate = b"".join(b"\x02" + g.bytes_le for g in deps) + b"\x03" * max(0, len(deps) - 1)
        require(sections[0x1b] == (predicate or b"\x06") + b"\x08", "Unexpected PEI DEPEX")
    raw = sections[kind]
    require(digest(raw) == sha, f"Unrecognized stock section for {guid}")
    base, entry, image = (pe_image if kind == 0x10 else te_image)(raw)
    identified = {"ffs_guid": str(guid), "ffs_cap_offset": hex(pos), "image_kind": "PE32" if kind == 0x10 else "TE",
                  "entry_rva": hex(entry), "image_sha256": sha,
                  "depex": "SEC" if deps is None else [str(g) for g in deps] or "TRUE"}
    return base, image, identified


def ownership(path):
    cap = stock_cap(path)
    volume = main_fv(cap)
    original, data_dxe, fn_dxe = component_sections(cap, volume)
    evidence = []
    for pos, kind, deps, sha in (
        (0x3ed6ef8, 0x10, [], "d9793c4596c7b3caef1b8d6929d1b2bab70d6253f30d2433c48f1c0815accc17"),
        (0x3b0e310, 0x12, [SEC_MARKER], "e3aa6e81c8893a38fcca723a3ee0b80238a3c12cb7d3703263789215e5b5ed8b"),
    ):
        base, image, record = peim(cap, PCD_FILE, pos, kind, deps, sha)
        check(image, 0x638, "b9")
        desc = u32(image, 0x639) - base
        require(ppi(image, base, desc, UUID("06e81c58-4ad7-44bc-8390-f10265f72480"), 0x10) and
                ppi(image, base, desc + 12, PCD), "PCD protocol table")
        require(rip_target(image, 0x63d, "e8") == 0x1643, "PCD install call")
        check(image, 0x165f, "ff5218")
        check(image, 0x1684, "ff561c")
        evidence.append({**record, "installs": str(PCD), "install_ppi_rva": "0x165f", "reinstall_ppi_rva": "0x1684"})
    for pos, kind, deps, sha, push, service in (
        (0x3e79050, 0x10, [PCD], "d5d92ac7d3cac37cc777b82a6fc1a3ac153e9383fec046f361c567a977f9fe39", 0x4fd, 0x508),
        (0x3b0b150, 0x12, [SEC_MARKER], "92b165ffff27958a5ede49135d4b5ef0581aa72323cea5de95ab5cd207af4692", 0x411, 0x41c),
    ):
        base, image, record = peim(cap, DEBUG_SERVICE_FILE, pos, kind, deps, sha)
        check(image, push, "68")
        require(ppi(image, base, u32(image, push + 1) - base, DEBUG_SERVICE_PPI), "Expected stock PPI interface")
        check(image, service, "ff5118")
        evidence.append({**record, "installs": str(DEBUG_SERVICE_PPI), "install_ppi_rva": hex(service)})
    base, image, record = peim(cap, SEC_FILE, 0x3b01a10, 0x12, None,
                               "2906a35e8dce4ca41be7d0a34b5c2799f4a03238e53cc2921b5c26ae90862810", 3)
    check(image, 0x6a2, "c70424")
    desc = u32(image, 0x6a5) - base
    require(ppi(image, base, desc, SEC_MARKER, 0x10) == 0, "SEC marker must have a NULL interface")
    check(image, 0x6bc, "ff5514")
    evidence.append({**record, "sec_handoff_ppi": str(SEC_MARKER), "ppi_list_argument_rva": "0x6a2"})
    _, _, record = peim(cap, PEIM_GUID, 0x3b12f78, 0x12, [PCD, DEBUG_SERVICE_PPI],
                         "42f76b5b6fe69453439830fc585fe36d4a1bfb69d6d7453ca4d891bdae57c80a")
    evidence.append(record)
    base, _, image = pe_image(original[0x10])
    require(guid_at(image, u32(image, 0x365) - base) == BOARD_INIT, "Expected board-init marker lookup")
    for call, target in ((0x374, 0x6ab), (0x379, 0x733), (0x383, 0x3d1)):
        require(rip_target(image, call, "e8") == target, "Unexpected PEIM entry sequence")
    require(ppi(image, base, u32(image, 0x37f) - base, BOARD_INIT) == 0, "Init marker descriptor")
    check(image, 0x8a9, "ff5134")
    _, _, first = pe_image(data_dxe[0x10])
    require(guid_at(first, rip_target(first, 0x11b7, "488b15")) == HOB, "Wrong HOB lookup")
    require(guid_at(first, rip_target(first, 0x1252, "488d15")) == DATA_PROTOCOL, "Wrong DXE data protocol")
    check(first, 0x1225, "ff5028")
    check(first, 0x123a, "41b890030000")
    check(first, 0x1264, "ff9080000000")
    check(first, 0x128d, "48b80e00000000000080")
    _, _, second = pe_image(fn_dxe[0x10])
    require(guid_at(second, rip_target(second, 0x12d3, "488d0d")) == DATA_PROTOCOL and
            guid_at(second, rip_target(second, 0x1150, "488d15")) == FUNCTION_PROTOCOL, "Wrong protocol direction")
    check(second, 0x12da, "ff9040010000")
    check(second, 0x115e, "ff9048010000")
    require(rip_target(second, 0x1146, "4c8d05") == 0x5138, "Wrong published function table")
    for at, guid, size_at, size in (
        (0x19b6, "3c1526ff-d33e-4ba8-970d-4b9f289250a5", 0x1a26, 0x121),
        (0x19c2, "7080648f-430e-430c-bc7a-6625d4583b74", 0x1a4b, 0xa68),
        (0x19d2, "ac45d3d6-a36e-43a6-ad17-0a45bb47bed6", 0x1a6d, 0x15c),
    ):
        require(guid_at(second, rip_target(second, at, "488d0d")) == UUID(guid), "Wrong board config HOB")
        check(second, size_at, "41b8")
        require(u32(second, size_at + 2) == size, "Unexpected configuration copy length")
    check(second, 0x1348, "ba08050000")
    check(second, 0x1350, "ed")
    require(guid_at(second, rip_target(second, 0x432c, "488d0d")) == PRIVATE_PCD, "Wrong PCD ABI")
    check(second, 0x4333, "ff9040010000")
    check(second, 0x1d39, "bf200000008bcfff5020")
    check(second, 0x1d6b, "ff5028")
    check(second, 0x1d7e, "488bd38bcfff9090000000")
    require(guid_at(second, rip_target(second, 0x1e01, "488d0d")) ==
            UUID("f4ccbfb7-f6e0-47fd-9dd4-10a8f150c191"), "Wrong optional platform interface")
    check(second, 0x1e56, "b921000000ff5020")
    check(second, 0x1e92, "b921000000ff9090000000")
    pcd_pei, pcd_dxe = pcd_sections(cap, volume)
    _, _, pcd_image = pe_image(pcd_dxe[0x10])
    table_rva = rip_target(pcd_image, 0x10cc, "4c8d05")
    require(guid_at(pcd_image, rip_target(pcd_image, 0x10d3, "488d15")) == PRIVATE_PCD, "PCD interface owner")
    check(pcd_image, 0x10e1, "ff9048010000")
    require(struct.unpack_from("<Q", pcd_image, table_rva + 0x20)[0] == 0x12b4 and
            struct.unpack_from("<Q", pcd_image, table_rva + 0x90)[0] == 0x1454, "Wrong PCD ABI table")
    check(pcd_image, 0x12b8, "ba08000000")
    check(pcd_image, 0x12c2, "488b00")
    check(pcd_image, 0x1462, "48c7401808000000")
    base, image, record = peim(cap, WRITER, 0x3ea24b0, 0x10, [PCD, BOARD_INIT],
                               "b5a6c62725fc6e1a31c67d5eb411484c4e221718ce28b18d82452ae1c1828ce1")
    check(image, 0x3e2, "bf")
    table = u32(image, 0x3e3) - base
    require(0 <= table <= len(image) - 4 and 0 < u32(image, table) - base < len(image), "Expected a stock-image table")
    check(image, 0x414, "8b401089b88403000089b088030000")
    check(image, 0x479, "8b401083a08803000000c78084030000")
    require(u32(image, 0x489) == base + table, "Later address field differs on the notification path")
    evidence.append({**record, "writes_image_address_to_board_data": "0x384..0x38b",
                     "low_high_write_rvas": ["0x417", "0x41d"], "image_table_rva": hex(table)})
    return {"stock_cap_sha256": METADATA["firmware"]["cap_sha256"], "pei_evidence": evidence,
            "board_peim": {"guid": str(PEIM_GUID), "pe_sha256": digest(original[0x10]), "depex": [str(PCD)],
                           "create_hob_rva": "0x8a9", "added_marker": str(BOARD_INIT)},
            "data_dxe": {"pe_sha256": digest(data_dxe[0x10]), "requires_hob": str(HOB),
                         "installs": str(DATA_PROTOCOL), "install_protocol_interface_rva": "0x1264",
                         "missing_hob_status_rva": "0x128d"},
            "function_dxe": {"pe_sha256": digest(fn_dxe[0x10]), "locates": str(DATA_PROTOCOL),
                             "locate_protocol_rva": "0x12da", "installs": str(FUNCTION_PROTOCOL),
                             "install_multiple_protocol_interfaces_rva": "0x115e", "function_table_rva": "0x5138",
                             "pcd_abi": str(PRIVATE_PCD), "get64_opcode_rva": "0x1d40",
                             "set64_opcode_rva": "0x1d83",
                             "optional_token_0x21_get64_set64_rvas": ["0x1e5b", "0x1e97"]},
            "stock_pcd": {"peim_raw_sha256": digest(pcd_pei[0x19]), "dxe_sha256": digest(pcd_dxe[0x10]),
                          "dxe_raw_sha256": digest(pcd_dxe[0x19]), "get64_table_offset": "0x20",
                          "set64_table_offset": "0x90", "get64_set64_rvas": ["0x12b4", "0x1454"]}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", nargs="?", type=Path, default=DEFAULT_CAP)
    print(json.dumps(ownership(parser.parse_args().firmware), indent=2))

"""Read the matching default-SKU databases and run the original board PcdPeim."""
from uuid import UUID

from replay import guid_at, pei_entry, read_struct
from stock import PCD, digest, ffs, require, u16, u32

PCD_PEIM = UUID("9b3ada4f-ae56-4c24-8dea-f03b7558ae50")
PCD_DXE = UUID("80cf7257-87ab-47f9-a3fe-d50b76d89541")
PCD_DB_HOB = UUID("ea296d92-0b69-423c-8c28-33b4e0a91268")
PRIVATE_PCD = UUID("11b34006-d85b-4d0a-a290-d5a571310ef7")
PI_PCD = UUID("13a3f0f6-264a-3ef0-f2e0-dec512342f34")


def pcd_sections(cap, main_volume):
    pei = ffs(cap, 0x3ed6ef8, PCD_PEIM, 6)
    dxe = ffs(main_volume, 0xe05208, PCD_DXE, 7)
    for raw, sha in ((pei[0x10], "d9793c4596c7b3caef1b8d6929d1b2bab70d6253f30d2433c48f1c0815accc17"),
                     (pei[0x19], "3d34827d9e11c55f541f7968a733bce292e2012a62d1df7d04d6909a1056ff24"),
                     (dxe[0x10], "796ec13ebd9c1efdc7844c87b19851d832800f909338262786b95b509f0e9df4"),
                     (dxe[0x19], "8cc5efef65d5040c377dcbec607818f7f400242ea12417bacd2a032d2b56f9a9")):
        require(digest(raw) == sha, "Wrong stock PCD section")
    return pei, dxe


def pcd_hob(sections):
    cpu, hobs, ppis, _ = pei_entry(sections[0x10], arena=0x150000, fill=0x5a, file_raw=sections[0x19])
    require(PCD in ppis, "Real PCD PPI was not published")
    found = [h for h in hobs if guid_at(cpu, h + 8) == PCD_DB_HOB]
    require(len(found) == 1, "PEI PCD database HOB not created")
    raw = sections[0x19]
    init, uninit = u32(raw, 0x14), u32(raw, 0x24)
    require(read_struct(cpu, found[0], "HH") == (4, (init + uninit + 31) & ~7), "Wrong PCD HOB length")
    data = bytes(cpu.mem_read(found[0] + 24, init + uninit))
    require(data == raw[:init] + bytes(uninit) and u16(data, 0x44) == 383, "Unexpected PcdPeim initialization")
    for token, desc in ((0x20, 0x08006f98), (0x21, 0x08006fa0)):
        require(u32(data, u32(data, 0x28) + (token - 1) * 4) == desc, "Wrong stock token descriptor")
        offset = desc & 0xfffff
        require(init <= offset <= len(data) - 8 and data[offset:offset + 8] == bytes(8), "Uninitialized UINT64")
    return data

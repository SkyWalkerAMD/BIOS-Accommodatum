"""Check selected IA32 code/data references in four hash-pinned stock PEI images.

Checks stop at PI services and data-flow direction. No vendor HOB payload is used.
All instruction coordinates in this module belong to the original images.
"""
from uuid import UUID


READY = UUID("4dde9cda-8293-4f96-8218-63ea375ad18e")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def skips_on_existing(image, test, creation):
    image.check(test, "85 c0 75")
    target = test + 4 + int.from_bytes(image.read(test + 3, 1), "little", signed=True)
    require(target >= creation + 5, "Existing-HOB branch does not skip creation")


def small_producer(image, guid_va, refs):
    if image.format == "TE":
        guard, guard_call, skip, direct = 0xFFB12195, 0xFFB1219A, 0xFFB121A3, 0xFFB121AA
        marker, install_call = 0xFFB121AF, 0xFFB121B4
    else:
        guard, guard_call, skip, direct = 0xFFE9ADD0, 0xFFE9ADD5, 0xFFE9ADDE, 0xFFE9ADE5
        marker, install_call = 0xFFE9ADEA, 0xFFE9ADEF
    # The entry checks a PPI. If LocatePpi returned a non-error, it skips both calls.
    require(0 < guard - image.entry < 32, "Guard is outside the PEIM entry")
    image.check(guard, "b9")
    require(image.read(image.u32(guard + 1), 16) == READY.bytes_le, "Unexpected PPI guard")
    locate_ppi = image.call(guard_call)
    image.check(locate_ppi + 0x23, "ff 52 20")  # EFI_PEI_SERVICES.LocatePpi
    image.check(skip - 2, "85 c0 79")
    after = skip + 2 + int.from_bytes(image.read(skip+1, 1), "little", signed=True)
    require(after > install_call + 4, "PPI test no longer skips the producer")
    image.check(marker, "b9")
    descriptor = image.u32(marker + 1)
    require(image.u32(descriptor) == 0x80000010 and
            image.read(image.u32(descriptor + 4), 16) == READY.bytes_le,
            "Unexpected installed PPI descriptor")
    install_ppi = image.call(install_call)
    image.check(install_ppi + 0x1C, "ff 52 18")

    # Both firmware variants use the same function-local call graph.
    producer = image.call(direct)
    require(refs == [producer + 5] and image.u32(producer + 5) == guid_va,
            "Unexpected references to the GUID")
    image.check(producer + 4, "be")
    image.check(producer + 10, "8b ce")
    find_hob = image.call(producer + 12)
    get_hob_list = image.call(find_hob + 10)
    image.check(get_hob_list + 0x1F, "ff 51 30")  # current PEI GetHobList
    skips_on_existing(image, producer + 17, producer + 30)
    image.check(producer + 26, "8b ce")  # same GUID argument
    build_guid = image.call(producer + 30)
    create_hob = image.call(build_guid + 6)
    image.check(create_hob + 0x1B, "6a 04")  # EFI_HOB_TYPE_GUID_EXTENSION
    image.check(create_hob + 0x23, "ff 51 34")  # EFI_PEI_SERVICES.CreateHob
    # The named GUID is copied from the saved argument into the public PI HOB header.
    image.check(build_guid + 0x13, "8b 06 8b 4e 04 89 42 08 89 4a 0c")
    image.check(build_guid + 0x1E, "8b 46 08 8b 4e 0c 89 42 10")
    image.check(build_guid + 0x2A, "89 4a 14")
    return {"role": "conditional producer", "entry_route": "direct PEIM entry call",
            "precondition": "LocatePpi returned an error and lookup of the target HOB returned null",
            "entry_guard_ppi": str(READY), "subsequent_install_ppi": str(READY),
            "services": ["LocatePpi", "GetHobList", "CreateHob (GUID extension)", "InstallPpi"]}


def table_producer(image, guid_va, refs):
    # PEIM entry -> root table -> named child descriptor -> worker -> checked leaf.
    image.check(image.entry + 7, "b9")
    root = image.u32(image.entry + 8)
    child = image.u32(root)
    fn = image.u32(child)
    labels = ("DataInitPreMemTable", "SiDataInitPreMem")
    for node, label, flags in ((root, labels[0], 3), (child, labels[1], 1)):
        require(image.u32(node + 8) & 7 == flags and
                image.read(image.u32(node + 16), len(label) + 1) == label.encode() + b"\0",
                "Unexpected task table record or name")
    worker = image.call(image.entry + 12)
    image.check(worker + 0x4A, "f6 07 02")
    image.call(worker + 0x56, worker)  # recursive table
    image.check(worker + 0x5D, "ff 16")  # enabled leaf dispatch

    require(refs == [0xFFB37D01, fn + 7] and image.u32(fn + 7) == guid_va,
            "Unexpected references in pre-memory task")
    image.check(0xFFB37D00, "68")
    find_hob = image.call(0xFFB37D05)
    image.check(0xFFB37D0B, "85 c0 74")  # independent lookup site
    get_hob_list = image.call(find_hob)
    image.check(get_hob_list + 0x1F, "ff 51 30")
    image.check(fn + 6, "be")
    image.check(fn + 11, "56")
    image.call(fn + 12, find_hob)
    skips_on_existing(image, fn + 18, fn + 30)
    image.check(fn + 29, "56")  # same saved GUID
    build_guid = image.call(fn + 30)
    image.check(build_guid + 5, "6a 04 59")
    build_hob = image.call(build_guid + 11)
    create_hob = image.call(build_hob + 8)
    image.check(create_hob + 0x21, "ff 56 34")
    image.check(build_guid + 0x1C, "8b 02 8b 4a 04 89 46 08 89 4e 0c")
    image.check(build_guid + 0x27, "8b 42 08 8b 4a 0c 89 46 10")
    image.check(build_guid + 0x33, "89 4e 14")
    return {"role": "conditional producer and separate lookup", "entry_route": list(labels),
            "precondition": "named task dispatched and lookup of the target HOB returned null",
            "services": ["GetHobList", "CreateHob (GUID extension)"]}


def wrapper(image, guid_va, refs):
    require(refs == [0xFFEF1975, 0xFFEF198C] and all(image.u32(a) == guid_va for a in refs),
            "Unexpected wrapper references")
    # Entry conditionally calls the wrapper, which receives the FspMemoryInit output.
    image.call(image.entry + 0x2A, 0xFFEF1187)
    image.check(0xFFEF11E4, "3c 01 75")
    image.call(0xFFEF11E8, 0xFFEF10BE)
    image.check(0xFFEF1125, "8d 54 24 0c")  # address of output local
    image.call(0xFFEF112B, 0xFFEF1747)
    image.check(0xFFEF174F, "68 00 00 b0 ff")  # the original FSP-M region
    image.check(0xFFEF176A, "8b 4e 3c 03 4e 1c")  # FSP_INFO_HEADER relative entry, image base
    image.check(0xFFEF1781, "52 57 ff d1")  # FspMemoryInit call in the IA32 branch
    image.check(0xFFEF115A, "8b 4c 24 0c")  # pass value of that same output local
    image.call(0xFFEF115E, 0xFFEF1827)
    image.check(0xFFEF1831, "8b f1")
    image.check(0xFFEF1972, "8b d6 b9")  # supplied list, named GUID
    find = image.call(0xFFEF1979)
    image.check(0xFFEF197E, "8b e8")
    image.check(0xFFEF1983, "85 ed 74")  # first existing HOB
    image.check(0xFFEF198B, "b9")
    current = image.call(0xFFEF199A)
    services = image.call(current + 10)
    image.check(services + 0x1C, "ff 52 30")  # EFI_PEI_SERVICES.GetHobList
    image.call(current + 20, find)
    image.check(0xFFEF199F, "85 c0 74")  # second existing HOB
    image.check(0xFFEF19A7, "8d 55 18 8d 48 18")  # source EBP, destination EAX
    copy = image.call(0xFFEF19AD)
    image.check(copy + 15, "52 51")  # push source, then destination
    primitive = image.call(copy + 17)
    image.check(primitive + 2, "8b 74 24 10 8b 7c 24 0c")  # ESI=source, EDI=destination
    image.check(primitive + 0x22, "f3 a5")  # REP MOVSD
    image.check(primitive + 0x2F, "f3 a4")  # REP MOVSB
    return {"role": "transfer between two existing GUID HOBs",
            "entry_route": "conditional wrapper branch after FspMemoryInit",
            "source_list": "FspMemoryInit output HobListPtr",
            "destination_list": "current platform PEI GetHobList",
            "precondition": "matching GUID HOB found in each list",
            "creates_target_at_either_reference": False}


def classify(at, image, guid_va, refs):
    if at in (0x3B12F78, 0x3E9BA38):
        return small_producer(image, guid_va, refs)
    if at == 0x3B35DF0:
        return table_producer(image, guid_va, refs)
    return wrapper(image, guid_va, refs)

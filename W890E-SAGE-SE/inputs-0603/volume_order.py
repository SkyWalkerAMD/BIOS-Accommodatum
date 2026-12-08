"""Read the FSP identity and the volume-local PEI priority list from the original SE 0603 CAP."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
from uuid import UUID


BOARD = Path(__file__).resolve().parent.parent
FFS2 = UUID("8c8ce578-8a3d-4f1c-9935-896185c32dd3")
FSP_INFO = UUID("912740be-2284-4734-b971-84b027353f0c")
PEI_APRIORI = UUID("1b45cc0a-156a-428a-af62-49864da0e6e6")
SILICON_DATA = UUID("c7d9baf4-dc9d-4b22-b4e7-7500eaa7b67f")
PREMEM = UUID("817b8ce3-be6a-4726-bf4c-a6bf690614f2")
WRAPPER = UUID("9faad0ff-0e0c-4885-a738-bab4e4fa1e66")
VOLUMES = ((0x3B01000, UUID("8ad52b63-f7ec-48c5-b2cd-45db4f14044b")),
           (0x3E3F000, UUID("61c0f511-a691-4f54-974f-b9a42172ce53")))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def volume_files(cap, offset, expected_name):
    length = struct.unpack_from("<Q", cap, offset + 32)[0]
    volume = cap[offset:offset + length]
    require(len(volume) == length and volume[40:44] == b"_FVH" and volume[16:32] == FFS2.bytes_le,
            "Expected complete FFS2 volume")
    header_length, _, extension = struct.unpack_from("<HHH", volume, 48)
    require(56 <= header_length <= len(volume) and header_length % 2 == 0, "Invalid FV header")
    require(sum(struct.unpack_from(f"<{header_length // 2}H", volume)) & 0xffff == 0, "Bad FV checksum")
    require(header_length <= extension <= length - 20 and volume[extension:extension + 16] == expected_name.bytes_le,
            "Unexpected FV name")
    files = {}
    cursor = (header_length + 7) & ~7
    while cursor + 24 <= length and volume[cursor:cursor + 24] != b"\xff" * 24:
        size = int.from_bytes(volume[cursor + 20:cursor + 23], "little")
        require(24 <= size < 0xffffff and cursor + size <= length, "Invalid stock FFS length")
        ffs = volume[cursor:cursor + size]
        require((sum(ffs[:24]) - ffs[17] - ffs[23]) & 255 == 0, "Invalid FFS header checksum")
        if ffs[18] != 0xf0:  # PAD files can reuse their GUID.
            key = UUID(bytes_le=ffs[:16])
            require(key not in files, "Duplicate FFS identity in one volume")
            files[key] = ffs
        cursor = (cursor + size + 7) & ~7
    require(all(value == 0xff for value in volume[cursor:]), "Unparsed tail of FV")
    return volume, files


def raw_section(file):
    size = int.from_bytes(file[24:27], "little")
    require(file[27] == 0x19 and size == len(file) - 24, "Expected a single complete RAW section")
    return file[28:]


def fsp_header(volume, file):
    data = raw_section(file)
    require(file[18] == 1 and data[:4] == b"FSPH", "Missing FSP information header")
    header_size = struct.unpack_from("<I", data, 4)[0]
    image_size = struct.unpack_from("<I", data, 24)[0]
    attributes = struct.unpack_from("<H", data, 34)[0]
    cfg_offset, cfg_size = struct.unpack_from("<II", data, 36)
    require(72 <= header_size <= len(data) and image_size == len(volume), "Unexpected FSP image extent")
    require(8 <= cfg_size and cfg_offset + cfg_size <= image_size, "Invalid FSP config extent")
    signature = volume[cfg_offset:cfg_offset + 8]
    require(attributes >> 12 == 2 and signature == b"GNRUPD_M", "Expected memory-initialization component")
    return {"image_id": data[16:24].decode("ascii"), "image_revision": f"0x{struct.unpack_from('<I', data, 12)[0]:08x}",
            "component_attributes": f"0x{attributes:04x}", "configuration_signature": signature.decode("ascii"),
            "image_length_equals_fv_length": True}


def examine(cap):
    rows = []
    for offset, name in VOLUMES:
        volume, files = volume_files(cap, offset, name)
        apriori = files.get(PEI_APRIORI)
        order = []
        if apriori:
            entries = raw_section(apriori)
            require(apriori[18] == 2 and len(entries) % 16 == 0, "Unexpected PEI apriori format")
            order = [UUID(bytes_le=entries[pos:pos + 16]) for pos in range(0, len(entries), 16)]
            require(len(order) == len(set(order)), "Duplicate apriori entry")
        modules = []
        for guid in (SILICON_DATA, PREMEM, WRAPPER):
            if guid in files:
                require(files[guid][18] == 6, "Candidate is not a PEIM")
                modules.append({"ffs_guid": str(guid), "ffs_sha256": sha(files[guid]),
                                "apriori_position_1_based": order.index(guid) + 1 if guid in order else None})
        rows.append({"volume_guid": str(name), "cap_offset": f"0x{offset:08x}", "bytes": len(volume),
                     "fsp_info": fsp_header(volume, files[FSP_INFO]) if FSP_INFO in files else None,
                     "pei_apriori_entries": len(order), "pei_apriori_ffs_sha256": sha(apriori) if apriori else None,
                     "candidate_modules": modules})
    return {"board": "ASUS Pro WS W890E-SAGE SE", "bios_version": "0603", "cap_sha256": sha(cap),
            "evidence": "readback of two original FFS2 volumes", "volumes": rows,
            "pei_dispatch_observed": False, "actual_hob_creation_observed": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path, help="original 0603 CAP or its ZIP")
    parser.add_argument("--check", type=Path, help="compare with the saved result")
    args = parser.parse_args()
    source = next((p for p in (BOARD / "0603-menu/verify-stock.py", BOARD / "verify-stock.py") if p.is_file()), None)
    if source is None:
        parser.error("The board's 0603-menu baseline reader is required")
    spec = importlib.util.spec_from_file_location("stock_reader", source)
    stock = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(stock)
    result = examine(stock.read_cap(args.firmware))
    if args.check:
        require(result == json.loads(args.check.read_bytes()), "FV ordering or FSP identity differs")
        print("PASS SE 0603 FSP-M volume and platform PEI apriori list")
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

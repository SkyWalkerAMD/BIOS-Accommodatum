"""Compare the measured GUID HOB data with the original SE PEIM's allocation request."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "inputs-0603"), str(HERE.parent / "inputs-0603/pei")]
import stock_pei
import volume_order
from fixture import IA32_CODE, PE_ONLY, VARS, require, sha
from pei_paths import small_producer


def inspect_extent(firmware):
    cap = stock_pei.stock.read_cap(firmware)
    _, files = volume_order.volume_files(cap, *volume_order.VOLUMES[1])
    ffs = files[volume_order.SILICON_DATA]
    require(sha(ffs) == PE_ONLY, "Unexpected platform SiliconDataInitPeim FFS")
    body, = [data for kind, data in stock_pei.sections(ffs[24:]) if kind == 0x10]
    image = stock_pei.Image(body)
    guid_address, refs = image.guid_xrefs()
    # The pinned SE entry, conditional HOB lookup, GUID stores and service
    # calls are already verified by the board's b633f00 provenance reader.
    small_producer(image, guid_address, refs)
    producer = image.call(image.entry + 0x20)
    image.check(producer + 21, "bb")             # mov ebx, immediate payload size
    count = image.u32(producer + 22)
    image.check(producer + 26, "8b ce 8b d3")  # ecx = GUID, edx = ebx
    build = image.call(producer + 30)
    image.check(build, "56 83 c2")              # add edx, GUID HOB header size
    header = image.read(build + 3, 1)[0]
    require(header == struct.calcsize("<HHI16s"), "Invalid PI GUID-extension header size")
    image.check(build + 4, "8b f1")
    create = image.call(build + 6)
    # Push the caller's length, GUID-extension type and services argument
    # before calling EFI_PEI_SERVICES.CreateHob.
    image.check(create + 0x19, "56 52 6a 04 8b 40 fc 50 8b 08 ff 51 34")
    require(0 < count <= 0xffff - header, "Invalid stock allocation extent")
    return {
        "ffs_sha256": sha(ffs), "image_sha256": sha(body), "entry_rva": hex(image.entry - image.base),
        "data_size_operand_rva": hex(producer + 22 - image.base),
        "guid_hob_header_bytes": header, "requested_payload_bytes": count,
        "requested_hob_bytes": header + count,
    }


def compare(firmware, observations):
    extent = inspect_extent(firmware)
    series = json.loads(observations.read_bytes())
    require(series["stock_cap_sha256"] == stock_pei.stock.CAP_SHA
            and series["hob_guid"] == str(stock_pei.HOB)
            and series["stock_components"]["pe32"]["ffs_sha256"] == extent["ffs_sha256"],
            "Observation set is from another board or image")
    require(series["fixtures"]["control"]["code_sha256"] == IA32_CODE
            and series["fixtures"]["stock"]["added_ffs_sha256"] == [extent["ffs_sha256"]],
            "Expected an original control and the single stock PE32 addition")
    expected = {(condition, index) for condition in ("control", "stock") for index in (1, 2)}
    require(len(series["runs"]) == len(expected)
            and {(row["condition"], row["index"]) for row in series["runs"]} == expected,
            "Missing or duplicated cold-boot observation")
    rows = []
    positive_digests = set()
    for row in series["runs"]:
        chain = row["hob_list"]
        require(row["template_vars_sha256"] == VARS
                and row["code_sha256"] == series["fixtures"][row["condition"]]["code_sha256"]
                and chain["through_end"] and chain["qmp_readback_agrees"],
                "Missing complete boot inputs, logical END or physical readback")
        instances = []
        require(len(chain["matches"]) == (1 if row["condition"] == "stock" else 0),
                "Unexpected number of observed target HOBs")
        for item in chain["matches"]:
            # A PI GUID HOB may include padding. Credit the entire measured
            # post-header digest only when the stock request accounts for every byte.
            require(extent["requested_hob_bytes"] == item["pi_hob_length"]
                    and extent["requested_payload_bytes"] == item["post_header_bytes"],
                    "Observed extent contains unaccounted bytes")
            digest = item["post_header_sha256"]
            require(len(digest) == 64 and bytes.fromhex(digest).hex() == digest, "Invalid SHA-256")
            positive_digests.add(digest)
            instances.append({"effective_payload_bytes": item["post_header_bytes"],
                              "effective_payload_sha256": digest})
        rows.append({"cold_boot": row["name"], "target_count": len(instances), "instances": instances})
    require(len(positive_digests) == 1, "Independent cold starts have different target digests")
    return {"board": series["board"], "bios_version": series["bios_version"],
            "cap_sha256": series["stock_cap_sha256"], "hob_guid": series["hob_guid"],
            "original_pe32_allocation": extent, "cold_boots": rows}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path, help="original SE 0603 CAP or stock ZIP")
    parser.add_argument("observations", type=Path, help="ia32-results.json from run.py")
    parser.add_argument("--check", type=Path, help="compare the result with a saved SE report")
    parser.add_argument("--out", type=Path, help="write reproducible UTF-8 JSON")
    args = parser.parse_args()
    result = compare(args.firmware, args.observations)
    if args.check:
        require(result == json.loads(args.check.read_bytes()), "SE payload evidence differs")
        print("PASS original SE allocation and independently measured cold-boot payloads")
    if args.out:
        args.out.write_bytes((json.dumps(result, indent=2) + "\n").encode("utf-8"))
    elif not args.check:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

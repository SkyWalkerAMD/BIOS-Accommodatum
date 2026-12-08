"""Identify an A5709 image by its internal AMI firmware ID and factory bytes."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import zipfile


FACTORY_SHA = "c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1"
FACTORY_LENGTH = 67_112_960
FACTORY_REGIONS = ((0, "factory CAP"), (0x1000, "factory SPI payload"),
                   (0x1001000, "factory BIOS region"))
FIDS = re.compile(rb"\$FID\x04\x78\x00([A-Z][A-Z0-9]{4})\x00{4}")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def firmware_ids(data):
    records = []
    for match in FIDS.finditer(data):
        offset = match.start()
        fields = data[offset + 38:offset + 44]
        if not re.fullmatch(rb"[0-9]{2}\x00[0-9]{2}\x00", fields):
            continue
        records.append({"offset": hex(offset), "project": match[1].decode("ascii"),
                        "version": (fields[:2] + fields[3:5]).decode("ascii")})
    return records


def read_image(path, member):
    if member is None:
        return path.read_bytes()
    with zipfile.ZipFile(path) as container:
        matches = [entry for entry in container.infolist() if entry.filename == member]
        if len(matches) != 1:
            raise ValueError("Expected one matching ZIP member")
        return container.read(matches[0])


def identify(data, factory):
    if len(factory) != FACTORY_LENGTH or sha(factory) != FACTORY_SHA:
        raise ValueError("The reference must be the unmodified A5709 0603 CAP")
    records = firmware_ids(data)
    role = None
    for offset, label in FACTORY_REGIONS:
        if len(data) == len(factory) - offset and data == memoryview(factory)[offset:]:
            role = {"part": label, "offset_in_factory_cap": hex(offset)}
            break
    return {"bytes": len(data), "sha256": sha(data), "firmware_ids": records,
            "identical_factory_region": role, "board_string_present": b"Pro WS W890E-SAGE SE" in data,
            "flashback_name_present": b"A5709.CAP\0" in data}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("--factory", type=Path, required=True)
    parser.add_argument("--member", help="Read this precise ZIP member instead of the outer file")
    args = parser.parse_args()
    print(json.dumps(identify(read_image(args.image, args.member), args.factory.read_bytes()), indent=2))


if __name__ == "__main__":
    main()

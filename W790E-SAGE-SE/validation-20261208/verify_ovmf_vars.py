"""Cross-check the four completed NATIVE12 test boots using their OVMF pflash files."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import uuid


TEMPLATE_SHA256 = "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e"
VARIABLE_GUID = uuid.UUID("750e9d9d-f2d8-4e14-9b53-8923a7190461").bytes_le
VARIABLE_NAME = "AiTweakerPassword1904\0".encode("utf-16-le")
AUTH_HEADER = struct.Struct("<HBxI28xII16s")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def active_record(image, template):
    # The digest-pinned x86 template defines the FV and authenticated store headers.
    # EDK II x86 aligns each variable header to 4 bytes. Name and data are adjacent.
    store_start = struct.unpack_from("<H", template, 48)[0]
    store_length = struct.unpack_from("<I", template, store_start + 16)[0]
    cursor = (store_start + 28 + 3) & ~3
    limit = store_start + store_length
    require(len(image) == len(template) and image[:cursor] == template[:cursor],
            "Snapshot does not have the expected OVMF VARS layout")

    active = None
    while cursor < limit:
        if image[cursor:cursor + 2] == b"\xff\xff":
            require(image.count(b"\xff", cursor, limit) == limit - cursor,
                    "Unexpected data after the last variable")
            break
        require(cursor + AUTH_HEADER.size <= limit, "Truncated OVMF variable header")
        marker, state, attrs, name_len, data_len, guid = AUTH_HEADER.unpack_from(image, cursor)
        name_start = cursor + AUTH_HEADER.size
        data_start = name_start + name_len
        end = data_start + data_len
        require(marker == 0x55AA and name_len >= 2 and name_len % 2 == 0 and end <= limit,
                "Invalid OVMF variable extent")
        if guid == VARIABLE_GUID and image[name_start:data_start] == VARIABLE_NAME:
            # These are finalized, powered-off snapshots. Reject an ambiguous active state.
            if state == 0x3F:
                require(active is None and attrs == 3 and data_len == 128,
                        "Unexpected active NATIVE12 record count, attributes or size")
                active = image[data_start:end]
            else:
                require(state in (0x3C, 0x3D), "NATIVE12 variable update is incomplete")
        cursor = (end + 3) & ~3
    return active


def describe(record):
    if record is None:
        return {"state": "absent", "generation": None}
    require(record[:12] == b"AITWKP01\x01\x00\x80\x00" and
            hashlib.sha256(record[:96]).digest() == record[96:],
            "Invalid NATIVE12 record header or checksum")
    enabled, algorithm, rounds, generation = struct.unpack_from("<IIIQ", record, 12)
    require(enabled in (0, 1) and generation != 0, "Invalid record mode or generation")
    if enabled:
        require(algorithm == 1 and 600_000 <= rounds <= 2_000_000 and
                len(set(record[32:64])) > 1 and any(record[64:96]),
                "Enabled record failed its format checks")
        return {"state": "enabled", "generation": generation}
    require(algorithm == 0 and rounds == 0 and record[32:96] == bytes(64),
            "Cleared record still contains credential material or algorithm fields")
    return {"state": "cleared", "generation": generation, "credential_fields_zero": True}


def verify(template_path, run):
    template = template_path.read_bytes()
    require(digest(template) == TEMPLATE_SHA256, "Incorrect initial VARS template")
    require(active_record(template, template) is None, "Test template already contains a record")
    guest = json.loads((run / 'result.json').read_bytes())
    require(guest['result'] == 'PASS' and guest['executed_qemu_processes'] == 4 and
            guest['initial_vars_sha256'] == TEMPLATE_SHA256, "Incomplete four-boot guest report")
    expected_records = [('enabled', 2), ('cleared', 3), ('enabled', 4), ('enabled', 4)]
    boots = []
    previous = None
    before = TEMPLATE_SHA256
    for boot, (reported, expected) in enumerate(zip(guest['boots'], expected_records, strict=True), 1):
        image = (run / f'boot{boot}-after.fd').read_bytes()
        after = digest(image)
        require(reported['boot'] == boot and reported['qemu_exit'] == 33 and
                reported['vars_before_sha256'] == before and reported['vars_after_sha256'] == after,
                f"Snapshot or VARS handover differs from guest run at boot {boot}")
        record = active_record(image, template)
        fields = describe(record)
        require((fields['state'], fields['generation']) == expected,
                f"Unexpected active record after boot {boot}")
        if boot == 4:
            require(record == previous, "Re-enrolled record changed during the fourth boot")
        boots.append({"after_boot": boot, "vars_sha256": after, **fields})
        before = after
        previous = record
    require(before == guest['final_vars_sha256'] == digest((run / 'live-vars.fd').read_bytes()),
            "Final live VARS differs from the last snapshot")
    return {"status": "PASS", "initial_template_sha256": TEMPLATE_SHA256,
            "initial_state": "absent", "snapshots": boots,
            "re_enrolled_record_identical_after_boots_3_and_4": True}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", required=True, type=Path, help="pristine edk2-i386-vars.fd")
    parser.add_argument("--run", required=True, type=Path,
                        help="completed persistence run containing result.json and post-exit VARS snapshots")
    args = parser.parse_args()
    try:
        print(json.dumps(verify(args.template, args.run), indent=2))
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(1, f"VARS verification failed: {error}\n")


if __name__ == "__main__":
    main()

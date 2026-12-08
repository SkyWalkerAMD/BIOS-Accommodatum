"""Read active records from the local x86 OVMF authenticated-format variable store."""

import hashlib
import hmac
import struct
from uuid import UUID


STORE_GUID = UUID("aaf32c78-947b-439a-a180-2e144ec37792")
CREDENTIAL = ("W890SageAiTweakerCredential", UUID("f8cc3901-9791-5bd2-b99b-12f68c6b2168"))
SAMPLE = ("W890SageUiSample", UUID("f28fd585-e1c0-47b9-8b0f-17cc2a803652"))


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def active_variables(path):
    data = path.read_bytes()
    require(data[40:44] == b"_FVH", "Missing OVMF firmware volume")
    fv_size = struct.unpack_from("<Q", data, 32)[0]
    start = struct.unpack_from("<H", data, 48)[0]
    require(data[start:start + 16] == STORE_GUID.bytes_le, "Unsupported variable store format")
    end = start + struct.unpack_from("<I", data, start + 16)[0]
    require(end <= fv_size <= len(data), "Variable store exceeds firmware volume")
    require(data[start + 20:start + 22] == b"\x5a\xfe", "Unhealthy OVMF store header")
    cursor = start + 28
    result = {}
    while cursor + 60 <= end and data[cursor:cursor + 2] != b"\xff\xff":
        signature, state, _, attributes = struct.unpack_from("<HBBI", data, cursor)
        require(signature == 0x55AA, "Unexpected variable header signature")
        name_size, data_size = struct.unpack_from("<II", data, cursor + 36)
        name_start = cursor + 60
        value_start = name_start + name_size
        value_end = value_start + data_size
        require(name_size >= 2 and name_size % 2 == 0 and value_end <= end,
                "Invalid OVMF variable length")
        name_bytes = data[name_start:value_start]
        require(name_bytes.endswith(b"\x00\x00"), "Variable name lacks terminator")
        if state == 0x3F:  # VAR_ADDED; deleted or transitional copies are historical.
            name = name_bytes[:-2].decode("utf-16-le")
            guid = UUID(bytes_le=data[cursor + 44:cursor + 60])
            key = name, guid
            require(key not in result, "Duplicate active variable identity")
            result[key] = (attributes, data[value_start:value_end])
        cursor = (value_end + 3) & ~3
    return result


def verify_enabled(variables, password, generation):
    attributes, record = variables[CREDENTIAL]
    require(attributes == 3 and len(record) == 128, "Credential attributes or length")
    require(record[:8] == b"W890SPW1", "Credential magic")
    fields = struct.unpack_from("<HHIIIQ", record, 8)
    require(fields == (1, 128, 1, 1, 600000, generation), "Enabled record metadata")
    require(hashlib.sha256(record[:96]).digest() == record[96:], "Credential checksum")
    salt, verifier = record[32:64], record[64:96]
    require(len(set(salt)) > 1, "Degenerate credential salt")
    expected = hashlib.pbkdf2_hmac("sha256", password.encode("ascii"), salt, 600000, 32)
    require(hmac.compare_digest(expected, verifier), "Independent PBKDF2 verifier mismatch")
    return record


def verify_disabled(variables, generation):
    attributes, record = variables[CREDENTIAL]
    require(attributes == 3 and len(record) == 128 and record[:8] == b"W890SPW1",
            "Disabled credential header")
    require(struct.unpack_from("<HHIIIQ", record, 8) == (1, 128, 0, 0, 0, generation),
            "Disabled credential metadata")
    require(record[32:96] == bytes(64), "Disabled record still contains a verifier")
    require(hashlib.sha256(record[:96]).digest() == record[96:], "Disabled record checksum")
    return record

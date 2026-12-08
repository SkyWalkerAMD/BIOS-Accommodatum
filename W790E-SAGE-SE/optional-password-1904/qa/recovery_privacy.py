"""Check the factory recovery file and the privacy boundary of the W790E-SAGE SE 1904 CAP."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sys
from zipfile import ZipFile

from cryptography.hazmat.primitives.serialization import load_der_private_key
from cryptography.exceptions import UnsupportedAlgorithm

QA = Path(__file__).resolve().parent
FEATURE = QA.parent
BOARD = FEATURE.parent
REFERENCE = BOARD / "validation-20261208" if (BOARD / "validation-20261208").is_dir() else BOARD
sys.path.insert(0, str(REFERENCE / "native-menu"))
import firmware as fw

FILENAME = "PWW790SG.CAP"
STOCK_NAME = "Pro-WS-W790E-SAGE-SE-ASUS-1904.CAP"
CONTAINER = "9e21fd93-9c72-4c15-8c4b-e77f1db2d792"
OUTER = 0x3181000
MARKERS = {
    "absolute_host_paths": re.compile(rb"(?<![\w])(?:[a-z]:[\\/]|/(?:home|users|workspaces|private/tmp|mnt)/|\\\\[^\\/ \t]{1,60}\\)[^\x00\r\n\x7f]{2,180}", re.I),
    "mac_text": re.compile(rb"(?<![0-9a-f])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![0-9a-f])", re.I),
    "uuid_text": re.compile(rb"(?<![0-9a-f])[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?![0-9a-f])", re.I),
    "private_key_markers": re.compile(rb"-----BEGIN (?:[A-Z0-9 -]+ )?PRIVATE KEY-----|PuTTY-User-Key-File-[0-9]+|openssh-key-v1", re.I),
    "known_test_inputs": re.compile(rb"example1904[abc]"),
    "credential_bearing_urls": re.compile(rb"[a-z][a-z0-9+.-]*://[^\s/:@]+:[^\s/@]+@[^\s/]+", re.I),
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def members(data, start):
    """The complete FFS, including its header; aligned file order is preserved."""
    offset = start + fw.u16(data, start + 48)
    rows = []
    for guid, body in fw.ffs(data, start):
        end = offset + 24 + len(body)
        rows.append((guid, offset, data[offset:end]))
        offset = (end + 7) & ~7
    return rows


def one(rows, wanted):
    matches = [(at, data) for guid, at, data in rows if guid == wanted]
    fw.require(len(matches) == 1, "missing or duplicate module in board volume")
    return matches[0]


def nested(container):
    wrapped, = [section for kind, section in fw.sections(container[24:]) if kind == 2]
    return members(fw.unpack_lzma(wrapped), 16)


def module_parts(file):
    sections = list(fw.sections(file[24:]))
    if len(sections) == 1 and sections[0][0] == 2:
        sections = list(fw.sections(fw.unpack_lzma(sections[0][1])))
    pe, = [value[4:] for kind, value in sections if kind == 0x10]
    fw.require(pe[:2] == b"MZ", "expected PE32 payload")
    return pe, [(kind, value) for kind, value in sections if kind != 0x10]


def markers(data):
    # The matching values remain in process memory. Reports contain only counts.
    result = {name: set() for name in MARKERS}
    for encoding in (rb"[ -~]{5,}", rb"(?:[ -~]\x00){5,}"):
        wide = b"\\x00" in encoding
        for match in re.finditer(encoding, data):
            text = match[0][::2] if wide else match[0]
            for name, pattern in MARKERS.items():
                result[name].update(m[0].lower() for m in pattern.finditer(text))

    # Recognize actual unencrypted ASN.1 private keys in short- or long-length DER.
    keys = set()
    for match in re.finditer(rb"\x30(\x82..|\x81.|[\x00-\x7f])\x02\x01[\x00\x01]", data, re.S):
        encoded = match[1]
        length = int.from_bytes(encoded[1:] if encoded[0] & 128 else encoded, "big")
        start = match.start()
        end = start + 1 + len(encoded) + length
        if not 20 <= length <= 20000 or end > len(data):
            continue
        key = data[start:end]
        try:
            load_der_private_key(key, password=None)
        except (TypeError, ValueError, UnsupportedAlgorithm):
            continue
        keys.add(hashlib.sha256(key).digest())
    result["decodable_der_private_keys"] = keys
    return result


def credential_records(data):
    prefix = b"AITWKP01\x01\x00\x80\x00"
    count = 0
    for match in re.finditer(prefix, data):
        record = data[match.start():match.start()+128]
        if len(record) == 128 and hashlib.sha256(record[:96]).digest() == record[96:]:
            count += 1
    return count


def main():
    root = Path.cwd()
    local_baseline = BOARD / "artifacts/W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.review.bin"
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cap", type=Path, default=FEATURE / "candidate" / FILENAME)
    ap.add_argument("--recovery", type=Path, default=BOARD / "recovery-1904" / FILENAME)
    ap.add_argument("--stock-zip", type=Path, default=root / "local/BIOS-build-inputs/required-build-baselines.zip")
    ap.add_argument("--previous", type=Path, default=local_baseline if local_baseline.is_file() else
                    BOARD / "W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip")
    ap.add_argument("--out", type=Path, default=QA / "recovery-result.json")
    args = ap.parse_args()
    with ZipFile(args.stock_zip) as archive:
        matches = [x for x in archive.infolist() if not x.is_dir() and PurePosixPath(x.filename).name == STOCK_NAME]
        fw.require(len(matches) == 1, "factory filename must be unique in the build baseline archive")
        stock = archive.read(matches[0])
    fw.require(sha(stock) == fw.STOCK and args.recovery.read_bytes() == stock, "recovery differs from ASUS 1904")
    fw.require(args.cap.name == args.recovery.name == FILENAME and
               args.cap.resolve().parent != args.recovery.resolve().parent and not args.recovery.samefile(args.cap),
               "candidate and recovery must be separate identically named files")
    candidate = args.cap.read_bytes()
    baseline = fw.read_image(args.previous)
    record = json.loads((FEATURE / "readback.json").read_bytes())
    fw.require(sha(candidate) == record["sha256"] and len(candidate) == len(stock) == 67112960,
               "candidate must match the final CAP")
    stock_outer = members(stock, OUTER)
    prior_outer = members(baseline, OUTER)
    final_outer = members(candidate, OUTER)
    start, original = one(stock_outer, CONTAINER)
    current_start, packed = one(final_outer, CONTAINER)
    provider_at, provider = one(final_outer, fw.GUIDS["Provider"])
    slot_end = (start + len(original) + 7) & ~7
    pad_at = (start + len(packed) + 7) & ~7
    pad = candidate[pad_at:slot_end]
    fw.require(start == current_start and start < pad_at < slot_end <= provider_at,
               "unexpected container or Provider location")
    fw.require(len(pad) >= 24 and pad[:16] == b"\xff"*16 and pad[18] == 0xf0 and
               int.from_bytes(pad[20:23], "little") == len(pad) and pad[24:] == b"\xff"*(len(pad)-24),
               "container remainder must be an erased FFS pad")
    provider_end = provider_at + len(provider)
    a, b = memoryview(candidate), memoryview(stock)
    fw.require(a[:start] == b[:start] and a[slot_end:provider_at] == b[slot_end:provider_at] and
               a[provider_end:] == b[provider_end:] and b[provider_at:provider_end] == b"\xff"*len(provider),
               "unexpected content outside the original container and Provider slot")
    old_inner, final_inner = nested(original), nested(packed)
    fw.require([x[0] for x in old_inner] == [x[0] for x in final_inner], "nested files/order changed")
    differences = [left[0] for left, right in zip(old_inner, final_inner) if left[2] != right[2]]
    fw.require(sorted(differences) == sorted(fw.GUIDS[n] for n in ("Setup","AMITSE")), "unexpected nested FFS change")

    prior_inner = nested(one(prior_outer, CONTAINER)[1])
    counts = {}
    preloaded = credential_records(candidate)
    for name, guid in fw.GUIDS.items():
        final_file = provider if name == "Provider" else one(final_inner, guid)[1]
        prior_file = one(prior_outer if name == "Provider" else prior_inner, guid)[1]
        pe, metadata = module_parts(final_file)
        prior_pe, prior_metadata = module_parts(prior_file)
        fw.require(metadata == prior_metadata and sha(pe) == record["components"][name]["sha256"],
                   "candidate PE or non-PE module metadata mismatch")
        reference = markers(prior_pe)
        if name != "Provider":
            stock_pe, stock_metadata = module_parts(one(old_inner, guid)[1])
            fw.require(metadata == stock_metadata, "factory non-PE metadata changed")
            for key, values in markers(stock_pe).items():
                reference[key].update(values)
        findings = markers(pe)
        counts[name] = {k: len(v - reference[k]) for k, v in findings.items()}
        preloaded += credential_records(pe)
    fw.require(not preloaded and not any(n for row in counts.values() for n in row.values()),
               "privacy check requires local review (values withheld)")
    report = {
        "board": record["board"], "version": record["version"], "candidate_sha256": sha(candidate),
        "factory_filename": STOCK_NAME, "exact_factory_archive_matches": len(matches),
        "separate_recovery_byte_equal_to_factory": True, "recovery_bytes": len(stock), "recovery_sha256": sha(stock),
        "public_comparison_cap_sha256": sha(baseline), "whole_CAP_outside_two_ranges_equal_to_stock": True,
        "provider_slot_erased_in_stock": True, "container_tail_erased_padding": True,
        "nested_file_count": len(old_inner), "other_nested_files_byte_equal_to_stock": len(old_inner)-len(differences),
        "new_or_changed_modules": list(counts), "all_non_PE_module_sections_equal_to_public_baseline": True,
        "distinct_new_markers_relative_to_public_inputs": counts,
        "checksummed_password_records_in_CAP_or_changed_PEs": preloaded,
        "scope": "Compared vendor and previously public firmware, recognized markers and checksummed 1904 credential records. Unidentified opaque strings have no assigned identity.",
    }
    args.out.write_text(json.dumps(report, indent=2)+"\n", encoding="utf-8", newline="\n")
    print("PASS", record["sha256"], len(old_inner)-len(differences), "unchanged nested files; new marker count 0")


if __name__ == "__main__":
    main()

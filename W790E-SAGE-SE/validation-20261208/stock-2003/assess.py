"""Read the pinned ASUS Pro WS W790E-SAGE SE stock capsule, using only Python 3.11+."""

import argparse
from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import lzma
from pathlib import Path, PurePosixPath
import re
import struct
from uuid import UUID
import zipfile


CAP_HASH = {
    "1904": "aba26bf927de341f1859dd6b5f35645564d5aea104fb26bcc7b5a98bcd96b0b3",
    "2003": "a3af82847942227c11755db9ff5087cc4ef0f072ccfe421f1ed05d77446b5cc4",
}
ZIP_2003 = "d093fb2a045633eb7285a45606ea1548d9250982e266f7480193296ed8231845"
CAP_BYTES = 0x4001000
OUTER_FV = "4f1c52d3-d824-4d2a-a2f0-ec40c23c5916"
DXE_FV = "5c60f367-a505-419a-859e-2a4ff6ca6fe5"
DEFAULTS_FV = "fa4974fc-af1d-4e5d-bdc5-dacd6d27baec"
VOLUME_IMAGE = "9e21fd93-9c72-4c15-8c4b-e77f1db2d792"
NVAR_FILE = "cef5b9a3-476d-497f-9fdc-e98143e0422c"
EXTERNAL_DEFAULTS = "9221315b-30bb-46b5-813e-1b1bf4712bd3"
LZMA_GUID = "ee4e5898-3914-4259-9d6e-dc7bd79403cf"
MODULES = {
    "Setup": "899407d7-99fe-43d8-9a21-79ec328cac21",
    "AMITSE": "b1da0adf-4f77-4070-a88e-bffe1c60529a",
    "PasswordSupport": "af1450c2-70de-44d5-80b1-b90d44277990",
}
ARCH_AND_HII = {
    "Variable Architectural": "1e5668e2-8481-11d4-bcf1-0080c73c8881",
    "Variable Write Architectural": "6441f818-6362-4e44-b570-7dba31dd2453",
    "HII Database": "ef9fc172-a1b2-4693-b327-6d32fc416042",
    "HII String": "0fd96974-23aa-4cdc-b9cb-98d17750322a",
    "HII Config Routing": "587e72d7-cc50-4f79-8209-ca291fc1a10f",
}
QUESTION_OPS = {5, 6, 7, 8, 12, 15, 26, 27, 28, 35}
MANAGEMENT_IDS = {0xffe0, 0xffe1}


def check(condition, detail):
    if not condition:
        raise ValueError(detail)


def one(items, label):
    values = list(items)
    check(len(values) == 1, f"Expected one {label}, found {len(values)}")
    return values[0]


def uint(data, offset, width):
    check(0 <= offset <= len(data) - width, "Integer outside bounded object")
    return int.from_bytes(data[offset:offset + width], "little")


def guid(data, offset=0):
    return str(UUID(bytes_le=data[offset:offset + 16]))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_stock(path, version):
    if zipfile.is_zipfile(path):
        if version == "2003":
            with path.open("rb") as source:
                check(hashlib.file_digest(source, "sha256").hexdigest() == ZIP_2003,
                      "Unexpected ASUS 2003 ZIP SHA-256")
        name = f"Pro-WS-W790E-SAGE-SE-ASUS-{version}.CAP"
        with zipfile.ZipFile(path) as archive:
            member = one((m for m in archive.infolist() if PurePosixPath(m.filename).name == name), name)
            check(member.file_size == CAP_BYTES, "Unexpected CAP size in ZIP")
            data = archive.read(member)
    else:
        check(path.stat().st_size == CAP_BYTES, "Unexpected capsule size")
        data = path.read_bytes()
    check(sha(data) == CAP_HASH[version], f"Unexpected SE {version} CAP SHA-256")
    check(uint(data, 16, 4) == 4096 and uint(data, 24, 4) == len(data), "Invalid capsule header")
    return data


@dataclass
class FirmwareFile:
    kind: int
    data: bytes


def volume(data, name):
    """Resolve the FV's extended-header name and enumerate its aligned FFS records."""
    bases = []
    for hit in re.finditer(b"_FVH", data):
        base = hit.start() - 40
        if base < 0 or base + 56 > len(data):
            continue
        ext = uint(data, base + 52, 2)
        if ext and data[base + ext:base + ext + 16] == UUID(name).bytes_le:
            bases.append(base)
    base = one(bases, f"named FV {name}")
    size = uint(data, base + 32, 8)
    blob = data[base:base + size]
    header = uint(blob, 48, 2)
    check(len(blob) == size and 56 <= header <= size and header % 2 == 0, "Invalid FV bounds")
    check(sum(struct.unpack_from(f"<{header // 2}H", blob)) % 65536 == 0, "FV header checksum")
    cursor = (header + 7) & ~7
    files = {}
    total = 0
    while cursor + 24 <= size and blob[cursor:cursor + 24] != b"\xff" * 24:
        head = blob[cursor:cursor + 24]
        length = uint(head, 20, 3)
        check(24 <= length < 0xffffff and cursor + length <= size, "Invalid stock FFS bounds")
        check((sum(head) - head[17] - head[23]) % 256 == 0, "FFS header checksum")
        body = blob[cursor + 24:cursor + length]
        if head[19] & 0x40:
            check((sum(body) + head[17]) % 256 == 0, "FFS data checksum")
        else:
            check(head[17] == 0xaa, "Invalid fixed FFS checksum")
        if head[18] != 0xf0:  # Padding FFS can repeat their GUID.
            key = guid(head)
            check(key not in files, f"Duplicate non-padding FFS {key}")
            files[key] = FirmwareFile(head[18], body)
        cursor = (cursor + length + 7) & ~7
        total += 1
    tail = blob[cursor:]
    check(cursor <= size and tail.count(0xff) == len(tail), "Non-erased FV tail")
    return files, {"name_guid": name, "bytes": size, "ffs_including_pad": total,
                   "erased_tail_bytes": len(tail)}, base


def sections(data):
    """Walk stock sections; recursively open the board's LZMA GUID-defined section."""
    cursor = 0
    while cursor < len(data):
        size = uint(data, cursor, 3)
        kind = data[cursor + 3]
        header = 4
        if size == 0xffffff:
            size = uint(data, cursor + 4, 4)
            header = 8
        check(header <= size <= len(data) - cursor, "Unexpected section extent")
        item = data[cursor:cursor + size]
        if kind == 2:
            check(guid(item, header) == LZMA_GUID, "Unexpected encapsulation GUID")
            start = uint(item, header + 16, 2)
            check(header + 20 <= start < size, "Invalid GUID-defined section header")
            payload = item[start:]
            expected = uint(payload, 5, 8)
            check(0 < expected <= CAP_BYTES, "Unexpected LZMA expansion")
            inner = lzma.decompress(payload, format=lzma.FORMAT_ALONE)
            check(len(inner) == expected, "LZMA expanded size mismatch")
            yield from sections(inner)
        else:
            yield kind, item[header:]
        cursor = (cursor + size + 3) & ~3


def hii_resource(pe, module_guid):
    """Follow the PE resource directory to HII / 1 / 1033; never scan executable strings."""
    check(pe[:2] == b"MZ", "Invalid DOS signature")
    coff = uint(pe, 0x3c, 4)
    check(pe[coff:coff + 6] == b"PE\0\0\x64\x86", "Expected x64 PE image")
    opt = coff + 24
    check(uint(pe, opt, 2) == 0x20b and uint(pe, opt + 108, 4) > 2, "Missing PE32+ resources")
    first = opt + uint(pe, coff + 20, 2)
    pe_sections = {}
    for index in range(uint(pe, coff + 6, 2)):
        offset = first + 40 * index
        name = pe[offset:offset + 8].rstrip(b"\0")
        if name in (b".text", b".rsrc"):
            virtual, rva, raw_size, start = struct.unpack_from("<4I", pe, offset + 8)
            check(name not in pe_sections and start + raw_size <= len(pe) and virtual <= raw_size,
                  "Invalid named PE section")
            pe_sections[name] = (rva, pe[start:start + virtual])
    rva, resource = pe_sections[b".rsrc"]
    directory_rva, directory_size = struct.unpack_from("<II", pe, opt + 112 + 16)
    start = directory_rva - rva
    check(0 <= start < len(resource) and directory_size <= len(resource) - start, "Resource directory bounds")
    directory = resource[start:start + directory_size]
    relative = 0
    for depth, target in enumerate(("HII", 1, 1033)):
        named, numbered = struct.unpack_from("<HH", directory, relative + 12)
        matches = []
        for i in range(named + numbered):
            key, value = struct.unpack_from("<II", directory, relative + 16 + 8 * i)
            if key & 0x80000000:
                pos = key & 0x7fffffff
                length = uint(directory, pos, 2)
                key = directory[pos + 2:pos + 2 + length * 2].decode("utf-16-le")
            if key == target:
                matches.append(value)
        child = one(matches, f"HII resource node {target}")
        check(bool(child & 0x80000000) == (depth < 2), "Unexpected PE resource node kind")
        relative = child & 0x7fffffff
    data_rva, length = struct.unpack_from("<II", directory, relative)
    start = data_rva - rva
    check(0 <= start <= len(resource) - length, "Resource data outside PE section")
    bundle = resource[start:start + length]
    check(guid(bundle) == module_guid, "HII package list/driver GUID mismatch")
    limit = uint(bundle, 16, 4)
    check(20 <= limit <= len(bundle) and not any(bundle[limit:]), "Invalid package-list length/padding")
    pos = 20
    packages = []
    while pos < limit:
        size = uint(bundle, pos, 3)
        check(4 <= size <= limit - pos, "Invalid HII package bounds")
        packages.append((bundle[pos + 3], bundle[pos:pos + size]))
        pos += size
    check(packages[-1] == (0xdf, b"\x04\0\0\xdf"), "Missing terminal HII package")
    return packages, sha(pe_sections[b".text"][1])


def english(packages):
    pack = one((p for kind, p in packages if kind == 4 and p[46:52] == b"en-US\0"), "en-US package")
    cursor = uint(pack, 8, 4)
    check(cursor == uint(pack, 4, 4) == 52, "Unexpected stock English string header")
    strings = {0: ""}
    while cursor < len(pack) - 1:
        check(pack[cursor] == 0x14, "Unsupported stock English string block")
        start = cursor + 1
        cursor = start
        while cursor + 2 <= len(pack) and pack[cursor:cursor + 2] != b"\0\0":
            cursor += 2
        check(cursor + 2 <= len(pack), "Unterminated HII string")
        strings[len(strings)] = pack[start:cursor].decode("utf-16-le")
        cursor += 2
    check(cursor == len(pack) - 1 and pack[cursor] == 0, "Missing HII string END")
    return strings


def setup_forms(pack, strings):
    forms, stores, questions, scopes, formsets = {}, {}, [], [], []
    form = None
    cursor = 4
    records = 0
    while cursor < len(pack):
        op, flags = struct.unpack_from("<BB", pack, cursor)
        length = flags & 0x7f
        check(2 <= length <= len(pack) - cursor, "Invalid IFR record length")
        r = pack[cursor:cursor + length]
        if flags & 0x80:
            scopes.append(form)
        if op == 0x29:  # END restores the containing form, including nested conditions.
            check(length == 2 and scopes and not flags & 0x80, "Unbalanced IFR END")
            form = scopes.pop()
        elif op == 0x0e:
            formsets.append(guid(r, 2))
        elif op == 1:
            form, title = struct.unpack_from("<HH", r, 2)
            check(flags & 0x80 and form not in forms, "Unexpected FORM")
            forms[form] = strings[title]
        elif op in (0x24, 0x26):
            if op == 0x24:
                key, store_bytes = struct.unpack_from("<HH", r, 18)
                vendor, name = guid(r, 2), r[22:]
            else:
                key, store_bytes = uint(r, 2, 2), uint(r, 24, 2)
                vendor, name = guid(r, 4), r[26:]
            check(key not in stores and name.endswith(b"\0"), "Invalid IFR store declaration")
            stores[key] = {"name": name[:-1].decode("ascii"), "guid": vendor, "bytes": store_bytes}
        elif op in QUESTION_OPS:
            check(form is not None, "Question outside a FORM")
            token, _, qid, store = struct.unpack_from("<4H", r, 2)
            question = {"op": op, "form": form, "id": qid, "store": store, "prompt": strings[token]}
            if op == 15 and length >= 15:
                question["target"] = uint(r, 13, 2)
                if length >= 33:
                    question["target_formset"] = guid(r, 17)
            questions.append(question)
        cursor += length
        records += 1
    check(not scopes and form is None, "Unclosed IFR scope")
    formset = one(formsets, "Setup formset")
    security = one((i for i, title in forms.items() if title == "Security"), "Security form")
    root = one((i for i, title in forms.items() if title == "Ai Tweaker"), "Ai Tweaker form")
    local = [q for q in questions if q.get("target") in forms
             and q.get("target_formset", formset) in (formset, str(UUID(int=0)))]
    reached, pending = set(), [root]
    while pending:
        form = pending.pop()
        if form not in reached:
            reached.add(form)
            pending.extend(q["target"] for q in local if q["form"] == form)
    tree_questions = [q for q in questions if q["form"] in reached]
    store_counts = Counter(q["store"] for q in tree_questions)
    entries = [q for q in questions if q["form"] == security and q["op"] in (8, 12)]
    reserved_ids = sorted(MANAGEMENT_IDS & {q["id"] for q in questions})
    native_roles = {(q["op"], q["prompt"]) for q in entries}
    check(native_roles == {(op, role) for op in (8, 12) for role in ("User Password", "Administrator Password")}
          and len(entries) == 4, "Unexpected stock Security questions")
    check(not reserved_ids, "Management question ID collision in stock Setup IFR")
    check(not any(q["op"] == 8 for q in tree_questions), "Unexpected Ai Tweaker PASSWORD opcode")
    incoming = [q for q in local if q["form"] not in reached and q["target"] in reached]
    selected_ids = (set(store_counts) | {q["store"] for q in entries}) - {0}
    check(selected_ids <= stores.keys(), "Referenced VarStore missing from Setup IFR")
    selected = {v["name"]: {"ifr_id": hex(k), "guid": v["guid"], "bytes": v["bytes"]}
                for k, v in stores.items() if k in selected_ids or v["name"] == "Setup"}
    report = {
        "forms_package_sha256": sha(pack), "formset_guid": formset, "form_count": len(forms), "ifr_opcodes": records,
        "security_form": hex(security), "ai_tweaker_form": hex(root),
        "security_entries": [{"opcode": "ACTION" if q["op"] == 12 else "PASSWORD", "prompt": q["prompt"],
                              "question_id": hex(q["id"]), "varstore_id": hex(q["store"])} for q in entries],
        "management_ids_free_in_setup_ifr": [hex(k) for k in sorted(MANAGEMENT_IDS)],
        "local_ref_forms_including_root": len(reached), "reachable_question_descriptors": len(tree_questions),
        "reachable_password_opcodes": 0,
        "reachable_descriptors_by_store": {hex(k): v for k, v in sorted(store_counts.items())},
        "incoming_local_refs": [{"from_form": hex(q["form"]), "to_form": hex(q["target"]), "prompt": q["prompt"]}
                                for q in incoming],
    }
    return report, selected


def stock_defaults(files, inner, selected):
    primary = files[NVAR_FILE]
    check(primary.kind == 1 and primary.data.startswith(b"NVAR"), "Missing NVAR raw FFS")
    block = primary.data
    size = uint(block, 4, 2)
    check(23 <= size <= len(block) and block[9:23] == b"\x83\0StdDefaults\0", "Unexpected StdDefaults header")
    check(guid(block, len(block) - 16) == "4599d26f-1a11-49b8-b91f-858745cff824",
          "StdDefaults root vendor GUID mismatch")
    defaults = block[23:size]
    external = one((b for k, b in sections(inner[EXTERNAL_DEFAULTS].data) if k == 0x19), "external defaults raw section")
    check(external[:size] == block[:size], "Two factory StdDefaults records disagree")
    by_name = {}
    cursor = 0
    max_guid = 0
    while defaults[cursor:cursor + 4] == b"NVAR":
        length = uint(defaults, cursor + 4, 2)
        check(12 <= length <= len(defaults) - cursor, "NVAR entry extent")
        entry = defaults[cursor:cursor + length]
        check(entry[6:10] == b"\xff\xff\xff\x83", "Unexpected default NVAR header")
        index = entry[10]
        max_guid = max(max_guid, index)
        end_name = entry.index(0, 11)
        name = entry[11:end_name].decode("ascii")
        check(name not in by_name, "Duplicate stock default name")
        by_name[name] = (guid(defaults, len(defaults) - (index + 1) * 16), len(entry) - end_name - 1)
        cursor += length
    gap = len(defaults) - (max_guid + 1) * 16 - cursor
    check(gap >= 0 and defaults[cursor:cursor + gap] == b"\xff" * gap, "Unexpected NVAR GUID table")
    for name, declared in selected.items():
        check(by_name.get(name) == (declared["guid"], declared["bytes"]), f"IFR/StdDefaults mismatch for {name}")
    matches = sorted(name for name in by_name if name.startswith("AiTweakerPassword"))
    check(not matches, "Independent stock credential default found")
    return {"factory_record_sha256": sha(block[:size]), "named_factory_defaults": len(by_name),
            "external_defaults_record_matches": True, "ifr_stores_matched_by_name_guid_size": selected,
            "independent_AiTweakerPassword_prefixed_factory_defaults": matches}


def dependency(expr):
    # These stock DEPEX sections contain PUSH GUIDs followed by only AND and END.
    cursor, guids = 0, []
    while expr[cursor:cursor + 1] == b"\x02":
        guids.append(guid(expr, cursor + 1))
        cursor += 17
    check(guids and expr[cursor:] == b"\x03" * (len(guids) - 1) + b"\x08", "Unexpected stock DEPEX expression")
    return {"sha256": sha(expr), "protocols_required_by_and": len(guids),
            "identified_protocols": [name for name, g in ARCH_AND_HII.items() if g in guids]}


def assess(path, version):
    capsule = load_stock(path, version)
    outer, outer_info, outer_base = volume(capsule, OUTER_FV)
    container = outer[VOLUME_IMAGE]
    check(container.kind == 0x0b, "Expected DXE volume image file")
    dxe = one((b for k, b in sections(container.data) if k == 0x17), "embedded FV image section")
    inner, inner_info, inner_base = volume(dxe, DXE_FV)
    check(inner_base == 0 and inner_info["bytes"] == len(dxe), "Nested FV boundary mismatch")
    nvar, _, _ = volume(capsule, DEFAULTS_FV)
    modules, hii_packages, english_strings = {}, {}, {}
    for name, ffs_guid in MODULES.items():
        file = inner[ffs_guid]
        check(file.kind == 7, f"{name} is not a DXE driver")
        parts = list(sections(file.data))
        pe = one((b for k, b in parts if k == 0x10), f"{name} PE32 section")
        packages, text_digest = hii_resource(pe, ffs_guid)
        hii_packages[name], english_strings[name] = packages, english(packages)
        deps = [b for k, b in parts if k == 0x13]
        check(len(deps) <= 1, f"Ambiguous {name} DEPEX")
        modules[name] = {"ffs_guid": ffs_guid, "pe_bytes": len(pe), "pe_sha256": sha(pe),
                         "text_sha256": text_digest, "depex": dependency(deps[0]) if deps else None}
    required = modules["Setup"]["depex"]["identified_protocols"]
    check(set(required) == set(ARCH_AND_HII), "Setup variable/HII prerequisites differ")
    setup_ifr = one((p for k, p in hii_packages["Setup"] if k == 2), "Setup forms package")
    hii, selected = setup_forms(setup_ifr, english_strings["Setup"])
    prompt = one((token for token, value in english_strings["AMITSE"].items()
                  if value == "Enter AiTweaker Password"), "AMITSE AiTweaker English prompt")
    hii["amitse_prompt_token"] = hex(prompt)
    provider = "8b4e0d52-28b5-4d1f-b4bc-750e9d9d1904"
    check(provider not in outer and provider not in inner, "NATIVE12 provider FFS found in a stock DXE volume")
    return {
        "cap_sha256": CAP_HASH[version], "bytes": len(capsule),
        "integration": {"outer_fv": {**outer_info, "cap_offset": hex(outer_base)},
                        "volume_image_ffs": VOLUME_IMAGE, "nested_fv": inner_info,
                        "stock_contains_native12_provider_in_reviewed_volumes": False,
                        "modules": modules},
        "hii": hii, "storage": stock_defaults(nvar, inner, selected),
    }


def comparison(older, newer):
    same = {}
    old_modules, new_modules = (x["integration"]["modules"] for x in (older, newer))
    for key, module in old_modules.items():
        same[key] = {"stock_1904_pe_sha256": module["pe_sha256"],
                     "pe_identical": module["pe_sha256"] == new_modules[key]["pe_sha256"],
                     "text_identical": module["text_sha256"] == new_modules[key]["text_sha256"]}
    a, b = older["hii"], newer["hii"]
    return {
        "stock_1904_cap_sha256": older["cap_sha256"], "modules": same,
        "stock_1904_forms_package_sha256": a["forms_package_sha256"],
        "forms_package_identical": a["forms_package_sha256"] == b["forms_package_sha256"],
        "same_security_and_ai_tweaker_form_ids": all(a[k] == b[k] for k in ("security_form", "ai_tweaker_form")),
        "stock_1904_local_ref_forms": a["local_ref_forms_including_root"],
        "stock_1904_reachable_question_descriptors": a["reachable_question_descriptors"],
        "selected_factory_store_layouts_identical": (older["storage"]["ifr_stores_matched_by_name_guid_size"] ==
                                                    newer["storage"]["ifr_stores_matched_by_name_guid_size"]),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--capsule", type=Path, required=True, help="SE 2003 stock CAP or official ZIP")
    parser.add_argument("--compare-1904", type=Path, help="optional SE 1904 stock CAP or ZIP containing it")
    parser.add_argument("--out", type=Path, help="write UTF-8 JSON; defaults to standard output")
    args = parser.parse_args()
    current = assess(args.capsule, "2003")
    result = {"board": "ASUS Pro WS W790E-SAGE SE", "scope": "stock capsule static port assessment",
              "stock_2003": current}
    if args.compare_1904:
        result["comparison_with_same_board_stock_1904"] = comparison(assess(args.compare_1904, "1904"), current)
    result["tested_2003_runtime"] = False
    result["built_2003_password_image"] = False
    data = json.dumps(result, indent=2, ensure_ascii=False) + "\n"
    if args.out:
        inputs = {p.resolve() for p in (args.capsule, args.compare_1904, Path(__file__)) if p}
        check(args.out.suffix.lower() == ".json", "Output must be a JSON file")
        check(args.out.resolve() not in inputs and
              (not args.out.exists() or not any(args.out.samefile(p) for p in inputs)), "Output path overlaps input")
        args.out.write_bytes(data.encode("utf-8"))
    else:
        print(data, end="")


if __name__ == "__main__":
    main()

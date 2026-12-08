"""Inspect native navigation and credential declarations in the stock SE 0603 CAP."""
import argparse
import importlib.util
import json
import lzma
from pathlib import Path
import struct
import sys
import zipfile


def baseline():
    board = Path(__file__).resolve().parents[2]
    for directory in (board / "0603-menu", board):
        script = directory / "verify-stock.py"
        if script.is_file():
            spec = importlib.util.spec_from_file_location("w890_stock", script)
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
    raise FileNotFoundError("The board's 0603-menu/verify-stock.py is required")


def word(item, offset):
    return struct.unpack_from("<H", item, offset)[0]


def form_items(forms):
    parents = []
    offset = 4
    while offset < len(forms):
        opcode, header = forms[offset:offset + 2]
        size = header & 0x7f
        if not 2 <= size <= len(forms) - offset:
            raise ValueError("Invalid IFR length")
        item = forms[offset:offset + size]
        offset += size
        if opcode == 0x29:  # EFI_IFR_END
            if not parents:
                raise ValueError("Unexpected end of IFR scope")
            parents.pop()
        else:
            yield parents, item
            if header & 0x80:
                parents.append(item)
    if parents:
        raise ValueError("Unclosed IFR scope")


def hex_id(value):
    return f"0x{value:04x}"


def inspect(stock, firmware):
    package, profile = stock.package_profile(*stock.stock_drivers(firmware))
    parts = list(stock.packages(package))
    english = next(part for part in parts if part[3] == 4 and part[46:52] == b"en-US\0")
    refs, controls, roles, options, settings = [], [], [], [], []
    tokens = set()
    scope_names = {0x0a: "SUPPRESS_IF", 0x19: "GRAY_OUT_IF", 0x1e: "DISABLE_IF"}
    form_opcodes = {0x1d: "REFRESH", 0x60: "SECURITY", 0x62: "REFRESH_ID"}
    counts = dict.fromkeys(form_opcodes.values(), 0)
    for parents, item in form_items(parts[0]):
        form = next((word(p, 2) for p in reversed(parents) if p[0] == 1), None)
        opcode = item[0]
        if opcode in form_opcodes:
            counts[form_opcodes[opcode]] += 1
        entry = None
        if opcode == 0x0f and len(item) >= 15 and word(item, 13) in (0x2713, 0x271d):
            entry = {"from": hex_id(form), "to": hex_id(word(item, 13))}
            refs.append(entry)
        elif form == 0x271d and opcode in (0x08, 0x0c) and word(item, 6) in (0x17, 0x18, 0x271e, 0x271f):
            entry = {"opcode": "PASSWORD" if opcode == 0x08 else "ACTION"}
            controls.append(entry)
        elif form == 0x2712 and opcode == 0x03 and word(item, 2) == 0x001b:
            entry = {"label": word(item, 6)}
            tokens.add(entry["label"])
            roles.append(entry)
        elif form == 0x2713 and opcode == 0x05 and word(item, 6) == 0x2c28:
            entry = {"form": hex_id(form), "opcode": "ONE_OF", "options": options}
            settings.append(entry)
        elif form == 0x2713 and opcode == 0x09 and parents[-1][0] == 0x05 and word(parents[-1], 6) == 0x2c28:
            if item[5] != 0:  # EFI_IFR_TYPE_NUM_SIZE_8
                raise ValueError("Unexpected option value type")
            options.append({"label": word(item, 2), "value": item[6]})
            tokens.add(word(item, 2))
        if entry is None:
            continue
        entry["title"] = word(item, 2)
        entry["conditions"] = [scope_names[p[0]] for p in parents if p[0] in scope_names]
        tokens.add(entry["title"])
        if opcode != 0x03:  # EFI_IFR_TEXT has no question header.
            entry["question_id"] = hex_id(word(item, 6))
            entry["question_flags"] = f"0x{item[12]:02x}"
            entry["callback"] = bool(item[12] & 4)
    if len(refs) != 2 or len(roles) != 2 or len(controls) != 4 or len(settings) != 1 or len(options) != 4:
        raise ValueError("Expected SE 0603 navigation, role labels, password controls and reversible setting")
    strings = stock.english_tokens(english, tokens)
    for entry in refs + controls + roles + settings + options:
        for key in ("title", "label"):
            if key in entry:
                entry[key] = strings[entry[key]]
    return {
        "model": profile["model"], "version": profile["version"],
        "evidence": "static declarations read from hash-verified stock Setup HII forms and en-US strings",
        "cap_sha256": profile["cap_sha256"],
        "setup_ffs_guid": str(stock.SETUP_GUID), "setup_pe_sha256": profile["setup_pe_sha256"],
        "amitse_ffs_guid": str(stock.TSE_GUID), "amitse_pe_sha256": profile["amitse_pe_sha256"],
        "setup_formset_guid": str(stock.FORMSET), "hii_package_list_sha256": profile["hii_package_list_sha256"],
        "forms_sha256": profile["forms_sha256"], "forms_opcode_counts": counts, "native_references": refs,
        "main_access_level_text": roles, "security_platform_controls": controls,
        "ai_tweaker_setting": settings[0],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path, help="original 0603 CAP or ZIP containing it")
    parser.add_argument("--check", type=Path, help="compare the readback with a recorded JSON report")
    args = parser.parse_args()
    try:
        result = inspect(baseline(), args.firmware)
        if args.check:
            if json.loads(args.check.read_text(encoding="utf-8-sig")) != result:
                raise ValueError("Recorded interface report differs from the stock readback")
            print("PASS stock 0603 navigation, role labels, platform controls and Ai Tweaker setting")
        else:
            sys.stdout.buffer.write((json.dumps(result, indent=2) + "\n").encode("ascii"))
    except (OSError, ValueError, IndexError, StopIteration, struct.error, zipfile.BadZipFile, lzma.LZMAError) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()

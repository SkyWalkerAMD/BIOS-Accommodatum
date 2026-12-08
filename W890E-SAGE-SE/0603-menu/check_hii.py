"""Compare the library's HII output with the forms and strings in the stock CAP."""
import argparse
import ctypes as C
import hashlib
from importlib import import_module
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from build_component import build_library
from build_support import SCRATCH, environment, find_zig

stock = import_module("verify-stock")
require = stock.require
U8 = C.c_uint8
U16 = C.c_uint16
Size = C.c_size_t


def transform(dll, original):
    func = dll.w890_menu_package
    func.argtypes = [C.POINTER(U8), Size, C.POINTER(U8), Size, C.POINTER(Size), C.POINTER(U16)]
    func.restype = C.c_int
    source = (U8 * len(original)).from_buffer_copy(original)
    written = Size()
    tokens = (U16 * 6)()
    require(func(source, len(source), None, 0, C.byref(written), tokens) == 1,
            "Stock package size query failed")
    capacity = written.value
    require(len(source) < capacity < 2 * len(source), "Unexpected output size")
    out = (U8 * capacity)()
    require(func(source, len(source), out, capacity - 1, C.byref(written), tokens) == 0,
            "Short output was accepted")
    require(not any(out), "Short output was partially modified")
    require(func(source, len(source), out, capacity, C.byref(written), tokens) == 1
            and written.value == capacity, "Library could not build the HII package")
    updated, generated_tokens = bytes(out), tuple(tokens)
    # Change a byte inside the original formset and try the size query again.
    source[26] ^= 1
    require(func(source, len(source), None, 0, C.byref(written), tokens) == 0,
            "Altered stock forms were accepted")
    return updated, generated_tokens


def check_forms(before, after, tokens):
    stack, actions, retained = [], [], bytearray()
    pos = 4
    while pos < len(after):
        kind, flags = after[pos:pos + 2]
        size = flags & 0x7f
        require(2 <= size <= len(after) - pos, "Malformed generated IFR")
        item = after[pos:pos + size]
        pos += size
        page = stack[-1] if stack else None
        if kind == 1:
            page = stock.u16(item, 2)
        if kind == 0x0c and len(item) == 15 and stock.u16(item, 6) in (0xffd0, 0xffd1, 0xffd2):
            qid = stock.u16(item, 6)
            index = 2 * (qid - 0xffd0)
            require(page == 0x271d and flags == 15, "New action outside the stock Security page")
            require(struct.unpack_from("<HH", item, 2) == tokens[index:index + 2]
                    and item[8:] == bytes.fromhex("0000ffff040000"),
                    "Invalid ACTION strings, varstore or callback flag")
            actions.append(qid)
        else:
            retained.extend(item)
        if flags & 0x80:
            stack.append(page)
        if kind == 0x29:
            require(stack, "Unmatched END in generated forms")
            stack.pop()
    require(not stack and actions == [0xffd0, 0xffd1, 0xffd2], "Unexpected Security action set")
    require(retained == before[4:] and len(after) == len(before) + 45,
            "An original IFR opcode changed")
    return [f"0x{qid:04x}" for qid in actions]


def added_strings(part, wanted):
    # Decode the string IDs independently. Original blocks may be sparse and
    # different languages need not end on the same ID.
    pos = struct.unpack_from("<I", part, 8)[0]
    token = 1
    found = {}
    while pos < len(part):
        start = pos
        kind = part[pos]
        pos += 1
        if kind == 0:
            require(pos == len(part), "Unexpected data after last string block")
            break
        if kind in (0x14, 0x15, 0x16, 0x17):
            if kind in (0x15, 0x17):
                pos += 1
            count = 1
            if kind in (0x16, 0x17):
                count = stock.u16(part, pos)
                pos += 2
            for _ in range(count):
                begin = pos
                while pos + 2 <= len(part) and part[pos:pos + 2] != b"\0\0":
                    pos += 2
                require(pos + 2 <= len(part), "Unterminated string")
                if token in wanted:
                    found[token] = part[begin:pos].decode("utf-16-le")
                pos += 2
                token += 1
        elif kind == 0x20:  # DUPLICATE
            require(token not in wanted, "New text unexpectedly refers to an old string")
            token += 1
            pos += 2
        elif kind in (0x21, 0x22):  # SKIP2, SKIP1
            width = 2 if kind == 0x21 else 1
            token += int.from_bytes(part[pos:pos + width], "little")
            pos += width
        elif kind in (0x30, 0x31, 0x32):  # EXT1, EXT2, EXT4
            width = {0x30: 1, 0x31: 2, 0x32: 4}[kind]
            size = int.from_bytes(part[pos + 1:pos + 1 + width], "little")
            require(size >= 2 + width, "Invalid string block extension length")
            pos = start + size
        else:
            raise ValueError(f"Unsupported stock string encoding {kind:#x}")
    require(set(found) == set(wanted) and all(found.values()), "Missing new menu text")
    return [found[t] for t in wanted]


def compare(original, updated, tokens):
    require(original[:16] == updated[:16] and struct.unpack_from("<I", updated, 16)[0] == len(updated),
            "Unexpected package-list identity or length")
    require(len(set(tokens)) == 6 and all(tokens), "Duplicate or null new string ID")
    before = list(stock.packages(original))
    after = list(stock.packages(updated))
    require([p[3] for p in before] == [p[3] for p in after], "HII package order changed")
    languages, english, keywords = [], [], []
    for old, new in zip(before, after):
        if old[3] == 2:
            actions = check_forms(old, new, tokens)
        elif old[3] == 4:
            lang = old[46:old.index(0, 46)].decode("ascii")
            if lang.startswith("x-"):
                require(old == new, "Keyword package changed")
                keywords.append(lang)
                continue
            require(old[3:-1] == new[3:len(old) - 1] and old[-1] == 0,
                    "Stock language header or string blocks changed")
            strings = added_strings(new, tokens)
            languages.append(lang)
            if lang == "en-US":
                english = strings
        else:
            require(old == new, "Non-forms, non-string package changed")
    require(len(languages) == 9 and keywords == ["x-UEFI-AMI"], "Unexpected language set")
    return {
        "status": "PASS", "stock_hii_package_sha256": stock.sha(original),
        "generated_hii_package_sha256": stock.sha(updated), "generated_bytes": len(updated),
        "original_ifr_byte_identical_after_removing_added_actions": True,
        "original_string_blocks_preserved": True, "keyword_packages_byte_identical": keywords,
        "actions_in_stock_security_form": actions, "new_string_ids": [f"0x{t:04x}" for t in tokens],
        "new_english_text": english, "languages_with_all_six_new_strings": languages,
        "altered_forms_rejected": True, "short_output_rejected_before_write": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path)
    parser.add_argument("--library", type=Path, help="check the supplied W890MenuFlow0603.lib")
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    original = stock.stock_packages(args.firmware)
    SCRATCH.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=SCRATCH, prefix="hii-check-") as directory:
        work = Path(directory)
        zig, env = find_zig(), environment(work)
        archive = args.library.resolve(strict=True) if args.library else build_library(zig, work, env)
        dll_path = work / "package-check.dll"
        subprocess.run([zig, "lld-link", "/dll", "/noentry", "/nodefaultlib", "/machine:x64",
                        "/timestamp:0", "/export:w890_menu_package", "/out:" + dll_path.name, archive],
                       cwd=work, env=env, check=True)
        dll = C.CDLL(str(dll_path))
        try:
            updated, tokens = transform(dll, original)
        finally:
            from _ctypes import FreeLibrary
            FreeLibrary(dll._handle)
        report = compare(original, updated, tokens)
        report["component_sha256"] = hashlib.sha256(archive.read_bytes()).hexdigest()
    text = json.dumps(report, indent=2) + "\n"
    if args.report:
        args.report.write_text(text, encoding="utf-8")
    print(text, end="")


if __name__ == "__main__":
    main()

"""Build and read back the native OEM link library and compile the Security VFR fragment."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
sys.path.insert(0, str(BOARD))
from board_profile import c_profile, profile_from_setup
from build import compiler_environment
from verify_baseline import METADATA, digest, package_at, require, stock_cap, unpack_setup

LIB = "W890-SAGE-0603-AiTweaker-OEM.lib"
VFR_SHA = "3f3d7f2f1ce9867a0cb964abbfcd979babac792aa4da7d57295136b6780cf8a7"
SOURCES = [BOARD / "password" / (name + ".c") for name in ("password_core", "password_crypto", "w890_store")]
SOURCES += [BOARD / "ui/gate.c", HERE / "policy.c"]


def tool(zig, command, args, work, env, capture=False):
    return subprocess.run([zig, command, *args], cwd=work, env=env, check=True,
                          stdout=subprocess.PIPE if capture else None)


def compile_flags(zig, work):
    return ["-target", "x86_64-unknown-windows-msvc", "-nostdinc", "-isystem", zig.parent / "lib/include",
            "-I", BOARD / "password", "-I", BOARD / "ui", "-I", HERE, "-I", work,
            "-std=c11", "-O2", "-g0", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
            "-mno-red-zone", "-mno-stack-arg-probe", "-mno-incremental-linker-compatible",
            "-fshort-wchar", "-Wall", "-Wextra", "-Werror"]


def compile_menu(zig, vfr, work, env, stock_forms, security):
    # Token numbers here belong to the isolated compile fixture. The OEM string
    # compiler allocates the final numbers when the fragment is merged.
    strings = (HERE / "Strings.uni").read_text(encoding="utf-8")
    tokens = re.findall(r'^#string\s+(\w+)\s+#language en-US "[^"\n]+"$', strings, re.M)
    require(len(tokens) == len(set(tokens)) == 8, "Missing or duplicate dialog string")
    numbers = {name: i for i, name in enumerate(tokens, 2)}
    definitions = "\n".join(f"#define {name} {num}" for name, num in numbers.items())
    wrapper = work / "ReviewForm.in"
    wrapper.write_text(definitions + f'''
#include "questions.h"
formset guid = {{0x4f33e7a5, 0x2624, 0x44a8, {{0x96,0x4f,0xc7,0x96,0x8b,0x45,0x0b,0xcb}}}},
  title = STRING_TOKEN(1), help = STRING_TOKEN(1),
  form formid = {security}, title = STRING_TOKEN(1);
#include "Security.vfrinc"
  endform;
endformset;
''', encoding="ascii")
    tool(zig, "clang", ["-E", "-P", "-x", "c", "-nostdinc", "-I", HERE, wrapper, "-o", "ReviewForm.vfr"], work, env)
    subprocess.run([vfr, "-n", "-w", "-b", "-o", ".", "ReviewForm.vfr"], cwd=work, env=env, check=True)
    package = (work / "ReviewForm.hpk").read_bytes()
    require(package[3] == 2 and int.from_bytes(package[:3], "little") == len(package), "Invalid IFR package")
    target_form = None
    actions = []
    pos = 4
    while pos < len(package):
        op, flags = package[pos:pos+2]
        length = flags & 0x7f
        require(2 <= length <= len(package)-pos, "IFR opcode length")
        if op == 1:
            target_form, = struct.unpack_from("<H", package, pos+2)
        if op == 0x0c:
            require(target_form == security and length == 15, "Action outside Security")
            prompt, help_token, question, store, info, callback, config = struct.unpack_from("<HHHHHBH", package, pos+2)
            require((store, info, callback, config) == (0, 0xffff, 4, 0), "Action must be callback-only")
            require(question.to_bytes(2, "little") not in stock_forms, "Question ID collision in factory IFR")
            actions.append((question, prompt, help_token))
        pos += length
    expected = [(0x70f2, numbers["STR_W890_SET"], numbers["STR_W890_SET_HELP"]),
                (0x70f3, numbers["STR_W890_CLEAR"], numbers["STR_W890_CLEAR_HELP"])]
    require(actions == expected, "Review IFR action readback differs")
    return {"vfr_compiler_sha256": VFR_SHA, "review_form_package_sha256": digest(package),
            "review_form_package_bytes": len(package), "stock_security_form": hex(security),
            "action_question_ids": [hex(row[0]) for row in actions], "callback_flag": 4,
            "varstore_id": 0, "strings_checked": len(tokens), "factory_menu_modified": False}


def build(zig, vfr, stock, work):
    env = compiler_environment(zig, work)
    env["SOURCE_DATE_EPOCH"] = "0"
    require(digest(vfr.read_bytes()) == VFR_SHA, "Use the qualified VfrCompile.exe")
    cap = stock_cap(stock)
    pe = unpack_setup(cap)
    profile = profile_from_setup(pe)
    (work / "sage_profile.h").write_bytes(c_profile(profile).encode("ascii"))
    menu = compile_menu(zig, vfr, work, env, package_at(pe, "form_package", 2), profile["security"])
    objects = []
    for source in SOURCES:
        obj = work / (source.stem + ".obj")
        # A basename in the COFF file symbol keeps the local checkout path private.
        tool(zig, "clang", [*compile_flags(zig, work), "-c", source.name, "-o", obj], source.parent, env)
        objects.append(obj.name)
    library = work / LIB
    # Recreate, so an extra member from an earlier build cannot enter the archive.
    library.unlink(missing_ok=True)
    tool(zig, "ar", ["--format=coff", "rcsD", LIB, *objects], work, env)
    members = tool(zig, "ar", ["t", LIB], work, env, True).stdout.decode().splitlines()
    require(members == objects, "Unexpected library members or ordering")
    extracted = work / "readback"
    extracted.mkdir(exist_ok=True)
    tool(zig, "ar", ["x", library], extracted, env)
    fingerprints = {}
    for name in objects:
        data = (extracted / name).read_bytes()
        require(data == (work / name).read_bytes() and data[:2] == b"\x64\x86" and
                struct.unpack_from("<I", data, 4)[0] == 0,
                "COFF readback mismatch: " + name)
        fingerprints[name] = digest(data)
    return {"artifact": LIB, "kind": "x64 freestanding COFF static library for the OEM Setup build",
            "bytes": library.stat().st_size, "sha256": digest(library.read_bytes()),
            "model": METADATA["model"], "version": METADATA["version"], "stock_cap_sha256": digest(cap),
            "protected_forms": len(profile["protected_forms"]), "coff_members_read_back": fingerprints,
            "menu": menu, "compiler": "Zig 0.14.1", "integrated_in_asus_setup": False,
            "flashable_cap": None}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("zig", "vfr", "stock", "work"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    work = args.work.resolve()
    result = build(args.zig.resolve(), args.vfr.resolve(), args.stock.resolve(), work)
    (work / "build.json").write_bytes((json.dumps(result, indent=2) + "\n").encode())
    print(result["artifact"], result["bytes"], result["sha256"])

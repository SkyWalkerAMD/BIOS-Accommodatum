"""Rebuild the W790E-SAGE SE 1904 NATIVE12 review image from stock and frozen source."""
import argparse
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import struct
import subprocess
import sys
import tempfile
from uuid import UUID
import zipfile

BOARD = Path(__file__).resolve().parent.parent
VALIDATION = BOARD / "validation-20261208" if (BOARD / "validation-20261208").is_dir() else BOARD
sys.path.insert(0, str(VALIDATION / "native-menu"))
import firmware as fw

SOURCE_ARCHIVE = "6d1fb355d638387f5117d722e2c7af956d500239160b149c36d3f9bc3707db11"
STOCK_NAME = "Pro-WS-W790E-SAGE-SE-ASUS-1904.CAP"
REVIEW_NAME = "W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.review.bin"
MENU_GUID = "fe612b72-203c-47b1-8560-a66d946eb371"


def stock_bytes(path):
    if not zipfile.is_zipfile(path):
        fw.require(path.name == STOCK_NAME, "1904 stock CAP filename")
        image = path.read_bytes()
    else:
        with zipfile.ZipFile(path) as archive:
            member, = [entry for entry in archive.infolist() if PurePosixPath(entry.filename).name == STOCK_NAME]
            image = archive.read(member)
    fw.require(fw.sha(image) == fw.STOCK, "stock 1904 CAP digest")
    return image


def stage_builders(archive, work, env):
    for entry in archive.infolist():
        path = PurePosixPath(entry.filename)
        if len(path.parts) == 3 and path.parts[0] in ("guard", "provider") and path.parts[1] == "source":
            dest = work.joinpath(*path.parts)
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(archive.read(entry))
    for name in ("guard/build_guard.py", "provider/build_state.py", "provider/build_driver.py"):
        # Keep the frozen compiler/linker, PE edits and checksum code. Relocate only tool and input paths.
        script = archive.read(name).decode()
        index = 3 if name.startswith("guard/") else 2
        for src, dest in ((f"CASE=HERE.parents[{index}];ROOT=CASE.parents[2]", "CASE=HERE.parent;ROOT=CASE"),
                          ("ZIG=ROOT/'tools/zig-x86_64-windows-0.14.1/zig.exe'", "ZIG=Path(os.environ['NATIVE12_ZIG'])")):
            fw.require(script.count(src) == 1, "known frozen builder layout")
            script = script.replace(src, dest)
        (work / name).write_text(script, encoding="utf-8")
    for name in ("inject_ovmf", "build_asus_review", "verify_capsule_static"):
        (work / (name + ".py")).write_bytes(archive.read("shared-tools/" + name + ".py"))
    version = subprocess.check_output([env["NATIVE12_ZIG"], "version"], env=env, text=True).strip()
    fw.require(version == "0.14.1", "Zig 0.14.1")


def compile_modules(archive, work, stock, env):
    stage_builders(archive, work, env)
    original = fw.modules(stock, stock=True)
    inputs = work / "analysis/modules"
    inputs.mkdir(parents=True)
    for name, image in original.items():
        (inputs / (name + ".efi")).write_bytes(image)

    def build(name):
        subprocess.run([sys.executable, "-B", work / name], check=True, cwd=work, env=env)

    build("guard/build_guard.py")
    guards = json.loads((work / "guard/build/build.json").read_bytes())["modules"]
    binding = json.loads(archive.read("provider/guard_binding.json"))
    built = {}
    for name, row in guards.items():
        path = work / "guard" / row["path"]
        built[name] = path.read_bytes()
        fw.require(fw.sha(built[name]) == binding["modules"][name]["module_sha256"] == fw.MODULE_HASHES[name],
                   name + " must match the frozen Provider binding")
        binding["modules"][name]["module_file"] = str(path)
    (work / "provider/guard_binding.json").write_text(json.dumps(binding), encoding="utf-8")
    build("provider/build_state.py")
    build("provider/build_driver.py")
    built["Provider"] = (work / "provider/build/AiTweakerNativeProvider1904.UNSIGNED.review.efi").read_bytes()
    fw.require(fw.sha(built["Provider"]) == fw.MODULE_HASHES["Provider"], "rebuilt Provider")
    return built


def update_pe(sections, image):
    out = bytearray()
    matches = 0
    offset = 0
    for kind, section in fw.sections(sections):
        stop = offset + len(section)
        aligned = min((stop + 3) & ~3, len(sections))
        if kind == 0x10:
            matches += 1
            out.extend((len(image) + 4).to_bytes(3, "little") + bytes([kind]) + image)
        else:
            out.extend(section)
        out.extend(sections[stop:aligned])
        offset = aligned
    fw.require(matches == 1 and offset == len(sections), "exactly one bounded PE32 section")
    return bytes(out)


def compress_section(original, raw, filters):
    encoded = lzma.compress(raw, format=lzma.FORMAT_ALONE, filters=[filters])
    encoded = encoded[:5] + len(raw).to_bytes(8, "little") + encoded[13:]
    header = bytearray(original[:24])
    header[:3] = (24 + len(encoded)).to_bytes(3, "little")
    result = bytes(header) + encoded
    fw.require(fw.unpack_lzma(result) == raw, "LZMA round trip")
    return result


def assemble(stock, built, fmt, volume, *, outer_filter=None):
    start = fmt.SECTION
    old_section = stock[start:start + int.from_bytes(stock[start:start + 3], "little")]
    raw = fw.unpack_lzma(old_section)
    _, header = volume.valid_fv(raw, 16)
    _, _, files = volume.find_free(raw, 16)
    inner = bytearray(raw[:16 + header])
    replacements = {fw.GUIDS[name]: name for name in ("Setup", "AMITSE")}
    seen = []
    for row in files:
        at = int(row["offset"], 16)
        file = raw[at:at + row["size"]]
        fmt.validate_ffs(file, 0, len(file))
        fw.require(file[19] == 0, "original inner FFS alignment and attributes")
        name = replacements.get(row["guid"])
        if name:
            seen.append(name)
            body = file[24:]
            if name == "AMITSE":
                body = compress_section(body, update_pe(fw.unpack_lzma(body), built[name]), fmt.FILTER)
            else:
                body = update_pe(body, built[name])
            file = fmt.ffs_header(file[:24], body) + body
            fmt.validate_ffs(file, 0, len(file))
        inner.extend(file)
        inner.extend(b"\xff" * (-len(inner) % 8))
    fw.require(sorted(seen) == ["AMITSE", "Setup"], "exactly two replaced inner modules")
    length = fmt.align(len(inner) - 16, 4096)
    inner.extend(b"\xff" * (16 + length - len(inner)))
    struct.pack_into("<I", inner, 12, len(inner) - 8)
    struct.pack_into("<Q", inner, 48, length)
    struct.pack_into("<I", inner, 72, length // 4096)
    struct.pack_into("<H", inner, 66, 0)
    checksum = -sum(struct.unpack_from(f"<{header // 2}H", inner, 16)) & 65535
    struct.pack_into("<H", inner, 66, checksum)
    volume.valid_fv(inner, 16)
    body = compress_section(old_section, bytes(inner), outer_filter or fmt.FILTER)
    at = fmt.CONTAINER
    file = fmt.ffs_header(stock[at:at + 24], body) + body
    slot = fmt.align(int.from_bytes(stock[at + 20:at + 23], "little"), 8)
    occupied = fmt.align(len(file), 8)
    fw.require(occupied + 24 <= slot, "nested FV fits its original allocation")
    image = bytearray(stock)
    image[at:at + slot] = file + b"\xff" * (occupied - len(file)) + fmt.padding_file(slot - occupied)
    pos, available, _ = volume.find_free(stock, fmt.OUTER)
    provider = volume.ffs_for_driver(built["Provider"], UUID(fw.GUIDS["Provider"]), "Ai Tweaker native provider INTERNAL")
    fw.require(len(provider) <= available and stock[pos:pos + len(provider)] == b"\xff" * len(provider),
               "outer FV has room for the Provider")
    image[pos:pos + len(provider)] = provider
    fmt.validate_ffs(image, at, len(file))
    fmt.validate_ffs(image, at + occupied, slot - occupied)
    fmt.validate_ffs(image, pos, len(provider))
    return bytes(image)


def read_menu_file(image, fmt, volume):
    at = fmt.SECTION
    inner = fw.unpack_lzma(image[at:at + int.from_bytes(image[at:at + 3], "little")])
    row, = [r for r in volume.find_free(inner, 16)[2] if r["guid"] == MENU_GUID]
    start = int(row["offset"], 16)
    file = inner[start:start + row["size"]]
    fmt.validate_ffs(file, 0, len(file))
    return file


def verify_signatures(image, parser):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
    header = parser.parse_capsule(image)
    layers = parser.signatures(image, header)
    for (name, offset) in (("firmware_signature", 0x38), ("certificate_signature", 0x248)):
        row = layers[name]
        key = rsa.RSAPublicNumbers(65537, int.from_bytes(image[offset+16:offset+272], "big")).public_key()
        try:
            key.verify(image[offset+272:offset+528], bytes.fromhex(row["message_digest"]),
                       padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=8), utils.Prehashed(hashes.SHA256()))
            valid = True
        except InvalidSignature:
            valid = False
        fw.require(valid == row["valid"], "two independent RSA-PSS verifiers agree")
    return {name: {k: row[k] for k in ("valid", "message_digest", "modulus_sha256")} for name, row in layers.items()}


def readback(image, stock, built, fmt, volume, parser):
    actual = fw.modules(image)
    for name in built:
        fw.require(actual[name] == built[name], name + " readback differs from compiler output")
    resource, forms, languages = fw.resources(actual["Setup"])
    native = fw.resources(fw.modules(stock, stock=True)["Setup"])[0]
    fw.require(resource == native, "Setup HII resource changed")
    menu = read_menu_file(image, fmt, volume)
    fw.require(menu == read_menu_file(stock, fmt, volume), "AMITSESetupData changed")
    layout = parser.parse_capsule(stock)
    changed = []
    for area in layout["regions"]:
        start = area["cap_offset"]
        span = slice(start, start + area["size"])
        if stock[span] != image[span]:
            changed.append(area["index"])
            fw.require(area["included_by_observed_signature_rule"], "changed region is covered by firmware signature")
    fw.require(changed == [13] and stock[:4096] == image[:4096], "1904 header and changed ROM area")
    original = verify_signatures(stock, parser)
    modified = verify_signatures(image, parser)
    fw.require(all(row["valid"] for row in original.values()) and modified["certificate_signature"]["valid"]
               and not modified["firmware_signature"]["valid"], "expected stock/review signature relationship")
    return {"board": "ASUS Pro WS W790E-SAGE SE", "version": "1904 NATIVE12",
            "status": "INTERNAL-UNSIGNED", "permitted_use": "offline review and authorized signing input",
            "stock_cap_sha256": fw.STOCK, "frozen_source_zip_sha256": SOURCE_ARCHIVE,
            "review_bytes": len(image), "review_sha256": fw.sha(image), "body_sha256": fw.sha(image[4096:]),
            "header_bytes": 4096, "body_bytes": len(image)-4096, "rom_areas": len(layout["regions"]),
            "changed_rom_areas": changed, "root_and_firmware_signatures": {"stock": original, "review": modified},
            "rebuilt_PE_byte_equal_to_readback": {name: {"bytes": len(data), "sha256": fw.sha(data)}
                                                   for name, data in actual.items()},
            "menu_resources_byte_equal_to_stock": {
                "Setup_HII": {"bytes": len(resource), "sha256": fw.sha(resource), "forms_sha256": fw.sha(forms),
                              "languages": sorted(languages)},
                "AMITSESetupData_FFS": {"bytes": len(menu), "sha256": fw.sha(menu), "guid": MENU_GUID}},
            "updater_submitted": False, "hardware_tested": False}


def independent_extract(archive_path, work, image_path, built, original_menu, env):
    fw.require(fw.sha(archive_path.read_bytes()) == "20ff18208913d32c99e3b002717abeddaa3b6509ac62e6699e462b0f533be646",
               "UEFIExtract NE A75 tool archive")
    with zipfile.ZipFile(archive_path) as archive:
        exe = work / "UEFIExtract.exe"
        exe.write_bytes(archive.read("UEFIExtract.exe"))
    names = ["Setup", "AMITSE", "Provider"]
    ids = [fw.GUIDS[n].upper() for n in names] + [MENU_GUID.upper()]
    extracted = work / "uefiextract-output"
    extracted.mkdir()
    subprocess.run([exe, image_path, *ids, "-o", *names, "Menu", "-m", "body", "body", "body", "file",
                    "-t", "10", "10", "10", "FF"], cwd=extracted, env=env, check=True, stdout=subprocess.DEVNULL)
    for name in names:
        fw.require((extracted / name / "body.bin").read_bytes() == built[name], "independent extraction of " + name)
    fw.require((extracted / "Menu/file.ffs").read_bytes() == original_menu, "independent AMITSESetupData extraction")
    return {"tool": "UEFIExtract NE A75", "exe_sha256": fw.sha(exe.read_bytes()),
            "PE_equal_to_build": names, "AMITSESetupData_equal_to_stock": True}


def atomic_write(target, data):
    fd, name = tempfile.mkstemp(dir=target.parent)
    temp = Path(name)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.replace(temp, target)
    finally:
        temp.unlink(missing_ok=True)


def main():
    root = Path.cwd()
    cache = root / ".tmp-codex/W790E-SAGE-SE"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock", type=Path, default=root / "local/BIOS-build-inputs/required-build-baselines.zip")
    parser.add_argument("--source", type=Path, default=root / "local/BIOS-private-current-evidence/W790E-SAGE-SE/INTERNAL-source-and-evidence.zip")
    parser.add_argument("--reference", type=Path, default=root / "W790E-SAGE-SE/W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip",
                        help="published image, opened only after the full rebuild")
    parser.add_argument("--zig", type=Path, default=cache / "tools/zig-x86_64-windows-0.14.1/zig.exe")
    dep_cache = cache / "tools/pefile-2024.8.26"
    parser.add_argument("--pydeps", type=Path, default=dep_cache if dep_cache.is_dir() else None,
                        help="local directory containing pefile 2024.8.26 and ordlookup")
    parser.add_argument("--extractor-zip", type=Path, default=root / "local/BIOS-build-inputs/tools/UEFIExtract_NE_A75_win64.zip")
    parser.add_argument("--scratch", type=Path, default=cache / "cap1904-build")
    parser.add_argument("--out", type=Path, default=cache / "cap1904-build/output")
    args = parser.parse_args()
    scratch = args.scratch.resolve()
    fw.require(__debug__ and not os.environ.get("PYTHONOPTIMIZE"), "frozen builders require assertions")
    fw.require(".tmp-codex" in scratch.parts and (os.name != "nt" or scratch.drive.upper() != "C:"),
               "choose a project-drive .tmp-codex directory")
    fw.require(fw.sha(args.source.read_bytes()) == SOURCE_ARCHIVE, "frozen source archive")
    stock = stock_bytes(args.stock)
    scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=scratch) as temp, zipfile.ZipFile(args.source) as archive:
        work = Path(temp)
        env = dict(os.environ, TMP=temp, TEMP=temp, TMPDIR=temp, PYTHONDONTWRITEBYTECODE="1",
                   PIP_CACHE_DIR=str(work / "pip"), UV_CACHE_DIR=str(work / "uv"), NATIVE12_ZIG=str(args.zig.resolve()))
        if args.pydeps:
            env["PYTHONPATH"] = str(args.pydeps.resolve())
        subprocess.run([sys.executable, "-B", "-c", "import pefile; assert pefile.__version__ == '2024.8.26'"],
                       env=env, check=True)
        built = compile_modules(archive, work, stock, env)
        sys.path.insert(0, temp)
        import build_asus_review as fmt
        import inject_ovmf as volume
        import verify_capsule_static as signature
        staged = work / REVIEW_NAME
        staged.write_bytes(assemble(stock, built, fmt, volume))
        actual = staged.read_bytes()
        fw.require(fw.sha(actual) == fw.CANDIDATE, "full rebuild differs from the published NATIVE12")
        fw.require(actual == fw.read_image(args.reference), "full bytes differ from the independent published reference")
        report = readback(actual, stock, built, fmt, volume, signature)
        report["published_review_byte_equal"] = True
        report["independent_readback"] = independent_extract(args.extractor_zip, work, staged, built,
                                                               read_menu_file(stock, fmt, volume), env)
        args.out.mkdir(parents=True, exist_ok=True)
        target = args.out / REVIEW_NAME
        if target.exists():
            fw.require(target.read_bytes() == actual, "different existing output")
        else:
            atomic_write(target, actual)
        fw.require(target.read_bytes() == actual, "delivered review image readback")
        atomic_write(args.out / "build-result.json", (json.dumps(report, indent=2) + "\n").encode())
        print(f"{report['status']} {report['review_sha256']}  {target}")


if __name__ == "__main__":
    main()

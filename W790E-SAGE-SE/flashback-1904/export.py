"""Export the byte-identical W790E-SAGE SE 1904 FlashBack candidate and verify both CAP files."""
import argparse
import json
import os
from pathlib import Path
import struct
import sys
import tempfile
from uuid import UUID
import zipfile

BOARD = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BOARD / "capsule-1904"))
sys.path.insert(0, str(BOARD / "native-path-1904"))
import bindings
import rebuild
from firmware import modules, read_image, require, sha

NAME = "PWW790SG.CAP"
BODY_SHA256 = "5820ff4c3ea10afc3aea68552477e0c2cb15d420959f0dcef21b9f955e93229b"


def deliver(target, expected, work):
    target.parent.mkdir(parents=True, exist_ok=True)
    if not target.exists():
        staged = work / "export.tmp"
        staged.write_bytes(expected)
        os.replace(staged, target)
    actual = target.read_bytes()
    require(actual == expected, f"Existing or exported file differs: {target}")
    return actual


def verify_board(image, stock):
    require(len(image) == len(stock) == 67112960 and image[:4096] == stock[:4096], "1904 header/length")
    require(UUID(bytes_le=image[:16]) == UUID("4a3ca68b-7723-48fb-803d-578cc1fec44d"), "Aptio CAP GUID")
    require(struct.unpack_from("<III", image, 16) == (4096, 0x10001, len(image)), "CAP fields")
    for marker in (b"Pro WS W790E-SAGE SE\0", NAME.encode("ascii"), b"$FID"):
        require(image.count(marker) == stock.count(marker) == 1 and
                image.index(marker) == stock.index(marker), "factory board identity")
    fid = image.index(b"$FID")
    require(image[fid:fid + 120] == stock[fid:fid + 120] and
            image[fid + 38:fid + 44] == b"19\x0004\x00", "AMI firmware ID/version")
    require(len(image) - 4096 == 67108864 and sha(memoryview(image)[4096:]) == BODY_SHA256, "NATIVE12 body")


def main():
    root = Path.cwd()
    cache = root / ".tmp-codex/W790E-SAGE-SE/flashback-1904-check"
    local = BOARD / "artifacts" / rebuild.REVIEW_NAME
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--review", type=Path, default=local if local.exists() else
                        BOARD / "W790E-SAGE-SE-1904-NATIVE12-INTERNAL-UNSIGNED.zip")
    parser.add_argument("--stock", type=Path, default=root / "local/BIOS-build-inputs/required-build-baselines.zip")
    parser.add_argument("--source", type=Path, default=root / "local/BIOS-private-current-evidence/W790E-SAGE-SE/INTERNAL-source-and-evidence.zip")
    parser.add_argument("--extractor-zip", type=Path, default=root / "local/BIOS-build-inputs/tools/UEFIExtract_NE_A75_win64.zip")
    args = parser.parse_args()
    ref = json.loads((BOARD / "capsule-1904/build-result.json").read_bytes())
    reviewed = read_image(args.review)
    original = rebuild.stock_bytes(args.stock)
    verify_board(reviewed, original)
    require(sha(args.source.read_bytes()) == rebuild.SOURCE_ARCHIVE, "frozen offline parsers")
    candidate = BOARD / "flashback-1904/candidate" / NAME
    recovery = BOARD / "recovery-1904" / NAME
    cache.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=cache) as tmp:
        work = Path(tmp)
        image = deliver(candidate, reviewed, work)
        stock = deliver(recovery, original, work)
        verify_board(image, stock)
        with zipfile.ZipFile(args.source) as source:
            for name in ("build_asus_review.py", "inject_ovmf.py", "verify_capsule_static.py"):
                (work / name).write_bytes(source.read("shared-tools/" + name))
        sys.path.insert(0, tmp)
        import build_asus_review as fmt
        import inject_ovmf as volume
        import verify_capsule_static as signature

        actual = modules(image)
        check = rebuild.readback(image, stock, modules(reviewed), fmt, volume, signature)
        for key in ("review_bytes", "review_sha256", "body_sha256", "changed_rom_areas",
                    "rebuilt_PE_byte_equal_to_readback", "menu_resources_byte_equal_to_stock",
                    "root_and_firmware_signatures"):
            require(check[key] == ref[key], f"CAP differs from the 1904 build record: {key}")
        env = dict(os.environ, TEMP=tmp, TMP=tmp, TMPDIR=tmp, PYTHONDONTWRITEBYTECODE="1",
                   UV_CACHE_DIR=str(work / "uv-cache"), PIP_CACHE_DIR=str(work / "pip-cache"))
        extracted = rebuild.independent_extract(args.extractor_zip, work, candidate, actual,
                                               rebuild.read_menu_file(stock, fmt, volume), env)
        require(extracted == ref["independent_readback"], "UEFIExtract component readback")
        menu = bindings.bindings(candidate, rebuild.VALIDATION)
        require(menu == json.loads((BOARD / "native-path-1904/evidence/bindings.json").read_bytes()),
                "Security menu, action callbacks and credential store")
        print(json.dumps({
            "board": check["board"], "version": check["version"], "file": NAME,
            "status": "FlashBack 实板测试候选，受理待测",
            "bytes": len(image), "sha256": sha(image), "identical_to_review": image == reviewed,
            "stock_sha256": sha(stock), "header_identical_to_stock": image[:4096] == stock[:4096],
            "header_bytes": 4096, "body_bytes": len(image) - 4096, "body_sha256": check["body_sha256"],
            "rom_areas": check["rom_areas"], "changed_rom_areas": check["changed_rom_areas"],
            "PE_from_CAP": check["rebuilt_PE_byte_equal_to_readback"],
            "menu_resources_from_CAP": check["menu_resources_byte_equal_to_stock"],
            "independent_extractor": extracted["tool"], "security_form": menu["security_form"],
            "runtime_actions": menu["runtime_actions"],
            "signatures": {label: {k: v["valid"] for k, v in layers.items()} for label, layers in
                           (("stock", check["root_and_firmware_signatures"]["stock"]),
                            ("candidate", check["root_and_firmware_signatures"]["review"]))},
            "flashback_acceptance": "not tested", "board_boot": "not tested",
            "administrator_change_in_ASUS_browser": "not tested"
        }, indent=2))


if __name__ == "__main__":
    main()

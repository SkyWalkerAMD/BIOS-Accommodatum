"""Rebuild the A5709 0603 opt-in image and test what the CAP actually contains."""
import argparse
import json
from pathlib import Path, PureWindowsPath
import shutil
import sys
import tempfile
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
TRACK = HERE.parent
SELECTION = TRACK / "selection-cap-0603"
sys.path[:0] = [str(SELECTION), str(TRACK / "history-0603")]
import build as selection
from verify_history import ARCHIVE_SHA, BASE, FACTORY_SHA, PREFIX, hash_file, require, sha, stock
from build_support import environment

CAP = "A5709-0603-OPT-IN-OFFLINE-REVIEW.CAP"
BASE_CAP = "8f66efba03fc601e97742a736f5520dec6853e1220645603fce5602f94b92e02"
BASE_PE = "2ba013f1cd5d14d570f8a76c559ef6ab832ba992def5bd8ca250726a74320a37"


def apply_patch(path, cwd, env):
    selection.run(["git", "apply", "--no-index", "--whitespace=nowarn", path], cwd, env)


def build(args):
    require(hash_file(args.archive) == ARCHIVE_SHA, "Wrong board source archive")
    require(hash_file(args.stock) == FACTORY_SHA, "Wrong board recovery capsule")
    with tempfile.TemporaryDirectory(dir=args.scratch) as directory, ZipFile(args.archive) as archive:
        tree = Path(directory).resolve()
        env = environment(tree)
        env["GIT_CEILING_DIRECTORIES"] = str(tree.parent)
        require(selection.run([args.zig,"version"],tree,env).strip() == b"0.14.1", "Expected Zig 0.14.1")
        base, _, reference = selection.prepare(archive, tree, args.stock)
        sys.path[:0] = [str(base / "packaging05"), str(args.packages)]
        from pack_fv import compose_fv
        import lzma_known_size
        expected_encoder = next(r["sha256"] for r in reference["bindings"]
                                if PureWindowsPath(r["path"]).name == "liblzma-5.dll")
        require(hash_file(args.encoder) == expected_encoder, "Encoder digest mismatch")
        lzma_known_size.DLL = args.encoder
        observer = base / "integration05/observer05.c"
        observer.write_bytes(observer.read_bytes().replace(b"\r\n", b"\n"))
        apply_patch(selection.PATCH, base, env)
        selection.stage_owner(base)
        apply_patch(SELECTION / "management-login.patch", base, env)
        generate = [sys.executable, "-B", base / "integration05/make_static_sources.py"]
        selection.run(generate, base, env)
        legacy, _, _ = selection.compile_module(base, args.zig, env, args.packages, with_owner=True)
        require(sha(legacy) == BASE_PE, "Incorrect selection-cap-0603 control")
        print("Reproduced selection-cap-0603 AMITSE", flush=True)
        from test_flow import make_legacy_record
        legacy_record = make_legacy_record(base, tree, env, args.zig)
        for name in ("password/core/password_core.c", "password/core/password_core.h",
                     "password_runtime02/source/ui.c", "management_live04/publisher.c",
                     "management_live04/bridge.c", "navigation05/navigation.c",
                     "navigation05/navigation.h", "integration05/make_static_sources.py"):
            src = base / name
            src.write_bytes(src.read_bytes().replace(b"\r\n", b"\n"))
        apply_patch(HERE / "opt-in.patch", base, env)
        apply_patch(HERE / "reparse.patch", base, env)
        apply_patch(HERE / "hii-languages.patch", base, env)
        integration = base / "integration05"
        for directory in (integration, base / "password_runtime02/source"):
            shutil.copyfile(HERE / "password_status.h", directory / "password_status.h")
        shutil.copyfile(HERE / "status.inc", integration / "status.inc")
        shutil.copyfile(HERE / "page_visit.inc", base / "navigation05/page_visit.inc")
        selection.run(generate, base, env)
        module, composition, linked = selection.compile_module(base, args.zig, env, args.packages, with_owner=True)
        memory, packing = compose_fv(module, sha(module), reference["inner_encoding"],
                                     reference["lzma_dictionary_bytes"], reference["encoder_search_depth"])
        capsule = memory["candidate"]
        require(len(capsule)==stock.CAP_LENGTH and sha(capsule)!=BASE_CAP, "Expected distinct complete image")
        staged = tree / "delivery"
        staged.mkdir()
        image = staged / CAP
        extracted = tree / "expected-AMITSE.pe"
        image.write_bytes(capsule)
        extracted.write_bytes(module)
        from readback import verify_files
        result = verify_files(image, extracted, args.stock, composition, linked, tree)
        from test_flow import verify_opt_in, run_tests
        result["opt_in_from_capsule"] = verify_opt_in(image, composition, linked)
        print("Verified capsule and read-back AMITSE", flush=True)
        result.update(run_tests(base, tree, env, args.zig, args.qemu, legacy_record))
        from check_languages import run as check_languages
        result["publication_in_ovmf"] = check_languages(base, tree, env, args.zig, args.qemu, args.stock)
        result.update(board="ASUS Pro WS W890E-SAGE SE", id="A5709", version="0603",
                      classification="offline review; native management owner is unavailable",
                      base_capsule_sha256=BASE_CAP, base_module_rebuilt_sha256=sha(legacy),
                      factory_sha256=FACTORY_SHA, archive_sha256=ARCHIVE_SHA,
                      preserved_other_inner_files=packing["preserved_other_inner_files"],
                      preserved_other_outer_files=packing["preserved_other_outer_files"],
                      compiled_source_sha256={PureWindowsPath(p).as_posix().removeprefix(PREFIX):v
                                              for p,v in linked["sources"].items()},
                      opt_in_sources={p:hash_file(HERE / p) for p in
                                      ("opt-in.patch","reparse.patch","hii-languages.patch","page_visit.inc",
                                       "password_status.h","status.inc")})
        result.pop("module_file")  # AMITSE is inside the CAP.
        from replay_capsule import extract, replay
        recovered = extract(image, result)
        from native_keys import run as replay_keys
        result["tab_keys_from_final_cap"] = replay_keys(
            recovered, {k:composition["extension_rva"]+v for k,v in linked["map_symbols"].items()})
        result["credential_replay_from_final_cap"] = {
            "source":"Final CAP machine code with emulated EFI variables, browser lifetime, entropy and clock. "
                     "The extracted KDF runs a known-answer check; hashlib executes full-cost PBKDF2 calls.",
            "checks":replay(recovered, result["opt_in_from_capsule"]["symbol_rvas"],
                            result["ovmf"]["legacy_fixture_sha256"])}
        selection.dump(staged / "validation.json", result)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        if args.out.exists():
            for src in staged.iterdir():
                require((args.out/src.name).is_file() and hash_file(args.out/src.name)==hash_file(src),
                        "Different existing delivery: "+src.name)
        else:
            staged.rename(args.out)
        print(json.dumps({"file":str(args.out / CAP),"sha256":hash_file(args.out / CAP)}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=next((p for p in TRACK.parents if (p/"local/BIOS-build-inputs").is_dir()), Path.cwd()))
    parser.add_argument("--out", type=Path, default=HERE/"offline-review")
    args = parser.parse_args()
    root = args.project.resolve()
    args.scratch = root / ".tmp-codex/W890E-SAGE-SE/opt-in-build"
    args.scratch.mkdir(parents=True, exist_ok=True)
    args.out = args.out.resolve()
    args.stock = root / "local/tracks/W890E-SAGE-SE/recovery/0603/A5709.CAP"
    args.archive = root / "local/BIOS-private-current-evidence/W890E-SAGE-SE-current-context.zip"
    args.zig = root / ".tmp-codex/W790E-SAGE-SE/tools/zig-x86_64-windows-0.14.1/zig.exe"
    args.qemu = root / "local/BIOS-build-inputs/tools/qemu-11.1.0/qemu-system-x86_64.exe"
    if not args.qemu.is_file():
        args.qemu = root / ".tmp-codex/W790E-SAGE-SE/tools/qemu/qemu-system-x86_64.exe"
    args.packages = root.parent / "octool/build/firmware-tools/python"
    args.encoder = Path(shutil.which("git")).resolve().parents[1] / "mingw64/bin/liblzma-5.dll"
    build(args)


if __name__ == "__main__":
    main()

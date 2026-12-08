"""Build the A5709 0603 Static05 review image using its recorded source target."""
import argparse
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
sys.path.insert(0, str(BOARD / "history-0603"))
from verify_history import (ARCHIVE_SHA, BASE, BUILD, COMPOSITION_SHA, FACTORY_SHA, HISTORICAL_CAP_SHA,
                            MODULE_SHA, PREFIX, hash_file, require, sha, stock)
from build_support import environment

BASELINE = "521a962e1aad689e70c2958fc2ab2ae28ccc16a3"
CAP_NAME = "A5709-0603-SECURITY-OFFLINE-REVIEW.CAP"
PE_NAME = "AMITSE.A5709-0603-SECURITY-OFFLINE-REVIEW.pe"
PATCH = BOARD / "history-0603/observer-selection.patch"


def read_json(path):
    return json.loads(path.read_bytes())


def dump(path, data):
    path.write_bytes((json.dumps(data, indent=2) + "\n").encode("utf-8"))


def run(args, cwd, env):
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, timeout=240)
    if result.returncode:
        raise RuntimeError((result.stderr + result.stdout).decode("utf-8", "replace")[-3600:])
    return result.stdout


def publish(stage, output):
    names = (PE_NAME, CAP_NAME, "validation.json")
    expected = {n:hash_file(stage / n) for n in names}
    output.parent.mkdir(parents=True, exist_ok=True)
    if not output.exists():
        try:
            stage.rename(output)
        except FileExistsError:
            pass
    for name, digest in expected.items():
        dst = output / name
        if dst.exists():
            require(hash_file(dst) == digest, "Different existing delivery: " + name)
    for name, digest in expected.items():
        dst = output / name
        if not dst.exists():
            # Windows rename on the project drive exposes only complete files
            # and fails if another builder has already supplied this name.
            try:
                (stage / name).rename(dst)
            except FileExistsError:
                pass
        require(hash_file(dst) == digest, "Output readback differs: " + name)


def prepare(context, tree, stock_path):
    base = tree / PREFIX
    comp = context.read(BUILD + "composition.json")
    require(sha(comp) == COMPOSITION_SHA, "Wrong historical link profile")
    original = json.loads(comp)
    old_build = json.loads(context.read(BUILD + "build.json"))
    old_fv = json.loads(context.read(BUILD + "fv_composition_test.json"))
    def put(name, data):
        dst = (tree / name).resolve()
        require(dst.is_relative_to(tree), "External archive path")
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)
    # Only the build sources, headers, and explicitly named contracts enter the
    # temporary tree. No site inventory, installed NVRAM or loader binary is used.
    paths = {PureWindowsPath(k).as_posix() for k in old_build["sources"]}
    paths.update(n for n in context.namelist() if n.startswith(PREFIX) and n.endswith((".h", ".inc")))
    paths.update(PREFIX + n for n in (
        "integration05/observer05.c", "integration05/build_aggregate.py", "integration05/make_static_sources.py",
        "management_live04/identity.c", "management_live04/package.c", "management_live04/publisher.c",
        "management_live04/bridge.c", "packaging05/compose_aggregate.py", "packaging05/merge_pe.py",
        "packaging05/bind_layout.py", "packaging05/pack_fv.py", "packaging05/lzma_search05.py",
        "release_review/lzma_known_size.py", "release_review/validate_layout.py", "password/profile_0603.json"))
    for name in paths:
        require(name.startswith(PREFIX), "Unexpected build input")
        put(name, context.read(name))
    for k, h in old_build["sources"].items():
        require(hash_file(tree / PureWindowsPath(k).as_posix()) == h, "A recorded source differs")
    for item in original["implementation"]:
        require(hash_file(base / "packaging05" / PureWindowsPath(item["path"]).name) == item["sha256"],
                "Different historical PE composer")
    for target, saved in (("integration05/static_windows.json","lifecycle.json"),
                          ("navigation05/bridges_build/static_hook_plan.json","navigation.json"),
                          ("write_sinks05/patch_contract05.json","writes.json")):
        data = context.read(BUILD + saved)
        expected = next(r["sha256"] for r in original["inputs"] if PureWindowsPath(r["path"]).name == Path(target).name)
        require(sha(data) == expected, "Unexpected historical component contract")
        put(PREFIX + target, data)
    raw = stock_path.read_bytes()
    require(sha(raw) == FACTORY_SHA, "A5709 factory CAP mismatch")
    _, tse = stock.stock_drivers(stock_path)
    profile = read_json(base / "password/profile_0603.json")
    put(PureWindowsPath(profile["sources"]["AMITSE"]["path"]).as_posix(), tse)
    put("analysis/workstation_20261008/W890_SAGE_0603/Pro-WS-W890E-SAGE-SE-ASUS-0603.CAP", raw)
    offset = 0x1841090
    inner = stock.expand(raw[offset:offset + stock.u24(raw, offset)])[16:]
    volumes = {0x1a42000: inner, 0x630000: raw[0x1841000:0x1e71000]}
    layout = json.loads(context.read(PREFIX + "release_review/checked_dxe_volumes.json"))
    for row in layout["volumes"]:
        data = volumes.get(row["full_size"])
        if data is None:
            continue
        digest = sha(data)
        require(digest == row["full_sha256"], "Original DXE volume mismatch")
        folder = tree / digest
        cut = row["header_size"]
        put(digest + "/header.bin", data[:cut])
        put(digest + "/body.bin", data[cut:])
        row["directory"] = str(folder)
    dump(base / "release_review/checked_dxe_volumes.json", layout)
    return base, original, old_fv


def stage_owner(base):
    target = base / "integration05"
    for name in ("admin_visit.h","admin_visit.c","offline_owner.c"):
        shutil.copyfile(HERE / name, target / name)
    api = target / "owner_api"
    api.mkdir()
    shutil.copyfile(BOARD / "native-change-0603/change.h", api / "change.h")
    public_core = BASE / "lock_w890_sage"
    for folder in ("menu_flow", "password_runtime02", "password"):
        for item in (public_core / folder).rglob("*.h"):
            dst = api / item.relative_to(public_core)
            dst.parent.mkdir(exist_ok=True, parents=True)
            shutil.copyfile(item,dst)


def compile_module(base, zig, env, packages, with_owner=False):
    target = base / "integration05/build_aggregate.py"
    # Map the one machine-local compiler path. The archived target supplies
    # the entire translation-unit list, compile flags, link flags and map.
    source = target.read_text(encoding="ascii")
    before = "zig=ROOT/'tools/zig-x86_64-windows-0.14.1/zig.exe'"
    require(source.count(before) == 1, "Compiler binding in historical target changed")
    source = source.replace(before, "zig=Path(os.environ['W890E_ZIG'])")
    if with_owner:
        require(source.count("cmds=[];objs=[]") == 1, "Source target changed")
        source = source.replace("cmds=[];objs=[]", "sources += [H/'admin_visit.c',H/'offline_owner.c']\ncmds=[];objs=[]")
    relocated = target.with_name("build_local.py")
    relocated.write_text(source, encoding="ascii")
    env = dict(env, W890E_ZIG=str(zig), PYTHONPATH=str(packages))
    run([sys.executable, "-B", relocated], base, env)
    from compose_aggregate import compose_current
    module, comp, _, _ = compose_current()
    build = read_json(base / "integration05/aggregate_build/build.json")
    require(sha(module) == comp["merged_sha256"] and len(build["sources"]) == (28 if with_owner else 26),
            "Incomplete link or composition")
    return module, comp, build


def build(args):
    require(hash_file(args.archive) == ARCHIVE_SHA, "Unexpected source archive")
    expected = read_json(BOARD / "history-0603/validation.json")
    expected_source = expected["selection_change"]["patched_observer_source_lf_sha256"]
    args.scratch.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.scratch) as tmp, ZipFile(args.archive) as context:
        tree = Path(tmp).resolve()
        env = environment(tree)
        env["GIT_CEILING_DIRECTORIES"] = str(tree.parent)
        require(run([args.zig, "version"], tree, env).strip() == b"0.14.1", "Use Zig 0.14.1")
        base, old, ref = prepare(context, tree, args.stock)
        sys.path[:0] = [str(base / "packaging05"), str(args.packages)]
        from pack_fv import compose_fv
        import lzma_known_size
        encoder_sha = next(r["sha256"] for r in ref["bindings"] if PureWindowsPath(r["path"]).name == "liblzma-5.dll")
        require(hash_file(args.encoder) == encoder_sha, "Unexpected LZMA encoder")
        lzma_known_size.DLL = args.encoder
        def pack(module):
            memory, report = compose_fv(module, sha(module), ref["inner_encoding"],
                                        ref["lzma_dictionary_bytes"], ref["encoder_search_depth"])
            return memory["candidate"], report
        pristine, _, original_build = compile_module(base, args.zig, env, args.packages)
        require(sha(pristine) == MODULE_SHA and original_build["sha256"] == old["extension_sha256"],
                "The unchanged source target did not reproduce the archived AMITSE")
        control_cap, _ = pack(pristine)
        require(sha(control_cap) == HISTORICAL_CAP_SHA, "Historical CAP control failed")
        del control_cap
        observer = base / "integration05/observer05.c"
        observer.write_bytes(observer.read_bytes().replace(b"\r\n", b"\n"))
        run(["git", "apply", "--no-index", "--whitespace=nowarn", PATCH], base, env)
        run([sys.executable, "-B", base / "integration05/make_static_sources.py"], base, env)
        generated = base / "integration05/observer_static05.c"
        require(sha(generated.read_bytes().replace(b"\r\n", b"\n")) == expected_source, "Wrong selected-control change")
        selected, _, _ = compile_module(base, args.zig, env, args.packages)
        selected_cap, _ = pack(selected)
        selected_id = {"capsule_sha256":sha(selected_cap),"module_sha256":sha(selected)}
        require(selected_id == {"capsule_sha256":"57755556e07808a34c4a13cf4aaec9d0634d0c16b77bbb0cfd62a4e624969155",
                                "module_sha256":"1df9afd0c3d6056859e509f9f98387ac55ddc2d04ca6301fcedcb84a64ac37ae"},
                "The selection-only build changed")
        del selected_cap, selected
        stage_owner(base)
        run(["git","apply","--no-index","--whitespace=nowarn",HERE / "management-login.patch"],base,env)
        run([sys.executable,"-B",base / "integration05/make_static_sources.py"],base,env)
        module, comp, final_build = compile_module(base, args.zig, env, args.packages, with_owner=True)
        capsule, packing = pack(module)
        require(sha(module) != MODULE_SHA and sha(capsule) != HISTORICAL_CAP_SHA and len(capsule) == stock.CAP_LENGTH,
                "Expected a distinct, complete SE review image")
        with tempfile.TemporaryDirectory(dir=tree) as staged:
            stage = Path(staged)
            img, pe = stage / CAP_NAME, stage / PE_NAME
            img.write_bytes(capsule)
            pe.write_bytes(module)
            from readback import verify_files
            result = verify_files(img, pe, args.stock, comp, final_build, tree)
            from inventory import scan
            session_inputs = scan((PurePosixPath(item.filename), lambda item=item: context.read(item))
                                  for item in context.infolist() if not item.is_dir())
            sys.path.insert(0,str(HERE / "tests"))
            from exercise import run_suite
            result["host_callback_regression"] = run_suite(base,tree,env,args.zig)
            info = {"board": "ASUS Pro WS W890E-SAGE SE", "id": "A5709", "version": "0603",
                    "classification":"offline review; no live platform login provider",
                    "baseline_commit": BASELINE, "archive_sha256": ARCHIVE_SHA, "factory_sha256": FACTORY_SHA,
                    "historical_archive_sdk_signature_scan": session_inputs,
                    "historical_control": {"from_source": True, "module_sha256": sha(pristine),
                                           "capsule_sha256": HISTORICAL_CAP_SHA},
                    "selection_only_control": selected_id, "with_login_guard_observer_lf_sha256":
                        sha(generated.read_bytes().replace(b"\r\n",b"\n")),
                    "patched_observer_lf_sha256": expected_source, "compiler": "Zig 0.14.1",
                    "extension_sha256": final_build["sha256"], "translation_units": len(final_build["sources"]),
                    "compiled_source_sha256": {PureWindowsPath(k).as_posix().removeprefix(PREFIX):v
                                               for k,v in final_build["sources"].items()},
                    "setup_owner_header_sha256":hash_file(BOARD / "native-change-0603/change.h"),
                    "preserved_other_inner_files": packing["preserved_other_inner_files"],
                    "preserved_other_outer_files": packing["preserved_other_outer_files"], **result}
            dump(stage / "validation.json", info)
            publish(stage,args.out)
    return info


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("archive", "stock", "zig", "encoder", "packages", "scratch", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    for name in vars(args):
        setattr(args, name, getattr(args, name).resolve())
    require(".tmp-codex" in args.scratch.parts, "Use project-local temporary storage")
    result = build(args)
    print(json.dumps({"file": CAP_NAME, "bytes": result["capsule_bytes"], "sha256": result["capsule_sha256"],
                      "module_sha256": result["module_sha256"]}))


if __name__ == "__main__":
    main()

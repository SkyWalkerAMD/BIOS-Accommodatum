"""1904 NATIVE12 static menu binding and independent OVMF HII database regression."""

import argparse
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

import firmware as fw


HERE = Path(__file__).resolve().parent
RESOURCE_HASH = "1f0a31e8582dbeabd4a2cc39500d2843e4b7cee0ed5b8b086bdbf5bd348f0cae"
OVMF_CODE_HASH = "33090cc07675baa5190d9f1e84bf5176b33bcbfa9bacac522961150cdb6dbb2a"
OVMF_VARS_HASH = "5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e"
LANGUAGES = ["en-US", "fr-FR", "zh-cht", "zh-chs", "ja-JP", "de-DE", "es-ES", "ru-RU", "ko-KR", "x-UEFI-AMI"]
PROMPTS = ["Ai Tweaker Password",
           "Set or change the independent Ai Tweaker password. Current password is required to change it.",
           "Clear Ai Tweaker Password",
           "Authenticate the current password to explicitly disable Ai Tweaker protection."]
FROZEN_SOURCE_LF = {"efi.h": "e197af0832b9a7b4f1d575e81f9fa1a1c96e04f2c0e016a5b501f50e3b904127",
                    "policy_ifr.inc": "dfb63401f89d18cd4423e7ca661e69139a5caa0ff96a5e6ed64692a92c117eda"}
SET, CLEAR = 0xffe0, 0xffe1
SECURITY, TWEAKER = 0x271e, 0x2714


def sha_file(path):
    return fw.sha(path.read_bytes())


def source_digest(filename):
    return fw.sha((HERE/filename).read_bytes().replace(b"\r\n", b"\n"))


def native_binding(candidate, stock):
    package, forms, languages = fw.resources(candidate["Setup"])
    fw.require(fw.sha(package) == RESOURCE_HASH and list(languages) == LANGUAGES, "Unexpected 1904 Setup HII")
    titles, ends, questions, links = fw.form_info(forms)
    reachable, todo = set(), [TWEAKER]
    while todo:
        fid = todo.pop()
        if fid not in reachable:
            reachable.add(fid)
            todo.extend(target for target in links.get(fid, ()) if target in titles)
    protected = sorted(reachable | {0x2712, 0x272c})
    table = struct.pack(f"<{len(protected)}H", *protected)
    fw.require(all(pe.count(table) == 1 for pe in candidate.values()), "Missing unique form-ID policy table")
    reachable_questions = [q for q in questions if q[0] in reachable]
    fw.require(len(reachable) == 26 and len(reachable_questions) == 1986
               and not any(op == 8 for _, op, _, _ in reachable_questions), "Ai Tweaker IFR shape changed")
    fw.require(not any(qid in (SET, CLEAR) for _, _, qid, _ in questions), "Reserved management ID collision")
    admin_user = {qid: prompt for page, op, qid, prompt in questions if page == SECURITY and op == 8}
    fw.require(set(admin_user) == {0x18, 0x19}, "Unexpected original Security password questions")
    for text in PROMPTS:
        fw.require(candidate["Provider"].count((text+"\0").encode("utf-16le")) == 1,
                   "Frozen provider management label missing or ambiguous")
    new_table = fw.setup_config_pe(candidate["Setup"])
    fw.require(new_table == [0x1524, 0x1a7aa4, 0x1a75f8], "Candidate ConfigAccess table changed")
    data = {
        "candidate_sha256": fw.CANDIDATE, "candidate_PE32_sha256": fw.MODULE_HASHES,
        "Setup_package_list_guid": fw.GUIDS["Setup"], "Setup_formset_guid": str(fw.FORMSET),
        "Setup_HII_resource_sha256": fw.sha(package), "forms_package_sha256": fw.sha(forms),
        "resource_bytes": len(package), "forms_bytes": len(forms), "languages": list(languages),
        "Setup_forms": len(titles), "Security_form_id": hex(SECURITY), "Ai_Tweaker_root": hex(TWEAKER),
        "original_Security_PASSWORD_qids": {"Administrator Password": "0x0018", "User Password": "0x0019"},
        "new_Security_ACTION_qids": {"set_or_change": "0xffe0", "clear": "0xffe1"},
        "static_local_REF_reachable_forms": len(reachable), "question_opcodes_in_reachable_forms": len(reachable_questions),
        "PASSWORD_opcodes_in_reachable_forms": 0, "policy_form_ids": list(map(hex, protected)),
        "policy_array_unique_in": list(candidate), "policy_array_scope": "28 form IDs: 26 reachable by static local REF plus My Favorites (0x2712) and ASUS User Profile (0x272c)",
        "independent_management_prompts_verified_in_provider_PE32": True,
        "candidate_ConfigAccess_table_RVAs": dict(zip(("ExtractConfig", "RouteConfig", "Callback"), map(hex, new_table))),
        "stock_resource_supplied_and_compared": stock is not None,
    }
    if stock is not None:
        stock_list, _, _ = fw.resources(stock["Setup"])
        old_table = fw.setup_config_pe(stock["Setup"])
        fw.require(package == stock_list and old_table == [new_table[0], 0x152c, 0x1534],
                   "Original HII or native ConfigAccess comparison failed")
        data["stock_sha256"] = fw.STOCK
        data["stock_and_candidate_entire_Setup_HII_identical"] = True
        data["stock_ConfigAccess_table_RVAs"] = dict(zip(("ExtractConfig", "RouteConfig", "Callback"), map(hex, old_table)))
    constants = {"PACKAGE_BYTES": len(package), "PROVIDER_BYTES": len(candidate["Provider"]), "FORMS_BYTES": len(forms),
                 "SECURITY_END": ends[SECURITY], "SECURITY_TITLE": titles[SECURITY], "TWEAKER_TITLE": titles[TWEAKER],
                 "ADMIN_PROMPT": admin_user[0x18], "USER_PROMPT": admin_user[0x19], "LANGUAGE_COUNT": len(languages),
                 "FAVORITES_TITLE": titles[0x2712], "PROFILE_TITLE": titles[0x272c]}
    return data, constants, fw.TEST_LIST.bytes_le + package[16:]


def local_env(work):
    env = os.environ.copy()
    for var, leaf in {"TEMP": "tmp", "TMP": "tmp", "TMPDIR": "tmp", "CARGO_TARGET_DIR": "cargo-target",
                      "CARGO_HOME": "cargo-home", "GOCACHE": "go-build", "GOMODCACHE": "go-mod",
                      "GARBLE_CACHE": "garble-cache", "UV_CACHE_DIR": "uv-cache", "PIP_CACHE_DIR": "pip-cache",
                      "npm_config_cache": "npm-cache", "ZIG_GLOBAL_CACHE_DIR": "zig-global",
                      "ZIG_LOCAL_CACHE_DIR": "zig-local"}.items():
        env[var] = str(work / leaf)
    (work / "tmp").mkdir(exist_ok=True)
    return env


def run_ovmf(args, constants, package, provider):
    args.work.mkdir(exist_ok=True, parents=True)
    env = local_env(args.work)
    fw.require(sha_file(args.ovmf_code) == OVMF_CODE_HASH and sha_file(args.ovmf_vars) == OVMF_VARS_HASH,
               "Unexpected OVMF template hash")
    run = Path(tempfile.mkdtemp(prefix="run-", dir=args.work))
    print(f"OVMF work directory: {run}", flush=True)
    media = run / "media"
    efi = media / "EFI" / "BOOT" / "BOOTX64.EFI"
    efi.parent.mkdir(parents=True)
    (run / "package.bin").write_bytes(package)
    (run / "provider.bin").write_bytes(provider)
    header = [f"#define {name} {value}u" for name, value in constants.items()]
    header.append("static char *native_languages[] = {" + ",".join(json.dumps(s) for s in LANGUAGES) + "};")
    (run / "native_inputs.h").write_text("\n".join(header) + "\n", encoding="ascii")
    asm = """.section .rdata,"dr"
.p2align 4
.global test_package
test_package: .incbin "package.bin"
.p2align 4
.global frozen_provider
frozen_provider: .incbin "provider.bin"
"""
    (run / "inputs.S").write_text(asm, encoding="ascii")
    common = [str(args.zig), "clang", "-target", "x86_64-unknown-windows-msvc", "-c"]
    compile_options = ["-nostdinc", "-isystem", str(args.zig.parent / "lib/include"), "-I", str(run),
                       "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-builtin",
                       "-fno-stack-protector", "-mno-red-zone", "-mno-stack-arg-probe", "-fshort-wchar"]
    def execute(cmd):
        subprocess.run(cmd, cwd=run, env=env, check=True)
    execute(common + compile_options + [str(HERE / "hii_guest.c"), "-o", "guest.obj"])
    execute(common + ["inputs.S", "-o", "inputs.obj"])
    execute([str(args.zig), "lld-link", "/subsystem:efi_application", "/entry:efi_main", "/nodefaultlib",
             "/machine:x64", "/dynamicbase", "/fixed:no", "/nxcompat", "/timestamp:0", "/out:" + str(efi),
             "guest.obj", "inputs.obj"])
    vars_copy = run / "vars.fd"
    shutil.copyfile(args.ovmf_vars, vars_copy)
    debug = run / "debug.log"
    # vvfat exports only our one-file, read-only boot tree. The firmware CODE is
    # also read-only. QEMU can persist variables only into the disposable copy.
    disk = json.dumps({"driver": "vvfat", "dir": str(media), "rw": False, "read-only": True,
                       "node-name": "testdisk"})
    cmd = [str(args.qemu), "-L", str(args.qemu.parent / "share"), "-machine", "q35,accel=tcg", "-cpu", "max",
           "-m", "512", "-smp", "1", "-nic", "none", "-display", "none", "-monitor", "none", "-serial", "none",
           "-debugcon", "file:" + str(debug), "-global", "isa-debugcon.iobase=0x402",
           "-device", "isa-debug-exit,iobase=0xf4,iosize=0x4",
           "-drive", f"if=pflash,format=raw,unit=0,readonly=on,file={args.ovmf_code}",
           "-drive", f"if=pflash,format=raw,unit=1,file={vars_copy}", "-blockdev", disk,
           "-device", "qemu-xhci,id=xhci", "-device", "usb-storage,bus=xhci.0,drive=testdisk,bootindex=1"]
    with (run / "stderr.log").open("wb") as err:
        proc = subprocess.run(cmd, cwd=run, env=env, stdout=subprocess.DEVNULL, stderr=err,
                              creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=90)
    lines = [line for line in debug.read_bytes().decode("ascii", "replace").splitlines() if line.startswith("MENU ")] if debug.exists() else []
    if proc.returncode != 33 or not lines or lines[-1] != "MENU COMPLETE" or any(l.startswith("MENU FAIL") for l in lines):
        raise RuntimeError(f"HII fixture exit={proc.returncode}; last markers: {lines[-4:]}. See {run}")
    fw.require([s[10:] for s in lines if s.startswith("MENU LANG ")] == LANGUAGES, "Incomplete language readback")
    markers = ("\n".join(lines)+"\n").encode("ascii")
    result = {"scope": "Full native IFR and ten native string packages on an independent test handle in real OVMF HII Database and HII String services",
            "frozen_provider": "UEFI LoadImage/StartImage; independent handle only; no owner or password authorization",
            "positive_insertion": "Compiled frozen pure IFR transformation; test harness owns HII updates and standard string calls",
            "test_list_guid": str(fw.TEST_LIST), "changed_input_bytes": "Test package-list GUID only; inner forms and string packages preserved",
            "exit_code": proc.returncode, "checks": [line[10:] for line in lines if line.startswith("MENU PASS ")],
            "check_count": sum(line.startswith("MENU PASS ") for line in lines), "language_readback": LANGUAGES,
            "guest_efi_sha256": sha_file(efi), "guest_markers_sha256": fw.sha(markers),
            "OVMF_CODE_sha256": OVMF_CODE_HASH, "OVMF_VARS_template_sha256": OVMF_VARS_HASH,
            "zig_sha256": sha_file(args.zig), "qemu_sha256": sha_file(args.qemu),
            "ASUS_Setup_or_AMITSE_entrypoints_started": False, "actual_ASUS_browser_actions_dispatched": False,
            "native_ConfigAccess_callbacks_executed": False}
    if args.markers:
        args.markers.write_bytes(markers)
    fw.require(run.resolve().parent == args.work.resolve() and run.name.startswith("run-"),
               "Refuse to clean an unexpected work directory")
    shutil.rmtree(run)
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--candidate", required=True, type=Path, help="NATIVE12 review image or public review ZIP")
    p.add_argument("--stock", type=Path, help="1904 official CAP, ASUS ZIP or baseline ZIP")
    p.add_argument("--static-only", action="store_true")
    for k in ("zig", "qemu", "ovmf-code", "ovmf-vars"):
        p.add_argument("--" + k, type=Path)
    p.add_argument("--work", type=Path, default=Path(".tmp-codex/W790E-SAGE-SE/native-menu"))
    p.add_argument("--report", type=Path)
    p.add_argument("--markers", type=Path, help="save only guest HII test markers with LF line endings")
    args = p.parse_args()
    if not args.static_only:
        for k in ("zig", "qemu", "ovmf_code", "ovmf_vars"):
            value = getattr(args, k)
            if value is None:
                p.error("--" + k.replace("_", "-") + " is required for the OVMF test")
            setattr(args, k, value.resolve(strict=True))
        args.work = args.work.resolve()
    candidate = fw.modules(fw.read_image(args.candidate))
    fw.require(all(source_digest(k) == v for k, v in FROZEN_SOURCE_LF.items()), "Frozen ABI or IFR source drift")
    stock = fw.modules(fw.read_image(args.stock, True), True) if args.stock else None
    static, constants, package = native_binding(candidate, stock)
    result = {"board": "ASUS Pro WS W790E-SAGE SE", "version": "1904 NATIVE12", "static_native_binding": static}
    if not args.static_only:
        result["OVMF_HII"] = run_ovmf(args, constants, package, candidate["Provider"])
    result["source_lf_sha256"] = {f: source_digest(f) for f in ("firmware.py", "verify_menu.py", "hii_guest.c", "policy_ifr.inc", "efi.h")}
    result["status"] = "PASS_STATIC_NATIVE_BINDINGS" if args.static_only else "PASS_STATIC_AND_INDEPENDENT_OVMF_HII"
    text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    if args.report:
        args.report.write_bytes(text.encode("utf-8"))
    print(text, end="")


if __name__ == "__main__":
    main()

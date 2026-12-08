"""Inspect local SE 0603 environment candidates, without starting a VM or extracting archives."""
import argparse
from collections import Counter
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import zipfile


BASELINE = "1d685fe897e1aba671d69fd602faeb52a5413a29"
CAP = "c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1"
OTHER = "405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e"
SE_ZIP = "W890E-SAGE-SE-current-context.zip"
CAP_ZIP = "W890E-SAGE-SE-latest-local-progress.zip"
PUBLIC_ZIP = "W890E-SAGE-SE-0603-TEST-COMPONENTS.zip"
STATE_EXT = set(".qcow .qcow2 .vhd .vhdx .vmdk .vdi .vmx .vmem .vmsn .vmss .nvram .vbox "
                ".sav .ova .ovf .vma .vmrs .vmgs .vmcx .vmstate .checkpoint .ckpt .simics "
                ".pltf .sim .vmconf .state .mem .dmp .vmcore .ram .dump .snap .snapshot".split())
DISK_EXT = {".img", ".raw", ".iso"}
CONTAINER_EXT = {".zip", ".tar", ".tgz", ".gz", ".xz", ".7z", ".rar", ".zst", ".ova"}
CONFIG_EXT = {".conf", ".cfg", ".vmx", ".xml", ".json", ".toml", ".ini", ".yaml", ".yml", ".simics"}
MAGIC_EXT = STATE_EXT | DISK_EXT | {".bin", ".fd", ".dat", ""}
SOURCE_EXT = {".c", ".h", ".cc", ".cpp", ".py", ".dml", ".repl", ".resc", ".simics", ".fdf", ".dsc"}
MACHINE_SOURCE = re.compile(rb"\b(?:TYPE_MACHINE|MACHINE_TYPE_NAME|DEFINE_MACHINE|"
                            rb"SIM_register_class|SIM_add_configuration)\b|"
                            rb"\bclass\s+\w+\s*\(\s*(?:X86Board|AbstractBoard)\b|"
                            rb"^\s*CPU\s*:\s*CPU\.\w+",re.M)
SCOPE = {
    "firmware": "local/BIOS-firmware", "build_inputs": "local/BIOS-build-inputs",
    "private_context": "local/BIOS-private-current-evidence",
    "board_research": "local/BIOS/W890E-SAGE-SE", "shared_research": "local/BIOS/shared",
    "reference_research": "local/BIOS/references", "board_track": "local/tracks/W890E-SAGE-SE",
    "board_handoff": "local/handoff", "public_board": "W890E-SAGE-SE",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def local_files(directory):
    for root, dirs, names in os.walk(directory, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in {".git", "__pycache__", "inputs-0603"}
                          and not Path(root, d).is_symlink()
                          and not getattr(Path(root, d), "is_junction", lambda: False)())
        for name in sorted(names):
            p = Path(root, name)
            if p.is_file() and not p.is_symlink():
                yield p


@contextmanager
def open_item(path, archive, member):
    with (path.open("rb") if archive is None else archive.open(member)) as stream:
        yield stream


def hash_stream(stream):
    sha = hashlib.sha256()
    while chunk := stream.read(1024*1024):
        sha.update(chunk)
    return sha.hexdigest()


def disk_magic(head):
    for signature, kind in ((b"QFI\xfb","qcow"), (b"QEVM","qemu_migration"), (b"vhdxfile","vhdx"),
                            (b"conectix","vhd"), (b"KDMV","vmdk"), (b"# Disk DescriptorFile","vmdk"),
                            (b"\x7fVirtualBox SavedState","virtualbox_state"),
                            (b"# Simics checkpoint","simics_checkpoint")):
        if head.startswith(signature):
            return kind
    if head[64:68] == b"\x7f\x10\xda\xbe":
        return "vdi"
    if head[32769:32774] == b"CD001":
        return "iso9660"
    return None


def model_config(data):
    text = data.lower()
    if b"<domain" in text and b"<devices" in text and b"<os>" in text:
        return "libvirt_domain"
    if b"<" in text and b":envelope" in text and b"virtualsystem" in text:
        return "ovf_descriptor"
    if b'config.version' in text and b'virtualhw.version' in text:
        return "vmware_config"
    if b"# simics checkpoint" in text or (b"object sim type sim" in text and b"object" in text):
        return "simics_checkpoint"
    return None


def inspect(root, qemu=None):
    counts, flags, facts = {}, Counter(), {}
    private_bins, commands, qemu_machines = Counter(), Counter(), Counter()
    sources = dict(SCOPE)
    adjacent = root.parent/"BIOS-Parametrorum-Praedefinitorum/boards/asus-pro-ws-w890e-sage-se"
    if adjacent.is_dir():
        sources["adjacent_parameter_board"] = adjacent
    for label, rel in sources.items():
        folder = root/rel
        require(folder.is_dir(), "A documented local scope is unavailable: "+label)
        counts[label] = Counter()

        def item(path, archive=None, member=None):
            filename = PurePosixPath(member.filename.replace("\\","/")) if member else PurePosixPath(path.name)
            basename, ext = filename.name.lower(), filename.suffix.lower()
            group = counts[label]
            group["archive_members" if member else "files"] += 1
            if member and ext in CONTAINER_EXT:
                flags["nested_container_needs_review"] += 1
            if ext in STATE_EXT:
                flags["state_or_model_extension"] += 1
            # A Toolchain ZIP is inventoried by central directory, not by interpreting its SDK's configs.
            toolchain = member and label=="build_inputs" and path.name.startswith("zig-")
            if ext in MAGIC_EXT and not toolchain:
                group["binary_headers_read"] += 1
                with open_item(path,archive,member) as stream:
                    kind = disk_magic(stream.read(32774))
                if ext in DISK_EXT or kind:
                    documented = (kind=="iso9660" and label=="firmware" and member and
                                  filename.as_posix()=="W790E-SAGE-SE/components/SAGE-N13-RAMTEST09-NOFLASH.iso")
                    if documented:
                        with open_item(path,archive,member) as stream:
                            facts["other_board_ram_test_iso_sha256"] = hash_stream(stream)
                        with open_item(path,archive,member) as stream:
                            stream.seek(32808)
                            require(stream.read(32).rstrip()==b"SAGE_N13_RAM09","Unrecognised RAM test volume label")
                            facts["other_board_ram_test_iso_volume"]="SAGE_N13_RAM09"
                    else:
                        flags["other_disk_or_saved_state_headers"] += 1
            if (ext in CONFIG_EXT or basename in {"config","checkpoint"}) and not toolchain:
                with open_item(path,archive,member) as stream:
                    header = stream.read(8192)
                group["config_headers_read"] += 1
                if model_config(header):
                    flags["machine_configuration_signature"] += 1
            if label in {"board_research","reference_research","shared_research"} and ext in SOURCE_EXT:
                with open_item(path,archive,member) as stream:
                    source=stream.read()
                group["sources_checked_for_machine_declarations"] += 1
                if MACHINE_SOURCE.search(source) or ext in {".dml",".repl",".resc",".simics"}:
                    flags["candidate_machine_model_source"] += 1
                if b"DfxSimicsEnvironment" in source:
                    facts["setup_structure_sources_with_simics_field"] = facts.get("setup_structure_sources_with_simics_field",0)+1
            if label=="private_context" and path.name==SE_ZIP and member:
                commands["members"] += 1
                if ext==".bin":
                    if basename.endswith(".forms.bin"):
                        family="HII forms"
                    elif "synthetic" in filename.parts:
                        family="synthetic records"
                    elif "public_signature_material" in filename.parts or basename=="fwkey.bin":
                        family="signature material"
                    elif basename=="amitsesetupdata.bin":
                        family="AMITSE layout"
                    else:
                        family="unclassified"
                        flags["unclassified_private_binary"] += 1
                    private_bins[family] += 1
                if basename=="qemu_command.json":
                    argv = json.loads(archive.read(member))
                    require(isinstance(argv,list) and all(isinstance(x,str) for x in argv),
                            "Unrecognised command record schema")
                    values = [argv[j+1] for j,s in enumerate(argv[:-1]) if s=="-machine"]
                    # Publish only a known simulator label; arbitrary literals can contain private paths.
                    machine = "q35,accel=tcg" if values==["q35,accel=tcg"] else "unrecognised"
                    qemu_machines[machine] += 1
                    if machine=="unrecognised":
                        flags["additional_machine_record"] += 1
                    if any(s in argv for s in ("-loadvm","-incoming","-readconfig")):
                        commands["restore_or_external_config"] += 1
                        flags["restore_or_external_config_command"] += 1
                    if any("edk2" in s.lower() for s in argv):
                        commands["edk2_pflash"] += 1
                if basename=="snapshot.json":
                    document = json.loads(archive.read(member))
                    fields = {"schema","status","scope","module","unverified_leads","future_scope","unknown"}
                    known = isinstance(document,dict) and set(document)==fields
                    commands["research_snapshot_records"] += int(known)
                    if not known:
                        flags["snapshot_record_schema_needs_review"] += 1
                if basename=="hpm.conf":
                    commands["firmware_update_backend_configs"] += int("backend_inputs" in filename.parts)
            if member and label=="firmware" and path.name==CAP_ZIP and ext==".cap":
                with open_item(path,archive,member) as stream:
                    facts["stock_cap_sha256"] = hash_stream(stream)
                facts["stock_cap_bytes"] = member.file_size
            if member and label=="public_board" and path.name==PUBLIC_ZIP and ext==".efi":
                facts["public_se_component_efi_count"] = facts.get("public_se_component_efi_count",0)+1

        for path in local_files(folder):
            item(path)
            if path.suffix.lower()==".zip":
                counts[label]["zip_archives"] += 1
                with zipfile.ZipFile(path) as archive:
                    for member in archive.infolist():
                        if not member.is_dir():
                            item(path,archive,member)
            elif path.suffix.lower() in CONTAINER_EXT:
                flags["uninspected_container_format"] += 1

    require(facts.get("stock_cap_sha256")==CAP and facts.get("stock_cap_bytes")==67112960,
            "Original SE 0603 input was not reidentified")
    native = json.loads((root/"local/tracks/W890E-SAGE-SE/native-0603/results/native-results.json").read_bytes())
    require(native["stock_cap_sha256"]==CAP, "Prior native result belongs to another capsule")
    generic = root/"local/BIOS-build-inputs/tools/qemu-11.1.0/share"
    for name, key in (("edk2-x86_64-code.fd","ovmf_code_sha256"),
                      ("edk2-i386-vars.fd","ovmf_blank_vars_sha256")):
        with (generic/name).open("rb") as stream:
            facts[key]=hash_stream(stream)
        require(facts[key]==native[key],"OVMF input differs from the prior fixture")
    if qemu is not None:
        with qemu.open("rb") as stream:
            matches=hash_stream(stream)==native["qemu_exe_sha256"]
        facts["shared_qemu_matches_prior_executable"]=matches
        if not matches:
            flags["shared_emulator_identity_changed"] += 1
    other = root/"local/tracks/W890-SAGE"
    baseline = json.loads((other/"baseline.json").read_bytes())
    require(baseline["model"]=="ASUS Pro WS W890-SAGE" and baseline["firmware"]["cap_sha256"]==OTHER,
            "Other-board baseline identity changed")
    facts["non_se_native_reports"] = 0
    for name in ("chain-result.json", "stop-result.json"):
        r = json.loads((other/"native-startup"/name).read_bytes())
        require(r["stock_cap_sha256"]==OTHER and r["model"]==baseline["model"],"Nearby board identity changed")
        facts["non_se_native_reports"] += 1
    facts["non_se_cap_sha256"]=OTHER
    if adjacent.is_dir():
        matched=0
        for p in adjacent.rglob("*.json"):
            data=json.loads(p.read_bytes())
            matched+=data.get("cap_sha256")==CAP
        facts["matching_se_parameter_jsons"]=matched
    loose_caches = (root/"local/BIOS/.tmp-codex", root/".tmp-codex/w890e-0603",
                    root/".tmp-codex/w890e-native0603")
    flags["cache_state_or_model_filenames"] += sum(p.suffix.lower() in STATE_EXT | DISK_EXT
                                                 for base in loose_caches if base.is_dir()
                                                 for p in local_files(base))
    return {"baseline_commit":BASELINE, "scope":dict(sorted((k,dict(sorted(v.items()))) for k,v in counts.items())),
            "verified_facts":facts, "se_private_binary_categories":dict(sorted(private_bins.items())),
            "se_private_qemu_machines":dict(sorted(qemu_machines.items())),
            "se_private_other_records":dict(sorted(commands.items())),
            "unresolved_candidate_counts":dict(sorted((k,v) for k,v in flags.items() if v)),
            "assessment":"manual review required" if any(flags.values()) else "no runnable SE 0603 environment identified"}


if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root",type=Path,default=Path.cwd(),help="development project with local dependencies")
    parser.add_argument("--shared-qemu",type=Path,help="optional shared QEMU executable; hash comparison only")
    parser.add_argument("--report",type=Path,help="optional output path for the aggregate JSON")
    args=parser.parse_args()
    result=inspect(args.root.resolve(),args.shared_qemu)
    output=json.dumps(result,indent=2,ensure_ascii=False)+"\n"
    if args.report:
        args.report.write_bytes(output.encode("utf-8"))
    else:
        print(output,end="")

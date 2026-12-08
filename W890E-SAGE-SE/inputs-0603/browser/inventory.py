"""Audit selected local SDK/source inputs without exporting their contents or paths."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import zipfile

from check_interfaces import emit, STANDARD


BUILD_SUFFIXES = {".sdl", ".sd", ".vfr", ".hfr", ".cif", ".inf", ".dec", ".dsc", ".fdf", ".uni"}
SOURCE_SUFFIXES = {".c", ".h", ".cpp", ".hpp", ".inc"} | BUILD_SUFFIXES
# Search named candidates, without assuming that a vendor has to use these spellings.
SIGNATURES = {
    "EDK_form_browser_extension": rb"\b(?:EFI|EDKII)_FORM_BROWSER_EXTENSION2?_PROTOCOL\b",
    "EDK_form_display_engine": rb"\bEDKII_FORM_DISPLAY_ENGINE_PROTOCOL\b",
    "UEFI_user_manager": rb"\bEFI_USER_MANAGER_PROTOCOL\b",
    "AMI_post_manager": rb"\b(?:AMI|EFI)_POST_MANAGER_PROTOCOL\b",
    "AMI_ASUS_setup_protocol": rb"\b(?:AMI_TSE|AMITSE|ASUS)_[A-Z0-9_]*(?:BROWSER|PAGE|SETUP|PRIVILEGE|PASSWORD)[A-Z0-9_]*PROTOCOL\b",
}
HEADERS = {
    "FormBrowser2.h": "EFI_FORM_BROWSER2_PROTOCOL",
    "HiiConfigAccess.h": "EFI_HII_CONFIG_ACCESS_PROTOCOL",
    "HiiDatabase.h": "EFI_HII_DATABASE_PROTOCOL",
}
CANDIDATE_NAMES = {
    "formbrowserex.h", "formbrowserex2.h", "formdisplayengine.h", "usermanager.h",
    "amitse.h", "amitseprotocol.h", "postmanager.h", "amipostmanager.h",
    "amitsepkg.dec", "amimodulepkg.dec", "tselite.sdl",
}


def scan(files):
    counts = Counter()
    build = Counter()
    names = Counter()
    signatures = {k: 0 for k in SIGNATURES}
    matchers = {name: re.compile(pattern) for name, pattern in SIGNATURES.items()}
    for path, read in files:
        counts["files"] += 1
        suffix = path.suffix.lower()
        if suffix in BUILD_SUFFIXES:
            build[suffix] += 1
        if path.name.lower() in CANDIDATE_NAMES:
            names[path.name.lower()] += 1
        if suffix in SOURCE_SUFFIXES:
            counts["source_files_checked"] += 1
            data = read()
            for name, pattern in matchers.items():
                if pattern.search(data):
                    signatures[name] += 1
    return {"files": counts["files"], "source_files_checked": counts["source_files_checked"],
            "build_file_extensions": dict(sorted(build.items())), "candidate_names": dict(sorted(names.items())),
            "files_with_candidate_symbols": signatures}


def scan_archive(path, prefix=""):
    with zipfile.ZipFile(path) as archive:
        return scan((PurePosixPath(i.filename), lambda entry=i: archive.read(entry)) for i in archive.infolist()
                    if not i.is_dir() and i.filename.startswith(prefix))


def archived_evidence(path):
    def member(component, name):
        item, = [i for i in archive.infolist()
                 if component in PurePosixPath(i.filename).parts and PurePosixPath(i.filename).name == name]
        return archive.read(item)

    def bound(raw, record):
        return len(raw) == record["bytes"] and hashlib.sha256(raw).hexdigest() == record["sha256"]

    with zipfile.ZipFile(path) as archive:
        summary = json.loads(member("hardware_delta07", "component_manifest.json"))
        notes = json.loads(member("hardware_delta07", "session_progress.json"))
        raw = member("hardware_delta07", "reconciled.json")
        description, = [x for x in summary["files"]
                        if PurePosixPath(x["path"].replace("\\", "/")).name == "reconciled.json"]
        if not bound(raw, description):
            raise ValueError("Archived reconciliation differs from its manifest")
        reconciliation = json.loads(raw)
        log = reconciliation["log"]
        packet_found = any(bound(archive.read(i), log) for i in archive.infolist() if i.file_size == log["bytes"])
        parser = json.loads(member("hardware_parser07", "component_manifest.json"))
        # Private logs also carry site-specific data. Only these typed fields leave this reader.
        return {
            "notes_name_the_board_and_version": "ASUS Pro WS W890E-SAGE SE 0603" in notes["target"],
            "notes_mark_hardware_collection": notes["collector_executed_on_hardware_proven"] is True,
            "manifest_marks_original_main": summary["original_main_observed"] is True,
            "manifest_post_setup_only": summary["post_setup_observations_only"] is True,
            "manifest_password_operations": int(summary["password_operations"]),
            "bound_structure_packet_found": packet_found,
            "reconciliation_grants_authority": reconciliation["authorization"] is True,
            "parser_claims_production_callback_authority": parser["production_callback_authority"] is True,
        }


def header_declaration(path, protocol):
    raw = path.read_bytes().replace(b"\r\n", b"\n")
    source = raw.decode("utf-8-sig")
    definition = re.search(r"#define\s+" + protocol + r"_GUID[^\n]*\n([^\n]+)", source)
    declaration = re.search(r"struct\s+_" + protocol + r"\s*\{([^}]*)\};", source, re.S)
    if not definition or not declaration:
        raise ValueError(f"Missing expected GUID or declaration in {path.name}")
    numbers = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", definition[1])]
    if len(numbers) != 11:
        raise ValueError(f"Expected eleven GUID fields in {path.name}")
    a, b, c, d, e, *node = numbers
    guid = f"{a:08x}-{b:04x}-{c:04x}-{d:02x}{e:02x}-" + "".join(f"{n:02x}" for n in node)
    if guid != STANDARD[protocol]:
        raise ValueError(f"Reference GUID disagrees with the stock check for {protocol}")
    return {"sha256_lf": hashlib.sha256(raw).hexdigest(), "guid": guid,
            "members": re.findall(r"\bEFI_[A-Z0-9_]+\s+(\w+)\s*;", declaration[1])}


def inventory(args):
    if not args.board_source.is_dir():
        raise ValueError("Expected the local W890E-SAGE-SE source directory")
    tree = scan((p, p.read_bytes) for p in args.board_source.rglob("*") if p.is_file())
    context = scan_archive(args.board_evidence)
    components = scan_archive(args.project_components, "sources/W890E-SAGE-SE/")
    if not all(group["source_files_checked"] for group in (tree, context, components)):
        raise ValueError("One or more inputs contain no matching source files")
    bindings = json.loads(args.board_map.read_text(encoding="utf-8-sig"))
    if bindings["board_slug"] != "asus-pro-ws-w890e-sage-se" or bindings["cap_sha256"] != (
        "c7b12934cd0904a9cd4cfca53f656931bd5164e3bc30b99b043c2c2cb39a92d1"
    ):
        raise ValueError("Expected a binding map for the identical stock SE 0603 capsule")
    return {
        "board_source": tree, "board_context_zip": context, "project_components_zip_board_sources": components,
        "archived_observation_metadata": archived_evidence(args.board_evidence),
        "generic_reference_declarations": {k: header_declaration(args.reference_headers / k, v)
                                           for k, v in HEADERS.items()},
        "related_board_map": {k: bindings[k] for k in (
            "board_slug", "cap_sha256", "status", "ffs_guid", "package_list_guid", "formset_guid")},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--board-source", required=True, type=Path)
    parser.add_argument("--board-evidence", required=True, type=Path)
    parser.add_argument("--project-components", required=True, type=Path)
    parser.add_argument("--reference-headers", required=True, type=Path)
    parser.add_argument("--board-map", required=True, type=Path)
    parser.add_argument("--check", type=Path)
    args = parser.parse_args()
    try:
        emit(inventory(args), args.check)
    except (OSError, KeyError, ValueError, zipfile.BadZipFile) as exc:
        parser.exit(1, f"{exc}\n")


if __name__ == "__main__":
    main()

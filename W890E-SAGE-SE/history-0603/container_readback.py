"""Replay one hash-pinned, archived in-memory container and read both drivers back."""
import hashlib
import json
from pathlib import Path, PureWindowsPath
import sys
import tempfile

from inspect_image import firmware_ids
from verify_history import (BOARD, BUILD, FACTORY_SHA, HISTORICAL_CAP_SHA, MODULE_SHA, PREFIX,
                            hash_file, require, sha, stock)


def replay(context, module, factory, encoder, scratch):
    reference = json.loads(context.read(BUILD + "fv_composition_test.json"))
    hashes = {PureWindowsPath(item["path"]).name: item["sha256"] for item in reference["bindings"]}
    require(sha(module) == MODULE_SHA and hash_file(encoder) == hashes["liblzma-5.dll"], "Wrong archived inputs")
    raw = factory.read_bytes()
    require(sha(raw) == FACTORY_SHA, "Use the original 0603 .CAP extracted from the ASUS ZIP")
    stock_setup, stock_tse = stock.stock_drivers(factory)
    section = 0x1841090
    stream = stock.expand(raw[section:section + stock.u24(raw, section)])
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        tree = Path(tmp)
        base = tree / PREFIX
        for name in ("packaging05/pack_fv.py", "packaging05/merge_pe.py", "packaging05/lzma_search05.py",
                     "release_review/validate_layout.py", "release_review/lzma_known_size.py"):
            dst = base / name
            data = context.read(PREFIX + name)
            require(sha(data) == hashes[dst.name], "Wrong recorded packaging source: " + name)
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
        cap = tree / "analysis/workstation_20261008/W890_SAGE_0603/Pro-WS-W890E-SAGE-SE-ASUS-0603.CAP"
        cap.parent.mkdir(parents=True)
        cap.write_bytes(raw)
        profile = context.read(PREFIX + "password/profile_0603.json")
        relative = PureWindowsPath(json.loads(profile)["sources"]["AMITSE"]["path"])
        require(not relative.is_absolute() and not relative.drive and ".." not in relative.parts, "Invalid profile path")
        dest = tree / relative.as_posix()
        dest.parent.mkdir(exist_ok=True, parents=True)
        dest.write_bytes(stock_tse)
        (base / "password").mkdir()
        (base / "password/profile_0603.json").write_bytes(profile)
        layout = json.loads(context.read(PREFIX + "release_review/checked_dxe_volumes.json"))
        volumes = {0x1a42000: stream[16:], 0x630000: raw[0x1841000:0x1e71000]}
        matched = []
        for row in layout["volumes"]:
            data = volumes.get(row["full_size"])
            if data is None:
                continue
            digest = sha(data)
            require(digest == row["full_sha256"], "Original DXE volume mismatch")
            folder = tree / digest
            folder.mkdir()
            header = row["header_size"]
            (folder / "header.bin").write_bytes(data[:header])
            (folder / "body.bin").write_bytes(data[header:])
            row["directory"] = str(folder)
            matched.append(row["full_size"])
        require(sorted(matched) == sorted(volumes), "Missing or duplicate DXE volumes")
        (base / "release_review/checked_dxe_volumes.json").write_text(json.dumps(layout), encoding="ascii")
        sys.path.insert(0, str(base / "packaging05"))
        from pack_fv import compose_fv
        import lzma_known_size
        lzma_known_size.DLL = encoder
        memory, report = compose_fv(module, MODULE_SHA, reference["inner_encoding"],
                                    reference["lzma_dictionary_bytes"], reference["encoder_search_depth"])
        historical = memory["candidate"]
    require(len(historical) == stock.CAP_LENGTH and sha(historical) == HISTORICAL_CAP_SHA, "Historical digest differs")
    inner = stock.expand(historical[section:section + stock.u24(historical, section)])
    setup = stock.driver(inner, 0x129408, stock.SETUP_GUID, stock.SETUP_SHA)
    tse = stock.driver(inner, 16 + reference["replacement_file_offset"], stock.TSE_GUID, MODULE_SHA)
    require(setup == stock_setup and tse == module, "Readback does not match the historical inputs")
    sys.path[:0] = [str(BOARD / "capsule-0603"), str(BOARD / "native-0603/interface")]
    import verify_stock as signature
    from inspect_forms import form_items, word
    pkg, _ = stock.package_profile(setup, stock_tse)
    static_change_actions = sum(1 for scope, op in form_items(next(stock.packages(pkg)))
                                if op[0] == 0x0c and word(op, 6) == 0xffd0 and
                                any(f[0] == 1 and word(f, 2) == 0x271d for f in scope))
    spans, table = signature.signing_layout(historical)
    leaf, root = historical[0x38:0x248], historical[0x248:0x458]
    require(raw[:0x1000] == historical[:0x1000] and (spans, table) == signature.signing_layout(raw),
            "Unexpected authentication metadata")
    require(signature.verify_pss(leaf, signature.signed_digest(raw, spans, table)), "Factory signature control failed")
    payload_ok = signature.verify_pss(leaf, signature.signed_digest(historical, spans, table))
    cert_ok = signature.verify_pss(root, hashlib.sha256(leaf[16:272]).digest())
    ids = firmware_ids(historical)
    require(not payload_ok and cert_ok and not static_change_actions and
            [(f["project"],f["version"]) for f in ids] == [("A5709","0603")], "Historical readback differs")
    return {"bytes": len(historical), "sha256": sha(historical), "firmware_ids": ids, "setup_sha256": sha(setup),
            "amitse_sha256": sha(tse), "stock_signature_valid": payload_ok, "firmware_key_certificate_valid": cert_ok,
            "all_other_inner_ffs_preserved": report["preserved_other_inner_files"],
            "all_other_outer_ffs_preserved": report["preserved_other_outer_files"],
            "old_security_action_count_in_static_setup": static_change_actions,
            "file_written": False, "historical_capsule_matches_record": True}

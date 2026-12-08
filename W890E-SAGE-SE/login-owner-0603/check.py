"""Read-only attribution of the A5709 0603 console login and lifetime candidates."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct
import sys
from uuid import UUID
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
sys.path[:0] = [str(BOARD / d) for d in (
    "history-0603", "owner-0603", "inputs-0603/pei", "native-0603/interface", "inputs-0603/browser")]
from verify_history import ARCHIVE_SHA, PREFIX, PeImage, hash_file, require, sha, stock
from inspect_image import firmware_ids
from evidence import role_results
from match_build import setup_enter
from stock_consumers import ENTER, EXIT, FRB, REDFISH, USER_MANAGER, prompt_consumer, user_consumer
from stock_pei import expanded_volumes, volumes, volume_files

REVIEW_SHA = "8f66efba03fc601e97742a736f5520dec6853e1220645603fce5602f94b92e02"
REVIEW_TSE = "2ba013f1cd5d14d570f8a76c559ef6ab832ba992def5bd8ca250726a74320a37"
MATCHER = "57e61629-63a2-4241-b2e9-b74c5c23f8cf"
REDFISH_BIOS = "1c5c6e7e-552a-443e-9a04-7408adee99d3"
BIOS_PE = "aad66072f6983c5009a85125e39c88b206f7f627099afc40ff2f42545df97050"
CODE_FILES = {3, 4, 5, 6, 7, 8, 9, 10, 12, 13, 14, 15}


def leaves(data):
    for section in stock.sections(data):
        if section[3] == 2 and section[4:20] == stock.LZMA_GUID.bytes_le:
            yield from leaves(stock.expand(section))
        else:
            yield section[3], section[4:]


def inventory(cap):
    patterns = {name: UUID(guid).bytes_le for name, guid in (
        ("candidate_check_interface", MATCHER), ("uefi_user_manager", USER_MANAGER),
        ("prompt_enter", ENTER), ("prompt_exit", EXIT))}
    owners = {name: set() for name in patterns}
    retained = {}
    selected = {str(stock.TSE_GUID), str(stock.SETUP_GUID), REDFISH_BIOS, REDFISH, FRB}
    seen = set()
    counts = Counter()
    for _, stream in expanded_volumes(cap, counts):
        counts["streams"] += 1
        for start, size, header in volumes(stream):
            counts["firmware_volumes"] += 1
            for _, item, offset in volume_files(stream, start, size, header):
                if item[18] not in CODE_FILES:
                    continue
                digest = sha(item)
                if digest in seen:
                    continue
                seen.add(digest)
                guid = str(UUID(bytes_le=item[:16]))
                for kind, body in leaves(item[offset:]):
                    if kind not in (0x10, 0x12):
                        require(kind in (0x13, 0x14, 0x15, 0x19, 0x1b, 0x1c), "Unreviewed section in code FFS")
                        continue
                    counts["PE32" if kind == 0x10 else "TE"] += 1
                    for name, literal in patterns.items():
                        if literal in body:
                            owners[name].add(guid)
                    if guid in selected:
                        require(kind == 0x10 and guid not in retained, "Ambiguous executable in selected FFS")
                        retained[guid] = body
    require(set(retained) == selected, "Missing selected PE")
    require(owners["candidate_check_interface"] == {str(stock.TSE_GUID), REDFISH_BIOS} and
            owners["uefi_user_manager"] == {REDFISH} and owners["prompt_enter"] == owners["prompt_exit"] == {FRB},
            "Interface owner search changed")
    counts["distinct_code_ffs"] = len(seen)
    return retained, {"coverage":dict(sorted(counts.items())),
                      "contiguous_guid_in_executable":{k:sorted(v) for k,v in owners.items()}}


def check_fresh_comparison(p, redfish):
    # The installed table is a concrete alternative to the console's result
    # notification. Read its implementation. Do not invoke the verifier.
    iid = p.read(p.relative(0x85141, "488d15"), 16)
    require(iid == UUID(MATCHER).bytes_le, "Different installed interface")
    table = p.relative(0x85137, "4c8d0d")
    p.check(0x8514f, "ff9080000000")
    fn, = struct.unpack("<Q", p.read(table + 4 * 8, 8))
    p.check(fn, "48895c2408574883ec20498bf8488bda")
    require(p.relative(fn + 16, "e8") == p.relative(0x67c72, "e8"), "Different credential comparator")
    p.check(fn + 21, "8903ffc883f8017703c60701488b5c243033c04883c4205fc3")
    # Same GUID on the other side, with the returned interface used to obtain
    # the BIOS attribute registry. A GUID occurrence alone is not attribution.
    require(redfish.read(redfish.relative(0x1ada, "488d0d"), 16) == iid, "Different located interface")
    redfish.check(0x1ad4, "4c8d455033d2")
    redfish.check(0x1ae1, "ff9040010000")
    redfish.check(0x1af2, "488b4550488d5548488d4d40ff10")
    label = "BiosAttributeRegistry.json\0".encode("utf-16-le")
    require(redfish.read(redfish.relative(0x1b09, "488d15"), len(label)) == label,
            "Unexpected consumer of the returned registry")
    return {"provider":"AMITSE", "check":"classifies input provided to this call",
            "reads_current_console_login":False, "consumer_ffs":REDFISH_BIOS,
            "observed_consumer_use":"BIOS attribute registry in Redfish-related DXE"}


def check_notifications(p, frb):
    def stack_part(at, displacement, offset):
        ins = p.read(at, 7)
        require(ins[:3] == bytes((0xc7, 0x45, (displacement + offset) & 255)), "Unexpected GUID construction")
        return ins[3:]
    # The compiler interleaves the four pieces of each stack-local GUID.
    for sites, disp, guid in (((0x67989,0x679a9,0x679b2,0x679bc), -0x49, ENTER),
                              ((0x679c8,0x679d5,0x679df,0x679e6), 7, EXIT)):
        require(b"".join(stack_part(at, disp, 4*i) for i,at in enumerate(sites)) == UUID(guid).bytes_le,
                "Wrong prompt notification")
    p.check(0x67a7c, "488d4db7")
    p.check(0x67d2b, "4885db7536")
    p.check(0x67d60, "488d4dd7eb34")
    p.check(0x67d85, "483bdf7506488d4de7eb0a4883fb017509488d4df7")
    p.check(0x67d9f, "488d4d07")
    require(len({p.relative(at,"e8") for at in (0x67a80,0x67d34,0x67d9a,0x67da3)}) == 1,
            "Prompt/result paths use different notifiers")
    p.check(0x67ded, "8bc3")  # the prompt returns the projected value to its caller
    prompt_consumer(frb)
    return {"prompt_exit":"common to a failed attempt sequence and successful prompt completion",
            "subscriber":"DxeFrb", "subscriber_receives_authenticated_principal":False,
            "logout_or_user_switch_established":False}


def check_form_strings(english):
    at, = struct.unpack_from("<I", english, 8)
    texts = []
    while at < len(english) and english[at] == 0x14:
        end = at + 1
        while end + 1 < len(english) and english[end:end+2] != bytes(2):
            end += 2
        require(end + 2 <= len(english), "Unterminated HII string")
        texts.append(english[at+1:end].decode("utf-16-le"))
        at = end + 2
    require(english[at:] == bytes(1), "Unreviewed HII English blocks")
    exits = ["Discard Changes & Exit", "Save Changes & Reset"]
    require(all(s in texts for s in exits), "Different Setup exit captions")
    terms = r"\b(?:log[ -]?(?:out|off)|sign[ -]?(?:out|off)|switch (?:user|account)|re-?authenticate)\b"
    return {"english_strings":len(texts), "firmware_exit_labels":exits,
            "account_exit_term_matches":sum(bool(re.search(terms,s,re.I)) for s in texts),
            "scope":"Setup en-US string package only"}


def source_contract(path):
    require(hash_file(path) == ARCHIVE_SHA, "Expected the matched 0603 historical source archive")
    with ZipFile(path) as z:
        header, code = [z.read(PREFIX + "integration05/" + name) for name in ("observer_static05.h", "observer_static05.c")]
    require(b"uint64_t epoch;uint32_t loop_depth,send_depth,fault,ended;" in header and
            b"s.native_visit=++s.visit_sequence;" in code and b"if(!s.loops){s.provider_token=0;s.native_visit=0;}" in code and
            b"create_event(0x201,16,no_end_boot,0,&s.end_event)" in code and b"s.ended=1;s.vm.ended=1;revoke();" in code,
            "Browser lifetime contract changed")
    return {"snapshot_sha256":ARCHIVE_SHA, "observer_header_sha256":sha(header), "observer_source_sha256":sha(code),
            "native_visit":"minted on outer browser loop entry and cleared at its exit",
            "end_boot":"revokes observer access at ExitBootServices"}


def check_review_owner(image):
    # Addresses from the reproduced 9f690fd link map, scoped to REVIEW_TSE.
    p = PeImage(image)
    require(p.relative(0xe53fc, "e8") == p.relative(0xe5895, "e8") == 0xfaf10,
            "Open and revalidation no longer share the linked administrator check")
    getter = p.relative(0xfaf35, "e8")
    require(getter == 0xfb030, "The administrator check references a different owner")
    p.check(getter, "31c0c3")  # the offline build's provider unconditionally returns NULL
    return {"owner_getter":"returns NULL", "role_check_used_at":["open", "revalidation"],
            "authenticated_console_login_available":False}


def audit(factory_path, review_path):
    factory = stock.read_cap(factory_path)
    review = review_path.read_bytes()
    require(sha(review) == REVIEW_SHA, "Use the unchanged 9f690fd offline review capsule")
    original, coverage = inventory(factory)
    current, current_coverage = inventory(review)
    browser, setup = str(stock.TSE_GUID), str(stock.SETUP_GUID)
    require(coverage["contiguous_guid_in_executable"] == current_coverage["contiguous_guid_in_executable"] and
            all(coverage["coverage"][k] == current_coverage["coverage"][k]
                for k in ("firmware_volumes", "distinct_code_ffs", "PE32", "TE")) and
            all(original[k] == current[k] for k in original if k != browser), "Other driver or inventory differs")
    require(sha(original[browser]) == stock.TSE_SHA and sha(current[browser]) == REVIEW_TSE and
            sha(current[setup]) == stock.SETUP_SHA and sha(current[REDFISH_BIOS]) == BIOS_PE, "Unexpected driver hash")
    results = []
    pkg,_ = stock.package_profile(original[setup], original[browser])
    english = next(s for s in stock.packages(pkg) if s[3] == 4 and s[46:52] == b"en-US\0")
    for image, capsule in ((original,factory), (current,review)):
        require([(r["project"],r["version"]) for r in firmware_ids(capsule)] == [("A5709","0603")], "Wrong board")
        pe = PeImage(image[browser])
        role = role_results(image[browser], pkg)
        require(role["effective_role_may_differ_from_comparison_result"], "Unexpected native role conversion")
        entry = setup_enter(PeImage(image[setup]), pe)
        require(entry["published_interface"] is None, "Review SetupEnter")
        redfish = PeImage(image[REDFISH_BIOS])
        # This DXE can also publish the same empty SetupEnter marker.
        require(redfish.read(redfish.relative(0x23f5,"488d0d"),16) == UUID(entry["guid"]).bytes_le and
                redfish.relative(0x23fc,"e8") == 0x1410, "Different SetupEnter path")
        redfish.check(0x1426, "488bd14533c9488d4c24384533c0ff9080000000")
        redfish.check(0x1441, "4533c0488b4c2438488bd3ff9090000000")
        user_consumer(PeImage(image[REDFISH]))
        results.append({"console":{"raw_match_owner":"AMITSE", "raw_result":role["comparison_return"],
                                   "result_notifications":"effective privilege, empty interface",
                                   "live_authenticated_principal_for_Security":"unverified"},
                        "other_match_source":check_fresh_comparison(pe,redfish),
                        "notification_lifetime":check_notifications(pe,PeImage(image[FRB])),
                        "SetupEnter_publishers_observed":["AMITSE",REDFISH_BIOS]})
    require(results[0] == results[1], "Stock and review evidence differ")
    return {"board":"ASUS Pro WS W890E-SAGE SE","firmware_id":"A5709","version":"0603",
            "baseline_commit":"9f690fdfb802e4c35b137d3665a95ea2eadf8630","factory_sha256":stock.CAP_SHA,
            "review_sha256":REVIEW_SHA,"review_amitse_sha256":REVIEW_TSE,"stock_and_review_evidence_equal":True,
            **results[1],"coverage":{"factory":coverage["coverage"],"review":current_coverage["coverage"]},
            "contiguous_guid_in_executable":current_coverage["contiguous_guid_in_executable"],
            "setup_strings":check_form_strings(english),
            "verified_console_login_invalidation_source":None, "linked_review_owner":check_review_owner(current[browser])}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("factory",type=Path)
    parser.add_argument("review",type=Path)
    parser.add_argument("--archive",type=Path,help="also verify the archived board observer contract")
    parser.add_argument("--check",type=Path,help="compare the inspected evidence to a published report")
    args = parser.parse_args()
    result = audit(args.factory, args.review)
    if args.archive:
        result["historical_source_contract"] = source_contract(args.archive)
    if args.check:
        expected = json.loads(args.check.read_bytes())
        if not args.archive:
            expected.pop("historical_source_contract", None)
        require(result == expected, "Readback differs from the published evidence")
        print("PASS stock and review CAPs" + (" and source contract" if args.archive else ""))
    else:
        print(json.dumps(result,indent=2))


if __name__ == "__main__":
    main()

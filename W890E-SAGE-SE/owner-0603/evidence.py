"""Read the stock Startup, login-result paths and credential identifiers for A5709."""
from collections import Counter
import struct
from uuid import UUID

from inspect_forms import form_items, word
from match_build import PeImage, stock
from stock_pei import expanded_volumes, volumes

CHECK = stock.require
PRIVATE_GUID = UUID("7aa1505b-ef11-4c41-9002-427f826903e6")
NAME = "AiTweakerPasswordW890V1"
EXPECTED_CHANGE_HII = "072bb730760921e192d7f7e63021eda7d611a2dfef7e8e5ecaa22c521fcfbb6b"
# Standard IFR opcodes with an EFI_IFR_QUESTION_HEADER.
QUESTIONS = {0x05, 0x06, 0x07, 0x08, 0x0c, 0x0f, 0x1a, 0x1b, 0x1c, 0x23}


def data_guid(image, address, opcode):
    return str(UUID(bytes_le=image.read(image.relative(address, opcode), 16)))


def hii_resource(pe):
    nt = struct.unpack_from("<I", pe.data, 60)[0]
    directories = nt + 24 + 112
    base, size = struct.unpack_from("<II", pe.data, directories + 16)
    resource = pe.read(base, size)
    path, offset = [], 0
    for _ in range(3):
        names, ids = struct.unpack_from("<HH", resource, offset + 12)
        CHECK(names + ids == 1, "Unexpected number of entries in the stock resource directory")
        key, child = struct.unpack_from("<II", resource, offset + 16)
        if key >> 31:
            name = key & 0x7fffffff
            chars = word(resource, name)
            key = resource[name + 2:name + 2 + chars * 2].decode("utf-16-le")
        path.append(key)
        CHECK(bool(child >> 31) == (len(path) < 3), "Invalid resource directory level")
        offset = child & 0x7fffffff
    rva, length, _, _ = struct.unpack_from("<IIII", resource, offset)
    CHECK(path == ["HII", 1, 1033] and stock.sha(pe.read(rva, length)) == stock.PACKAGE_SHA,
          "Setup PE resource differs from the stock HII package")
    return path


def startup(setup, original):
    p = PeImage(setup)
    path = hii_resource(p)
    # Original owner obtains its compiled HII resource from the image handle.
    CHECK(data_guid(p, 0x1b9d, "488d15") == "6a1ee763-d47a-43b4-aabe-ef1de2ab56fc" and
          data_guid(p, 0x1b75, "488d0d") == "ef9fc172-a1b2-4693-b327-6d32fc416042",
          "Expected HII Package List protocol and HII Database")
    p.check(0x1ba4, "ff9098000000")
    CHECK(data_guid(p, 0x1c62, "4c8d0d") == "330d4706-f2a0-4e4f-a369-b66fa8d54385",
          "Unexpected ConfigAccess GUID")
    config = p.relative(0x1c56, "488d0d")
    CHECK(struct.unpack("<3Q", p.read(config, 24)) == (0x2240, 0x2248, 0x2250),
          "Unexpected methods on the installed ConfigAccess")
    p.check(0x1c77, "ff9048010000")
    p.check(0x1c9b, "488b55c0 ff10 4885c0")
    hii_slot = p.relative(0x1c8a, "4c8d0d")
    CHECK(hii_slot == p.relative(0x1cf0, "488b0d") == p.relative(0x228b, "488b05"),
          "NewPackageList output, initializer input and dispatcher HII handle disagree")
    # Immediate and deferred entries converge on the same owner initialization.
    CHECK(p.relative(0x208d, "e8") == p.relative(0x20a7, "488d15") == p.relative(0x20db, "e8") == 0x1afc
          and data_guid(p, 0x20ae, "488d0d") == "71202eee-5f53-40d9-ab3d-9e0c26d96657",
          "Unexpected immediate or SetupEnter initialization target")
    # The compiler folds the first pointer into a LEA. The loop loads subsequent entries.
    CHECK(p.relative(0x1ccd, "488d3d") == 0, "Expected image-relative table base")
    p.check(0x1ced, "498bde")
    p.check(0x1cf7, "ba01000000 ffd0 488b84dfc8160400 48ffc3 4885c0 75e2")
    functions = struct.unpack("<29Q", p.read(0x416c0, 29*8))
    CHECK(all(functions[:-1]) and not functions[-1] and
          functions[0] == p.relative(0x1ce6, "488d05") and functions[20] == 0xf7f0,
          "Unexpected class-1 initializer table")
    p.check(0xf7fc, "bd01000000 663bd5 7574")
    p.check(0xf829, "ff5050")
    p.check(0xf844, "ff90a8000000")
    CHECK(p.relative(0xf85a, "488d15") == 0xf4b0 and p.relative(0xf864, "e8") == 0x7c78,
          "Unexpected registered question handler")
    p.check(0xf851, "8d7506 0fb75ffe eb12")
    p.check(0xf86c, "663b1f 76e9 4883c728")
    first = p.relative(0xf84a, "488d3d") - 2
    spans = [struct.unpack("<HH", p.read(first + i*40, 4)) for i in range(7)]
    ids = {q for lo, hi in spans for q in range(lo, hi+1)}
    CHECK(len(ids) == 294 and 0xffd0 not in ids, "Unexpected original registration range")
    packages = list(stock.packages(original))
    english = next(p for p in packages if p[3] == 4 and p[46:52] == b"en-US\0")
    sample = [(word(item, 2), [word(p, 2) for p in parents if p[0] == 1])
              for parents, item in form_items(packages[0]) if item[0] == 5 and word(item, 6) == 0x2767]
    CHECK(len(sample) == 1 and sample[0][1] == [0x2764] and 0x2767 in ids,
          "Original registration sample is missing from the Forms resource")
    label = stock.english_tokens(english, {sample[0][0]})[sample[0][0]]
    CHECK(label == "CPU Fan Q-Fan Control", "Unexpected original question label")
    return {"owning_ffs": str(stock.SETUP_GUID), "pe_resource_path": path,
            "stock_package_sha256": stock.PACKAGE_SHA, "immediate_or_deferred_owner_init": "0x1afc",
            "installs_config_access": "0x1c77", "new_package_list": "0x1c9f",
            "class_1_initializer_calls": len(functions)-1, "class_1_call": "0x1cfc",
            "sample_index_zero_based": 20, "sample_initializer": "0xf7f0",
            "sample_register_call": "0xf864", "sample_handler": "0xf4b0", "registrar": "0x7c78",
            "sample_control": {"qid": "0x2767", "form": "0x2764", "en-US": label},
            "sample_qid_ranges": [[hex(lo), hex(hi)] for lo, hi in spans], "sample_distinct_qids": len(ids),
            "stock_installs_change_handler": False, "scope": "static call path in the original Setup PE"}


def role_results(tse, original):
    p = PeImage(tse)
    packages = list(stock.packages(original))
    english = next(part for part in packages if part[3] == 4 and part[46:52] == b"en-US\0")
    slots = {word(item, 6): (word(item, 2), word(item, 8), word(item, 10))
             for parents, item in form_items(packages[0]) if item[0] == 8 and
             any(f[0] == 1 and word(f, 2) == 0x271d for f in parents)}
    titles = stock.english_tokens(english, {token for token, _, _ in slots.values()})
    CHECK({(titles[token], store, offset) for token, store, offset in slots.values()} ==
          {("User Password", 0xf013, 0), ("Administrator Password", 0xf013, 0x28)},
          "Original Security credential controls no longer match the comparison layout")
    # Identify the verification result before AMITSE derives its effective role.
    CHECK(p.relative(0x67c4c, "e8") == 0x68814 and p.relative(0x67c72, "e8") == 0x4d80c,
          "Expected the stock prompt and comparison calls")
    p.check(0x4d825, "33ff")
    p.check(0x4d846, "48837c246051")
    p.check(0x4d8f2, "4885c0 7505 bf01000000")
    p.check(0x4d8fc, "4c8d7328")
    p.check(0x4d92b, "4885c0 7505 bf02000000")
    p.check(0x4d951, "8bc7")
    p.check(0x67c77, "8bd8 4823de")
    p.check(0x67d2b, "4885db 7536")
    p.check(0x67d60, "488d4dd7 eb34")
    p.check(0x67d72, "bf02000000 4084f7 480f44df 8bcb")
    CHECK(p.relative(0x67d80, "e8") == 0x67900, "Unexpected role projection")
    p.check(0x67d85, "483bdf 7506 488d4de7 eb0a 4883fb01 7509 488d4df7")
    p.check(0x67d9f, "488d4d07")
    CHECK(p.relative(0x67d9a, "e8") == p.relative(0x67da3, "e8") == 0x10704,
          "Unexpected result/prompt notification functions")
    p.check(0x1071d, "4533c9")
    p.check(0x10725, "4533c0 ff9080000000")
    p.check(0x10735, "4533c0 488b4c2438 488bd3 ff9090000000")

    def stack_guid(start, displacement):
        chunks = []
        for i in range(4):
            insn = p.read(start + 7*i, 7)
            CHECK(insn[:3] == bytes([0xc7, 0x45, (displacement+4*i) & 255]), "Invalid result GUID")
            chunks.append(insn[3:])
        return str(UUID(bytes_le=b"".join(chunks)))

    return {"verified_input_path": "AMITSE prompt 0x67964, input 0x68814, credential comparison 0x4d80c",
            "comparison_return": "0=no match, 1=User slot, 2=Administrator slot",
            "role_result_events": {"effective_role_2": stack_guid(0x67a09, -0x19),
                                   "effective_role_1": stack_guid(0x679ed, -9),
                                   "failure_path": stack_guid(0x67a41, -0x29)},
            "payload": "empty protocol installed and removed by 0x10704",
            "effective_role_may_differ_from_comparison_result": True,
            "live_login_id_or_active_form_in_notification": False,
            "scope": "original code and data flow, no physical credentials read or compared"}


def control_dispatch(tse):
    p = PeImage(tse)
    # FORM_CLOSE walks flagged controls. Its dispatch carries their QIDs even
    # when none of those controls was chosen as a management action.
    p.check(0x23df1, "bf03000000 4c8d4548 488bd7 488bcb")
    CHECK(p.relative(0x23e00, "e8") == 0x3f414, "Original FORM_CLOSE walker changed")
    p.check(0x3f430, "8b711c")
    p.check(0x3f48f, "418b1e 4903db 8b431c c1e805 4084c5")
    p.check(0x3f504, "0fb7530c 4d8bcf 4533c0 488bcb")
    CHECK(p.relative(0x3f511, "e8") == 0x3e700, "Original control dispatch changed")
    p.check(0x3f534, "03fd 4983c604 3bfe 0f824dffffff")
    return {"form_close_call": "0x23e00", "form_control_walker": "0x3f414",
            "per_control_callback": "0x3f511", "qid_alone_attests_selected_control": False}


def menu_items(forms):
    private, navigation = [], []
    for parents, item in form_items(forms):
        if item[0] in QUESTIONS and word(item, 6) == 0xffd0:
            private.append((item[0], item[12], [word(p, 2) for p in parents if p[0] == 1]))
        if item[0] == 0x0f and len(item) >= 15 and word(item, 6) == 3 and word(item, 13) == 0x2713:
            navigation.append(item[12])
    return private, navigation


def read_evidence(firmware, change_hii, setup, tse):
    CHECK(stock.sha(setup) == stock.SETUP_SHA and stock.sha(tse) == stock.TSE_SHA, "Wrong board modules")
    original, _ = stock.package_profile(setup, tse)
    CHECK(stock.sha(change_hii) == EXPECTED_CHANGE_HII, "Unexpected 9bdd3f8 action resource")
    old_forms, new_forms = (next(stock.packages(data)) for data in (original, change_hii))
    CHECK(menu_items(old_forms) == ([], [0]) and menu_items(new_forms) == ([(0x0c, 4, [0x271d])], [0]),
          "Unexpected private ACTION or Ai Tweaker root REF")
    identifiers = {"name_utf16le": NAME.encode("utf-16-le"), "vendor_guid": PRIVATE_GUID.bytes_le,
                   "record_magic": b"AITWKP01"}
    counts, matches = Counter(), Counter()
    streams = fvs = 0
    for _, data in expanded_volumes(stock.read_cap(firmware), counts):
        streams += 1
        fvs += sum(1 for _ in volumes(data))
        for label, value in identifiers.items():
            matches[label] += data.count(value)
    CHECK((streams, fvs) == (44, 27) and not any(matches.values()), "Unexpected capsule markers or coverage")
    return {"stock_cap_sha256": stock.CAP_SHA, "stock_setup_sha256": stock.SETUP_SHA,
            "stock_amitse_sha256": stock.TSE_SHA, "startup": startup(setup, original),
            "authentication": role_results(tse, original), "control_dispatch": control_dispatch(tse),
            "credential": {"stock_plus_expanded_streams": streams, "recognized_firmware_volumes": fvs,
                           "literal_hits": dict(matches), "stock_security_private_action_count": 0,
                           "standalone_hii_security_private_action_count": 1, "ai_tweaker_root_ref": "0x0003",
                           "ai_tweaker_root_ref_callback_flag": False,
                           "stock_native_use_of_independent_variable": "not established"}}

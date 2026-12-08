"""Check two stock DXE consumers of user-profile and password-prompt protocols."""
import argparse
import json
from pathlib import Path
import sys
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from match_build import PeImage, section_tree, stock


REDFISH = "beaeffe1-0633-41b5-913c-9389339c2927"
FRB = "9d0cea63-745b-417d-bba4-e5193061c907"
FILES = {
    REDFISH: (0x553460, "3258cc9cf3860033c9b19877038d5cc81ff6d2e2a056f143faec8119aa46cca2"),
    FRB: (0x196bf38, "cdfb0e567b90e4dfe5e61dee75fcc9b27b0507d177a42bb30f5f7aee5230ee61"),
}
USER_MANAGER = "6fd5b00c-d426-4283-9887-6cf5cf1cb1fe"
ENTER = "073e7e01-2611-4e85-b896-a3b6767cba00"
EXIT = "b9b038b0-e2b6-4aab-9435-4165ecfed032"
DICTIONARY_SHA = "9e7a3e9d92847e97bfccd02425c21b5e417f217a433555ac01345779ddb2ce18"
NAMES = {REDFISH: "RedfishPlatformConfigDxe", FRB: "DxeFrb",
         USER_MANAGER: "EfiUserManagerProtocolGuid", ENTER: "AmiTsePasswordPromptEnterGuid",
         EXIT: "AmiTsePasswordPromptExitGuid"}


def user_consumer(image):
    image.check(0x1264, "4c8b4a60")  # SystemTable->BootServices
    boot = image.relative(0x1283, "4c890d")
    stock.require(image.relative(0xa72e, "488b05") == boot, "Unexpected service table")
    output = image.relative(0xa735, "4c8d05")
    image.check(0xa73c, "33d2")
    literal = image.relative(0xa73e, "488d0d")
    stock.require(image.read(literal, 16) == UUID(USER_MANAGER).bytes_le, "Unexpected located GUID")
    image.check(0xa745, "ff9040010000")  # BootServices.LocateProtocol
    for read, call, encoding in ((0xa757, 0xa75e, "488d5530488bc8ff5018"),
                                 (0xa76d, 0xa77c, "488bc8ff5050"), (0xa7a4, 0xa7ab, "488bc8ff5038")):
        stock.require(image.relative(read, "488b05") == output, "A different interface was used")
        image.check(call, encoding)
    image.check(0xd1d7, "83f956")
    stock.require(image.relative(0xd1da, "0f87") == 0xd539, "Unexpected expression dispatch")
    # The five subtractions take the final equal branch for input 0x60.
    image.check(0xd539, "83e9570f84a600000083e901746483e901744d83e905743683e902741f")
    image.check(0xd575, "488d4e20")
    stock.require(image.relative(0xd579, "e8") == 0xa714, "Unexpected expression consumer")
    image.check(0xd57e, "88442442")
    prefix = "x-uefi-redfish"
    stock.require(any(raw in image.data.lower() for raw in (prefix.encode(), prefix.encode("utf-16-le"))),
                  "Missing Redfish language prefix")
    return {"located_protocol": USER_MANAGER, "service": "LocateProtocol",
            "calls_on_located_interface": True, "expression_dispatch_case": "0x60",
            "redfish_language_prefix": True, "native_setup_role_from_this_path_observed": False}


def prompt_consumer(image):
    image.check(0x1065, "488b4260")
    boot = image.relative(0x1070, "488905")
    helper = image.relative(0x1b3b, "e8")
    stock.require(image.relative(0x1b51, "e8") == helper, "Different registration helpers")
    for rva, guid in ((0x1b34, ENTER), (0x1b4a, EXIT)):
        stock.require(image.read(image.relative(rva, "488d0d"), 16) == UUID(guid).bytes_le,
                      "Unexpected notification GUID")
    enter_cb, exit_cb = (image.relative(rva, "4c8d05") for rva in (0x1b2a, 0x1b40))
    stock.require(enter_cb != exit_cb, "Expected separate event callbacks")
    image.check(helper + 15, "488bd9")  # save incoming GUID argument
    image.check(helper + 23, "4533c9")
    for offset in (26, 61):
        stock.require(image.relative(helper + offset, "488b05") == boot, "Unexpected service table")
    image.check(helper + 33, "b900020000ff5050")  # EVT_NOTIFY_SIGNAL, CreateEvent
    image.check(helper + 41, "488b542460")  # resulting event
    image.check(helper + 68, "488bcbff90a8000000")  # original GUID, RegisterProtocolNotify
    return {"subscribed_guids": [ENTER, EXIT], "separate_callbacks": True,
            "services": ["CreateEvent", "RegisterProtocolNotify"], "runtime_event_observed": False}


def inspect(path, dictionary):
    cap = stock.read_cap(path)
    at = 0x1841090
    volume = stock.expand(cap[at:at + stock.u24(cap, at)])
    result = {}
    for guid, (at, digest) in FILES.items():
        ffs = volume[at:at + stock.u24(volume, at + 20)]
        stock.require(ffs[:16] == UUID(guid).bytes_le and ffs[18] == 7 and stock.sha(ffs) == digest,
                      "Unexpected stock DXE FFS")
        data, = [part for sections, part in section_tree(ffs[24:]) if sections[-1] == "PE32"]
        image = PeImage(data)
        observation = user_consumer(image) if guid == REDFISH else prompt_consumer(image)
        result[guid] = {"ffs_sha256": digest, "pe_sha256": stock.sha(data), **observation}
    if dictionary is not None:
        data = dictionary.read_bytes()
        stock.require(stock.sha(data) == DICTIONARY_SHA and all(
            (guid.upper() + "," + name).encode() in data for guid, name in NAMES.items()
        ), "Expected the locally checked A69 GUID dictionary")
    return {"board": "ASUS Pro WS W890E-SAGE SE", "version": "0603", "cap_sha256": stock.CAP_SHA,
            "evidence": "static stock FFS/PE call sites", "modules": result}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("firmware", type=Path)
    parser.add_argument("--dictionary", type=Path, help="also verify the five optional A69 name mappings")
    parser.add_argument("--check", type=Path)
    args = parser.parse_args()
    try:
        result = inspect(args.firmware, args.dictionary)
        if args.check:
            stock.require(result == json.loads(args.check.read_bytes()), "Recorded consumer evidence differs")
            print("PASS stock DXE protocol consumers")
        else:
            sys.stdout.buffer.write((json.dumps(result, indent=2) + "\n").encode("ascii"))
    except (ValueError, OSError) as exc:
        parser.exit(1, f"{exc}\n")

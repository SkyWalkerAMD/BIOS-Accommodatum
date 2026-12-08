"""Check the scope of the retained A5709 0603 physical capture without exporting its contents."""
import argparse
import json
from pathlib import Path, PurePosixPath
from zipfile import ZipFile
import zlib

from check import ARCHIVE_SHA, PREFIX, hash_file, require, sha


def read_bound(archive, binding):
    data = archive.read(binding["path"])
    require(len(data) == binding["bytes"] and sha(data) == binding["sha256"],
            "Capture member differs from the acquisition manifest")
    return data


def verify_pages(archive, shots, decoded_pages, log):
    # Each row is from the frozen independent decode of an original screenshot.
    by_page = {row["page"]: row for row in decoded_pages}
    expected = list(range(1, 18))
    require(len(decoded_pages) == len(shots) == len(expected) and
            sorted(by_page) == sorted(row["page"] for row in shots) == expected,
            "Incomplete or duplicate capture page")
    for shot in shots:
        page = shot["page"]
        row = by_page[page]
        image = row["source"]
        require(PurePosixPath(image["path"]).name == shot["file"] and
                image["sha256"] == shot["sha256"], "Capture page belongs to a different image")
        read_bound(archive, image)
        offset = (page - 1) * 768
        frame = log[offset:offset + 768]
        require(len(frame) == row["payload_bytes"] and
                f"{zlib.crc32(frame):08X}" == row["payload_crc32"], "Decoded page differs")


def check_capture(path):
    require(hash_file(path) == ARCHIVE_SHA, "Expected the retained A5709 0603 archive")
    with ZipFile(path) as archive:
        review = json.loads(archive.read(PREFIX + "hardware_delta07_review/physical_review.json"))
        manifest = json.loads(read_bound(archive, review["hardware_manifest"]))
        entries = manifest["external_bindings"]
        # Choose the manifest and decoded log from the same acquisition directory.
        log_entry, = (x for x in entries if PurePosixPath(x["path"]).name == "hardware-log.txt")
        directory = PurePosixPath(log_entry["path"]).parent
        bound = {PurePosixPath(x["path"]).name: x for x in entries
                 if PurePosixPath(x["path"]).parent == directory}
        log = read_bound(archive, log_entry)
        acquisition = json.loads(read_bound(archive, bound["manifest.json"]))
        decoded = json.loads(read_bound(archive, bound["decoded.json"]))
        length, crc = len(log), f"{zlib.crc32(log):08X}"
        require(length == manifest["log_bytes"] == 12989 and
                crc == manifest["log_crc32"] == "ABFB51BC", "Wrong physical acquisition")
        for record in (decoded, review["log"]):
            require((record["pages"], record["bytes"], record["crc32"], record["sha256"]) ==
                    (17, length, crc, sha(log)), "Decoded acquisition metadata differs")
        verify_pages(archive, acquisition["screenshots"], review["images"], log)
        require(log.startswith(b"AITWEAKER-PROBE-P3-KVM\r\nW890_DELTA07_DIAGNOSTIC_ONLY\r\n") and
                log.endswith(b"D7 EXPORTED=5 PLANNED=5 STATUS=COMPLETE\r\n"
                             b"COLLECTION_STATUS=PARTIAL\r\nPROBE_COMPLETE\r\n"),
                "Wrong collector or collection scope")
        logout_entry, = (x for x in entries
                         if PurePosixPath(x["path"]).name.startswith("inventory-session-logout-"))
        logout = json.loads(read_bound(archive, logout_entry))
        closure = review["closure"]
        require(closure["saved_redfish_status"]["BiosVersion"] == "0603" and
                logout["status"] == closure["logout_HTTP_status"] == 200 and
                "delete" in logout["operation"].lower() and "session" in logout["operation"].lower(),
                "Management session closure does not match the capture")
        require(manifest["post_setup_observations_only"] is True and
                manifest["password_operations"] == 0 and
                decoded["both_module_profiles_matched"] is False and
                decoded["collection_complete_without_warnings"] is False,
                "Review the physical capture scope again")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, help="private W890E-SAGE-SE-current-context.zip")
    check_capture(parser.parse_args().archive)
    print("PASS 17/17 acquisition images and decoded frame checksums, 12989 bytes. "
          "Post-Setup structural capture, partial collection, zero password operations. "
          "The logout acknowledgement belongs to the HTTP management session.")

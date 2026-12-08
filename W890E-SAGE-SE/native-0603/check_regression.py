"""Verify a d1918d4 0603-menu checkout and summarize a fresh reproduce.py run."""
import argparse
import hashlib
import json
from pathlib import Path


COMMIT = "d1918d4b5340c6c2a92ad78ef45be4500ef7d583"
MANIFEST_SHA = "76caf6b1ce0ef4f01a2363f36563301e31431ae8a19ed9f8c3cd0579b28eb60b"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def summarize(baseline, replay):
    manifest = baseline / "SHA256SUMS.txt"
    require(sha(manifest) == MANIFEST_SHA, "Unexpected 0603-menu manifest")
    files = manifest.read_text(encoding="ascii").splitlines()
    for line in files:
        expected, name = line.split("  ", 1)
        require(sha(baseline / name) == expected, f"Baseline file differs: {name}")

    def read(name):
        return json.loads((replay / (name + ".json")).read_bytes())

    offline, host, hii, publish, vm = map(read, ("offline", "host", "hii", "native", "ovmf-results"))
    core = offline["password_core"]
    require(all(row["status"] == "PASS" for row in (core, host, hii, publish, vm)), "Replay did not pass")
    require(sum(group["assertions"] for group in core["groups"]) == core["assertions"] == 1844,
            "Unexpected core checks")
    host_boots = host["boots"]
    require(sum(len(row["checks"]) for row in host_boots) == host["assertions"] == 393
            and len(host_boots) == host["fresh_host_processes"] == 20, "Unexpected host checks")
    boots = vm["cold_boots"]
    previous = vm["template_vars_sha256"]
    for row in boots:
        require(row["vars_before_sha256"] == previous and row["guest_exit"] == 33,
                "VARS cold-boot chain or guest exit differs")
        previous = row["vars_after_sha256"]
    require(sum(len(row["checks"]) for row in boots) == vm["checks"] == 182 and len(boots) == 5,
            "Unexpected OVMF checks")
    require(len(publish["cases"]) == 13 and len(offline["compiled_objects"]) == 5,
            "Unexpected publication cases or COFF objects")
    library = "W890MenuFlow0603.lib"
    app = vm["efi_file"]
    for name, expected in [(library, vm["component_sha256"]), (app, vm["efi_sha256"])]:
        require(sha(replay / name) == sha(baseline / "artifacts" / name) == expected,
                f"Rebuilt file differs: {name}")
    require(all(r["component_sha256"] == vm["component_sha256"] for r in (hii, publish)),
            "Different libraries in the replay")
    return {
        "board": offline["board"], "stock_version": "0603", "baseline_commit": COMMIT,
        "baseline_manifest_sha256": MANIFEST_SHA, "verified_manifest_entries": len(files),
        "cap_sha256": read("stock")["cap_sha256"], "result": "PASS",
        "compiled_x64_objects": len(offline["compiled_objects"]), "core_assertions": core["assertions"],
        "management04_publication_cases": len(publish["cases"]),
        "host_assertions": host["assertions"], "fresh_host_processes": len(host_boots),
        "ovmf_assertions": vm["checks"],
        "ovmf_cold_boots": [{"phase": row["phase"], "checks": len(row["checks"])} for row in boots],
        "ovmf_vars_chain_verified": True, "qemu_sha256": vm["qemu_sha256"],
        "ovmf_code_sha256": vm["ovmf_code_sha256"], "template_vars_sha256": vm["template_vars_sha256"],
        "rebuilt_sha256": {library: vm["component_sha256"], app: vm["efi_sha256"]},
        "native_asus_setup_executed_in_this_regression": vm["native_asus_setup_executed"],
        "platform_authority_and_browser_navigation_in_this_regression": "test fixture",
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, help="published 0603-menu directory")
    parser.add_argument("replay", type=Path, help="output of its reproduce.py")
    parser.add_argument("--check", type=Path, help="compare with the published replay summary")
    args = parser.parse_args()
    result = summarize(args.baseline, args.replay)
    if args.check:
        require(result == json.loads(args.check.read_bytes()), "Regression summary differs")
        print("PASS baseline manifest, regression outcomes, cold-boot chain and both rebuilt binaries")
    else:
        print(json.dumps(result, indent=2))

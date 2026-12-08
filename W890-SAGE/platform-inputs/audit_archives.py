"""Inventory offline W890-SAGE build inputs. Emit aggregate counts without exporting source or private names."""
import argparse
from collections import Counter
import hashlib
import io
import json
import lzma
import os
from pathlib import Path, PurePosixPath
import re
import struct
import subprocess
import zipfile

BOARD = "asus-pro-ws-w890-sage"
ROOTS = ("BIOS", "BIOS-build-inputs", "BIOS-firmware", "BIOS-private-current-evidence")
PARAMETER_ROOTS = ("bios_raw", "boards", "out", "work")
STOCK_CAP = "405a62348e8cba330254e9fd2f4130224a0ce34287859e0014894816b5c6572e"
STOCK_ZIP = "4a09919476a7bc8502dc49602751814b986a53697a15a60dfd1581ead5c0c346"
DESCRIPTOR = re.compile(r"\.(dsc|fdf|dec|inf|sdl|cif|veb|vfr|sd|uni|bsf)(?:\.(?:inc|template|in))?$", re.I)
SOURCE = {".c", ".cc", ".cpp", ".h", ".hpp", ".asm", ".nasm", ".asl", ".py", ".md", ".xml", ".ini",
          ".mak", ".cmake", ".yaml", ".yml", ".toml", ".sh", ".bat", ".cmd", ".ps1", ".inc", ".txt", ".cfg"}
PCD_SECTION = re.compile(rb"(?im)^[ \t]*\[Pcds(?:Dynamic(?:Ex)?|FixedAtBuild|FeatureFlag|PatchableInModule)[^\]\r\n]*\]")
CONTAINERS = {".zip", ".jar", ".whl", ".7z", ".rar", ".tar", ".gz", ".tgz", ".cab", ".iso", ".img",
              ".bz2", ".xz", ".lzma", ".zst", ".wim", ".vhd", ".vhdx", ".vdi", ".qcow2", ".ova"}
MAX_CONTAINER = 256 * 1024 * 1024
MAX_SOURCE = 32 * 1024 * 1024
MAX_DEPTH = 8


def number(data, offset, width=2):
    return int.from_bytes(data[offset:offset + width], "little")


def need(condition):
    if not condition:
        raise ValueError("Invalid archive extent or directory")


def iso_files(data):
    """ISO9660 primary directory records. Yield regular file names and bounded extents."""
    for block in range(16, min(160, len(data) // 2048)):
        p = block * 2048
        need(data[p + 1:p + 6] == b"CD001")
        if data[p] == 1:
            break
    else:
        raise ValueError("No primary volume descriptor")
    sec = number(data, p + 128)
    need(sec == 2048)
    root = p + 156
    pending = [(number(data, root + 2, 4), number(data, root + 10, 4))]
    seen = set()
    while pending:
        sector, n = pending.pop()
        if sector in seen:
            continue
        seen.add(sector)
        cur = sector * sec
        end = cur + n
        need(0 < n and end <= len(data))
        while cur < end:
            length = data[cur]
            if not length:
                cur = ((cur // sec) + 1) * sec
                continue
            need(length >= 34 and cur + length <= end)
            rec = data[cur:cur + length]
            cur += length
            size = rec[32]
            need(size and 33 + size <= length and not rec[25] & 0x80)
            name = rec[33:33 + size]
            if name in (b"\0", b"\1"):
                continue
            start, count = number(rec, 2, 4), number(rec, 10, 4)
            if rec[25] & 2:
                pending.append((start, count))
            else:
                at = start * sec
                need(at + count <= len(data))
                yield name.decode("ascii").split(";")[0], count, lambda a=at, b=count: data[a:a + b]


def fat_files(data):
    """FAT12/16 directory records in diagnostic images, including any VFAT long names."""
    need(len(data) >= 512 and data[510:512] == b"\x55\xaa")
    sec, cs, res, copies, entries = number(data, 11), data[13], number(data, 14), data[16], number(data, 17)
    total = number(data, 19) or number(data, 32, 4)
    fsize = number(data, 22)
    need(sec in (512, 1024, 2048, 4096) and 0 < cs <= 128 and copies > 0 and res > 0 and entries and fsize)
    root = res + copies * fsize
    first = root + (entries * 32 + sec - 1) // sec
    clusters = (total - first) // cs
    need(0 < clusters < 65525 and total * sec <= len(data))
    is12 = clusters < 4085
    fats = data[res * sec:(res + fsize) * sec]

    def chain(start):
        chunks, seen = [], set()
        while 2 <= start < (0xff8 if is12 else 0xfff8):
            need(start not in seen and start < clusters + 2)
            seen.add(start)
            at = (first + (start - 2) * cs) * sec
            chunks.append(data[at:at + cs * sec])
            off = start * 3 // 2 if is12 else start * 2
            need(off + 2 <= len(fats))
            value = number(fats, off)
            start = ((value >> 4) if start & 1 else (value & 4095)) if is12 else value
        return b"".join(chunks)

    pending, visited = [data[root * sec:first * sec]], set()
    while pending:
        directory = pending.pop()
        long_parts = {}
        for off in range(0, len(directory), 32):
            row = directory[off:off + 32]
            if not row or not row[0]:
                break
            if row[0] == 0xe5:
                long_parts.clear()
                continue
            if row[11] == 15:
                if row[0] & 0x40:
                    long_parts.clear()
                long_parts[row[0] & 0x1f] = row[1:11] + row[14:26] + row[28:32]
                continue
            if long_parts:
                name = b"".join(long_parts[k] for k in sorted(long_parts)).decode("utf-16-le").split("\0")[0]
            else:
                stem, ext = row[:8].decode("cp437").rstrip(), row[8:11].decode("cp437").rstrip()
                name = stem + ("." + ext if ext else "")
            long_parts.clear()
            if name in (".", "..") or row[11] & 8:
                continue
            start, length = number(row, 26), number(row, 28, 4)
            if row[11] & 16:
                need(start >= 2)
                if start not in visited:
                    visited.add(start)
                    pending.append(chain(start))
            else:
                def read(c=start, n=length):
                    value = chain(c) if n else b""
                    need(len(value) >= n)
                    return value[:n]
                yield name, length, read


def firmware_volume(data):
    at = data.find(b"_FVH")
    while at >= 40:
        start = at - 40
        length, header = number(data, start + 32, 8), number(data, start + 48)
        if 56 <= header <= length <= len(data) - start and header % 2 == 0:
            words = struct.unpack_from("<" + str(header // 2) + "H", data, start)
            if sum(words) & 65535 == 0:
                return True
        at = data.find(b"_FVH", at + 4)
    return False


class Inventory:
    def __init__(self):
        self.counts = Counter()
        self.formats = {"top_level": Counter(), "nested": Counter()}
        self.signatures = set()
        self.descriptors = {"loose": Counter(), "member": Counter()}
        self.source_checks = {"loose": Counter(), "member": Counter()}
        self.errors = Counter()

    def visit(self, fname, size, read, depth=0):
        name = PurePosixPath(fname.replace("\\", "/")).name
        ext = PurePosixPath(name).suffix.lower()
        group = "member" if depth else "loose"
        self.counts[group + "_regular_files"] += 1
        found = DESCRIPTOR.search(name)
        if found:
            self.descriptors[group][found.group(1).lower()] += 1
        try:
            if found or ext in SOURCE:
                if size > MAX_SOURCE:
                    self.source_checks[group]["over_size_limit"] += 1
                else:
                    source = read()
                    self.source_checks[group]["opened"] += 1
                    if b"\x00" in source:
                        source = source.replace(b"\x00", b"")
                    if b"[pcds" in source.lower() and PCD_SECTION.search(source):
                        self.source_checks[group]["pcd_section_matches"] += 1
            if ext in CONTAINERS:
                if size > MAX_CONTAINER or depth > MAX_DEPTH:
                    self.errors["archive_size_or_depth_limit"] += 1
                    return
                self.inspect(read(), ext, depth)
            elif ext == ".cap" and size == 67112960:
                if hashlib.sha256(read()).hexdigest() == STOCK_CAP:
                    self.counts["matching_public_stock_cap"] += 1
        except (OSError, ValueError, IndexError, KeyError, struct.error, RuntimeError, zipfile.BadZipFile, lzma.LZMAError) as exc:
            self.errors["read_or_parse_" + type(exc).__name__] += 1

    def inspect(self, data, ext, depth):
        sha = hashlib.sha256(data).hexdigest()
        self.signatures.add(sha)
        if sha == STOCK_ZIP:
            self.counts["matching_public_stock_zip"] += 1
        formats = self.formats["nested" if depth else "top_level"]
        if zipfile.is_zipfile(io.BytesIO(data)):
            formats["zip"] += 1
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                for item in z.infolist():
                    if not item.is_dir():
                        self.visit(item.filename, item.file_size, lambda i=item: z.read(i), depth + 1)
            return
        if ext == ".iso":
            kind, rows = "iso9660", iso_files(data)
        elif ext == ".img":
            kind, rows = "fat12_or_fat16", fat_files(data)
        elif ext in (".lzma", ".xz"):
            dec = lzma.LZMADecompressor()
            body = dec.decompress(data, max_length=MAX_CONTAINER + 1)
            need(len(body) <= MAX_CONTAINER and dec.eof and not dec.unused_data)
            formats["lzma"] += 1
            if firmware_volume(body):
                self.counts["lzma_payload_has_checksummed_firmware_volume"] += 1
            else:
                self.errors["unclassified_lzma_payload"] += 1
            return
        else:
            self.errors["unsupported_container_format"] += 1
            return
        formats[kind] += 1
        for name, size, read in rows:
            self.visit(name, size, read, depth + 1)

    def summary(self):
        return {"counts": dict(sorted(self.counts.items())), "archive_occurrences": self.formats,
                "distinct_container_contents": len(self.signatures),
                "build_descriptor_name_matches": self.descriptors, "build_source_text_checks": self.source_checks,
                "errors_or_unsupported": self.errors}


def walk(folder):
    inv = Inventory()
    if not folder.is_dir():
        inv.errors["missing_root"] += 1
        return inv
    def io_error(_):
        inv.errors["directory_unreadable"] += 1
    for base, dirs, files in os.walk(folder, onerror=io_error, followlinks=False):
        keep = []
        for d in dirs:
            path = Path(base) / d
            if d == ".git":
                continue
            if path.is_symlink() or (getattr(path, "is_junction", lambda: False)()):
                inv.counts["directory_links_skipped"] += 1
            else:
                keep.append(d)
        dirs[:] = sorted(keep)
        for n in sorted(files):
            path = Path(base) / n
            if path.is_symlink():
                inv.counts["file_links_skipped"] += 1
                continue
            try:
                inv.visit(n, path.stat().st_size, path.read_bytes)
            except OSError:
                inv.errors["file_metadata_unreadable"] += 1
    return inv


def git_paths(repo):
    try:
        proc = subprocess.run(["git", "-C", str(repo), "log", "--all", "-m", "--root", "--no-renames",
                               "--format=", "--name-only", "-z"], capture_output=True, check=True,
                              env={**os.environ, "GIT_OPTIONAL_LOCKS": "0"})
        paths = {n for n in proc.stdout.split(b"\0") if n}
        matches = Counter()
        for n in paths:
            m = DESCRIPTOR.search(n.decode("utf-8", errors="replace"))
            if m:
                matches[m.group(1).lower()] += 1
        return {"distinct_changed_paths_across_all_local_refs": len(paths), "descriptor_names": matches}
    except (OSError, subprocess.CalledProcessError):
        return {"error": "git_history_unavailable"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", type=Path, default=Path.cwd(), help="Workspace containing local/BIOS and sibling inputs.")
    parser.add_argument("--parameter-project", type=Path, help="Parameter project containing bios_raw, boards, out and work.")
    args = parser.parse_args()
    project = args.project.resolve()
    params = args.parameter_project or project.parent / "BIOS-Parametrorum-Praedefinitorum"
    roots = {"local/" + n: project / "local" / n for n in ROOTS}
    roots.update({"parameter-project/" + n + "/" + BOARD: params / n / BOARD for n in PARAMETER_ROOTS})
    audits = {name: walk(folder) for name, folder in roots.items()}
    total = Counter()
    signatures = set()
    all_formats = {"top_level": Counter(), "nested": Counter()}
    source_totals, descriptor_totals, errors = Counter(), Counter(), Counter()
    for audit in audits.values():
        total.update(audit.counts)
        signatures.update(audit.signatures)
        for category, counts in audit.formats.items():
            all_formats[category].update(counts)
        for category in ("loose", "member"):
            source_totals.update(audit.source_checks[category])
            descriptor_totals.update(audit.descriptors[category])
        errors.update(audit.errors)
    report = {"board": "ASUS Pro WS W890-SAGE 0603",
              "method": {"files": "Current regular files, including hidden working files. Excludes .git metadata and links.",
                         "archives": "Count each named occurrence, including nested diagnostic FAT images. Distinct container contents use SHA-256 internally across paths. Member totals count regular files at each opened level, never directory entries.",
                         "descriptor_extensions": ["dsc", "fdf", "dec", "inf", "sdl", "cif", "veb", "vfr", "sd", "uni", "bsf"],
                         "text": "Scan recognized source/configuration/text file extensions for EDK II [Pcds...] sections, including ASCII-compatible UTF-16. Matches count files, not individual lines.",
                         "limits": {"max_source_bytes": MAX_SOURCE, "max_container_bytes": MAX_CONTAINER,
                                    "max_container_depth": MAX_DEPTH},
                         "scope": "Container selection uses filename extensions. ZIP/ISO9660/FAT12-16 directories are read, nested containers are traversed, and a standalone LZMA is expanded and checked for a valid FV header. Firmware executables and FV internals are not searched as platform source. Files outside the named roots, unreferenced Git objects and private archive contents are not exported."},
              "roots": {name: audit.summary() for name, audit in audits.items()}, "all_root_counts": total,
              "all_roots_archive_occurrences": all_formats, "all_roots_distinct_container_contents": len(signatures),
              "all_roots_source_files_scanned": source_totals["opened"], "all_roots_source_files_over_limit": source_totals["over_size_limit"],
              "all_roots_pcd_section_matches": source_totals["pcd_section_matches"],
              "all_roots_descriptor_name_matches": sum(descriptor_totals.values()), "all_roots_read_or_format_errors": sum(errors.values()),
              "source_history_local_BIOS": git_paths(project / "local" / "BIOS")}
    print(json.dumps(report, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

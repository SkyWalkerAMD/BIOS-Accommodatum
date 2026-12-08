"""Build the small diagnostic images; no ASUS image bytes are linked into these probes."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
from uuid import UUID

HERE = Path(__file__).resolve().parent
BOARD = HERE.parent
sys.path.insert(0, str(BOARD))
from build import compiler_environment
from fv_fixture import sha, verify


def build_image(zig, work, source, name, *, ia32=False, driver=False, more_sources=()):
    env = compiler_environment(zig, work)
    arch = "i386" if ia32 else "x86_64"
    flags = ["-target", arch + "-unknown-windows-msvc", "-nostdinc", "-isystem",
             str(zig.parent / "lib/include"), "-I", str(BOARD / "ui"), "-I", str(BOARD / "password"), "-I", str(work),
             "-std=c11", "-O2", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
             "-mno-stack-arg-probe", "-fshort-wchar", "-Wall", "-Wextra", "-Werror"]
    if not ia32:
        flags.append("-mno-red-zone")
    objects = []
    for src in [source, *more_sources]:
        obj = work / (src.stem + ".obj")
        subprocess.run([str(zig), "clang", *flags, "-c", str(src), "-o", str(obj)], env=env, check=True)
        objects.append(str(obj))
    efi = work / name
    subsystem = "efi_boot_service_driver" if driver else "efi_application"
    subprocess.run([str(zig), "lld-link", "/entry:efi_main", "/subsystem:" + subsystem,
                    "/machine:" + ("x86" if ia32 else "x64"), "/timestamp:0", "/nodefaultlib",
                    "/dynamicbase", "/fixed:no", "/nxcompat", "/out:" + str(efi), *objects],
                   env=env, check=True)
    data = efi.read_bytes()
    p = struct.unpack_from("<I", data, 60)[0]
    verify(data[p:p+4] == b"PE\0\0" and struct.unpack_from("<H", data, p+4)[0] == (0x14c if ia32 else 0x8664),
           "Incorrect PE architecture")
    verify(struct.unpack_from("<H", data, p+24+68)[0] == (11 if driver else 10), "Incorrect EFI subsystem")
    verify(struct.unpack_from("<I", data, p+8)[0] == 0, "Unexpected PE timestamp")
    directories = p + 24 + (96 if ia32 else 112)
    for index in (1, 4, 6):
        verify(struct.unpack_from("<II", data, directories + index*8) == (0, 0),
               "Unexpected import, certificate or debug directory")
    return efi


def build_all(zig, work):
    reader = build_image(zig, work / "ia32", HERE / "hob_reader.c", "W890-HobReader-IA32.efi", ia32=True)
    handoff = build_image(zig, work / "x64", HERE / "hob_handoff.c", "W890-InitialHobReplay-X64.efi", driver=True)
    observer_dir = work / "observer"
    observer_dir.mkdir(parents=True, exist_ok=True)
    deps = json.loads((BOARD / "results/native-dispatch.json").read_bytes())["protocols"]
    rows = []
    for dep in deps:
        guid = UUID(dep["guid"])
        tail = ", ".join(hex(value) for value in guid.bytes[8:])
        rows.append("{%s, %s, %s, {%s}}" % (hex(guid.time_low), hex(guid.time_mid),
                                             hex(guid.time_hi_version), tail))
    (observer_dir / "deps.h").write_bytes(("static W890_GUID original_deps[] = {\n" +
                                          ",\n".join(rows) + "\n};\n").encode())
    observer = build_image(zig, observer_dir, HERE / "service_observer.c", "W890-Services-X64.efi",
                           driver=True, more_sources=(BOARD / "ui/vm.c",))
    return [reader, handoff, observer]


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--zig", type=Path, required=True)
    p.add_argument("--work", type=Path, required=True)
    args = p.parse_args()
    images = build_all(args.zig.resolve(), args.work.resolve())
    print(json.dumps({f.name: {"sha256": sha(f.read_bytes()), "bytes": f.stat().st_size} for f in images}, indent=2))

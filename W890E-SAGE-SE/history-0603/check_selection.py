"""Build the actual Static05 observer and compare its ticket functions before/after."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from verify_history import PREFIX, require, sha


HERE = Path(__file__).resolve().parent
CASES = ["same selection survives repaint", "other selected question denied at entry",
         "ambiguous selection denied at entry", "changed selected question revokes",
         "replaced Security page revokes", "replaced application revokes", "page index changed revokes",
         "ambiguous selection during dialog revokes", "observed loss cannot reactivate old ticket",
         "unrelated ticket cannot revoke current ticket", "inactive browser frame denied",
         "unchanged selection writes one record and reads it back", "selection lost in prewrite read makes zero writes",
         "ticket loss persists until matching management leave", "normal visit after matching leave"]


def check(context, zig, parent):
    from build_support import environment
    with tempfile.TemporaryDirectory(dir=parent) as tmp:
        work = Path(tmp)
        env = environment(work)
        # Keep git apply local to the extracted sources inside the project cache.
        env["GIT_CEILING_DIRECTORIES"] = str(work.parent)
        def run(cmd):
            result = subprocess.run(cmd, cwd=work, env=env, capture_output=True, text=True,
                                    stdin=subprocess.DEVNULL, timeout=120)
            if result.returncode:
                raise RuntimeError(result.stderr or result.stdout or str(cmd[0]))
            return result.stdout

        version = run([zig, "version"]).strip()
        require(version == "0.14.1", "The archived observer uses Zig 0.14.1")
        paths = ["integration05/observer05.c", "integration05/make_static_sources.py",
                 "password_runtime02/source/services.c",
                 *["management_live04/" + name for name in ("package.c","publisher.c","bridge.c","identity.c")]]
        paths.extend(n[len(PREFIX):] for n in context.namelist()
                     if n.startswith(PREFIX) and n.endswith((".h", ".inc")))
        for name in paths:
            dest = (work / name).resolve()
            require(dest.is_relative_to(work) and ".." not in Path(name).parts, "Invalid archive path")
            dest.parent.mkdir(exist_ok=True, parents=True)
            dest.write_bytes(context.read(PREFIX + name).replace(b"\r\n", b"\n"))
        source = work / "integration05/observer_static05.c"
        generator = source.with_name("make_static_sources.py")
        flags = [zig, "clang", "-target", "x86_64-unknown-windows-msvc", "-nostdinc", "-isystem",
                 zig.parent / "lib/include", "-I", work / "management_live04/lab", "-std=c11", "-O2",
                 "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
                 "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-mno-red-zone",
                 "-mno-stack-arg-probe", "-fshort-wchar"]
        def generate():
            run([sys.executable, "-B", generator])
            return source.read_text(encoding="ascii").replace("\r\n", "\n")
        def probe(body, variant):
            first = "static uintptr_t selected_management_control(" if variant == "new" else "int EA no_management_enter("
            segment = body[body.index(first):body.index("static int EA host_profile")]
            segment += body[body.index("static int EA host_active("):body.index("static int EA host_authorize(")]
            (work / "ticket-functions.inc").write_text(segment, encoding="ascii")
            services = (work / "password_runtime02/source/services.c").read_text(encoding="ascii")
            persist = services[services.index("int w890_persist_record("):services.index("int w890_entropy(")]
            (work / "persist-function.inc").write_text(persist, encoding="ascii")
            obj, dll = work / (variant + ".obj"), work / (variant + ".dll")
            run([*flags, "-I", work, "-c", HERE / "selection_cases.c", "-o", obj])
            run([zig, "lld-link", "/dll", "/noentry", "/nodefaultlib", "/timestamp:0", "/out:" + str(dll), obj])
            command = "import ctypes,json,sys; f=ctypes.CDLL(sys.argv[1]).run_case; print(json.dumps([f(i) for i in range(int(sys.argv[2]))]))"
            return json.loads(run([sys.executable, "-B", "-c", command, dll, str(len(CASES))]))
        original = generate()
        retained = context.read(PREFIX + "integration05/observer_static05.c").decode("ascii").replace("\r\n", "\n")
        require(original == retained, "Unmodified generator did not reproduce its archived build input")
        old = probe(original, "old")
        run(["git", "apply", "--no-index", "--whitespace=nowarn", HERE / "observer-selection.patch"])
        changed = generate()
        obj = work / "observer_static05.obj"
        run([*flags, "-c", source, "-o", obj])
        new = probe(changed, "new")
        require(old == [1,1,1,0,0,0,0,0,0,1,1,1,0,0,1] and new == [1] * len(CASES),
                f"Unexpected observer behavior: archived={old}, patched={new}")
        return {"compiler": "Zig " + version, "archived_source_reproduced": True,
                "patched_observer_source_lf_sha256": sha(changed.encode("ascii")),
                "observer_coff_bytes": obj.stat().st_size, "archived_passes": sum(old), "patched_passes": sum(new),
                "cases": [{"name": name, "archived": bool(a), "patched": bool(b)} for name,a,b in zip(CASES,old,new)],
                "native_login_supplied": False, "run_on_board": False}

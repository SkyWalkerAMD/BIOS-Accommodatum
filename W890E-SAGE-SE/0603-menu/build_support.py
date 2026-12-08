"""Resolve the board workspace and keep compiler and test files on its drive."""
import os
from pathlib import Path
import shutil


BOARD = Path(__file__).resolve().parent
PROJECT = next((p for p in (BOARD, *BOARD.parents) if (p / ".git").exists()), BOARD)
SOURCE = BOARD / "lock_w890_sage"
SCRATCH = PROJECT / ".tmp-codex/w890e-0603"


def find_zig():
    configured = os.environ.get("W890E_ZIG") or shutil.which("zig")
    default = (PROJECT / "local/BIOS/Z790-HERO/analysis/hero15_writer_validation_20261118/work/tools"
               / "zig-x86_64-windows-0.14.1/zig.exe")
    path = Path(configured) if configured else default
    if not path.is_file():
        raise SystemExit("Set W890E_ZIG to the Zig 0.14.1 executable")
    return path.resolve()


def environment(work):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONIOENCODING="utf-8")
    folders = {
        "TEMP": "tmp", "TMP": "tmp", "TMPDIR": "tmp",
        "ZIG_LOCAL_CACHE_DIR": "zig-local", "ZIG_GLOBAL_CACHE_DIR": "zig-global",
        "CARGO_TARGET_DIR": "cargo-target", "CARGO_HOME": "cargo-home",
        "GOCACHE": "go-build", "GOMODCACHE": "go-mod", "GARBLE_CACHE": "garble-cache",
        "UV_CACHE_DIR": "uv-cache", "PIP_CACHE_DIR": "pip-cache", "npm_config_cache": "npm-cache",
    }
    for variable, folder in folders.items():
        env[variable] = str(work / folder)
    (work / "tmp").mkdir(exist_ok=True)
    return env

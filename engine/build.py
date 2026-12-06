#!/usr/bin/env python3
"""Portable build script for the Sentinel C++ engine.

Usage:
    python engine/build.py            # build engine + tests (release, -O2)
    python engine/build.py --test     # build, then run the unit tests
    python engine/build.py --debug    # -O0 -g with sanitizer-friendly flags

Compiler selection (first that works):
    1. $CXX
    2. g++ / clang++ on PATH
    3. `python -m ziglang c++` (pip install ziglang) - used on machines without a toolchain
CMakeLists.txt is provided as well for users who prefer CMake.
"""
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src"
BUILD = ROOT / "build"
CORE = ["json", "hash_table", "trie", "graph", "dataset", "engine", "analysis", "lab"]
EXE = ".exe" if os.name == "nt" else ""


def find_compiler():
    if os.environ.get("CXX"):
        return os.environ["CXX"].split()
    for c in ("g++", "clang++"):
        if shutil.which(c):
            return [c]
    venv_py = ROOT.parent / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    for py in (str(venv_py), sys.executable):
        try:
            subprocess.run([py, "-m", "ziglang", "version"], check=True, capture_output=True)
            return [py, "-m", "ziglang", "c++"]
        except (OSError, subprocess.CalledProcessError):
            continue
    sys.exit("No C++ compiler found. Install g++/clang++ or run: pip install ziglang")


def run(cmd):
    print("  " + " ".join(str(c) for c in cmd[-4:]))
    r = subprocess.run(cmd)
    if r.returncode != 0:
        sys.exit(r.returncode)


def main():
    debug = "--debug" in sys.argv
    cxx = find_compiler()
    flags = ["-std=c++17", "-Wall", "-Wextra", "-I", str(ROOT / "include")]
    flags += ["-O0", "-g"] if debug else ["-O2"]
    if "ziglang" in " ".join(cxx):
        flags += ["-fno-sanitize=undefined"]  # zig enables UBSan traps in debug by default
    BUILD.mkdir(exist_ok=True)
    print("compiler:", " ".join(cxx))
    objs = []
    for name in CORE + ["main"]:
        src = SRC / f"{name}.cpp"
        obj = BUILD / f"{name}.o"
        deps = [src] + list((ROOT / "include" / "sentinel").glob("*.hpp"))
        if not obj.exists() or any(d.stat().st_mtime > obj.stat().st_mtime for d in deps):
            run(cxx + flags + ["-c", str(src), "-o", str(obj)])
        objs.append(obj)
    test_obj = BUILD / "test_main.o"
    test_src = ROOT / "tests" / "test_main.cpp"
    deps = [test_src] + list((ROOT / "include" / "sentinel").glob("*.hpp"))
    if not test_obj.exists() or any(d.stat().st_mtime > test_obj.stat().st_mtime for d in deps):
        run(cxx + flags + ["-c", str(test_src), "-o", str(test_obj)])
    core = [str(o) for o in objs if o.stem != "main"]
    run(cxx + flags + core + [str(BUILD / "main.o"), "-o", str(BUILD / f"sentinel_engine{EXE}")])
    run(cxx + flags + core + [str(test_obj), "-o", str(BUILD / f"sentinel_tests{EXE}")])
    print("built:", BUILD / f"sentinel_engine{EXE}")
    if "--test" in sys.argv:
        r = subprocess.run([str(BUILD / f"sentinel_tests{EXE}")])
        sys.exit(r.returncode)


if __name__ == "__main__":
    main()

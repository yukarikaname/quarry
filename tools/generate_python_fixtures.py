#!/usr/bin/env python3
"""Compile tests/fixtures/example.py with each given CPython interpreter
into versioned .pyc fixtures (example39.pyc ... example314.pyc).

The 3.15 fixture is tests/fixtures/example.pyc (asserted structurally by
the parser tests); this tool generates the remaining supported versions.

Usage:
    tools/generate_python_fixtures.py PYTHON...

Example:
    tools/generate_python_fixtures.py python3.9 python3.10 python3.11 \
        python3.12 python3.13 python3.14
"""
import subprocess
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
source = root / "tests" / "fixtures" / "example.py"

for interpreter in sys.argv[1:]:
    probe = subprocess.run(
        [interpreter, "-c", "import sys; print(sys.version_info[1])"],
        capture_output=True,
        text=True,
        check=True,
    )
    minor = probe.stdout.strip()
    out = root / "tests" / "fixtures" / f"example3{minor}.pyc"
    subprocess.run(
        [
            interpreter,
            "-c",
            f"import py_compile; py_compile.compile({str(source)!r}, cfile={str(out)!r}, doraise=True)",
        ],
        check=True,
    )
    print(f"wrote {out.relative_to(root)} from {interpreter}")

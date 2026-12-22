#!/usr/bin/env python3
"""Gold-standard check: quarry's decode must match CPython's own `dis`.

For every (interpreter, source) pair this compiles the source with the
interpreter, decodes the .pyc through quarry, and compares — per code object,
in depth-first order — the exact sequence of instruction names. A wrong
opcode table (numbers, HAVE_ARGUMENT, EXTENDED_ARG or inline-cache widths)
desynchronizes the stream and fails the comparison.

Usage:
    QUARRY_BIN=target/release/quarry \
    tools/verify_python_decode.py PYTHON... -- SOURCE...

With no SOURCE files, tests/fixtures/example.py is used. The quarry binary
comes from $QUARRY_BIN or <repo>/target/release/quarry. This script itself
runs on any Python 3.
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
QUARRY = os.environ.get("QUARRY_BIN", str(REPO / "target" / "release" / "quarry"))

# Runs inside the target interpreter: compile, then dump every code object's
# instruction names as JSON, depth-first (module first, then each nested
# code constant in order — the same order quarry numbers code_idx).
DUMP_STREAM = """
import dis, json, sys
code = compile(open(sys.argv[1]).read(), sys.argv[1], 'exec')
out = []
def walk(obj):
    out.append({'name': obj.co_name,
                'ops': [inst.opname for inst in dis.get_instructions(obj)]})
    for const in obj.co_consts:
        if hasattr(const, 'co_name'):
            walk(const)
walk(code)
print(json.dumps(out))
"""


def quarry_query(pyc: Path, sql: str) -> list[dict]:
    stdout = run([
        QUARRY, "query", "--input", str(pyc), "--format", "jsonl",
        # quarry's default 200-row limit would truncate large instruction sets.
        "--limit", "100000000", "--sql", sql,
    ])
    return [json.loads(line) for line in stdout.splitlines() if line.strip()]


def run(command: list[str]) -> str:
    result = subprocess.run(command, capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise SystemExit(f"command failed: {command}\n{result.stderr.strip()}")
    return result.stdout


def main() -> None:
    argv = sys.argv[1:]
    if "--" in argv:
        split = argv.index("--")
        interpreters, sources = argv[:split], argv[split + 1 :]
    else:
        interpreters, sources = argv, []
    if not interpreters:
        raise SystemExit(__doc__)
    sources = [Path(s) for s in sources] or [REPO / "tests" / "fixtures" / "example.py"]

    failures = 0
    for interpreter in interpreters:
        version = run([interpreter, "-c", "import sys; print('%d.%d' % sys.version_info[:2])"]).strip()
        for source in sources:
            with tempfile.TemporaryDirectory() as tmp:
                pyc = Path(tmp) / "verify.pyc"
                run([interpreter, "-c",
                     f"import py_compile; py_compile.compile({str(source)!r}, cfile={str(pyc)!r}, doraise=True)"])
                objects = quarry_query(
                    pyc,
                    "select code_idx, name from python_code_objects order by code_idx",
                )
                instructions = quarry_query(
                    pyc,
                    "select code_idx, op_name from python_instructions order by code_idx, offset",
                )
            streams: dict[int, list[str]] = {}
            for row in instructions:
                streams.setdefault(row["code_idx"], []).append(row["op_name"])
            names = {row["code_idx"]: row["name"] for row in objects}
            expected = json.loads(run([interpreter, "-c", DUMP_STREAM, str(source)]))
            label = f"{version} {source.name}"
            if len(expected) != len(objects):
                print(f"FAIL {label}: {len(expected)} code objects vs quarry {len(objects)}")
                failures += 1
                continue
            bad = 0
            for position, object_expected in enumerate(expected):
                # code_idx is depth-first: root 0, then 1, 2, ... in walk order.
                if names.get(position) != object_expected["name"]:
                    print(f"FAIL {label}: object {position} name {names.get(position)!r} != {object_expected['name']!r}")
                    bad += 1
                elif streams.get(position) != object_expected["ops"]:
                    print(f"FAIL {label}: object {position} ({object_expected['name']}) instruction stream differs")
                    print(f"  cpython: {object_expected['ops'][:12]}")
                    print(f"  quarry : {streams.get(position, [])[:12]}")
                    bad += 1
            if bad:
                failures += 1
            else:
                print(f"ok   {label}: {len(expected)} code objects, instruction streams match dis")
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
"""Gold-standard check: quarry's CIL decode must match ikdasm's disassembly.

For each method key (quarry's `Type.Name` form) this extracts the method's
section from an ikdasm dump of the same assembly and compares instruction
offsets, mnemonics and branch targets strictly; resolved operand names get a
fuzzy substring check (the two renderers format signatures differently).

A wrong operand width desynchronizes the stream and shows up immediately as
an offset or mnemonic mismatch.

Usage:
    tools/verify_dotnet_decode.py ASSEMBLY METHOD_KEY... [--ikdasm DUMP]

Without --ikdasm the dump is produced with `ikdasm ASSEMBLY` into a temp
file. Exit status is non-zero on any FAIL.
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
QUARRY = str(REPO / "target" / "release" / "quarry")


def il_lines(text: str) -> list[tuple[int, str, str]]:
    """(offset, mnemonic, remainder) per `IL_XXXX: mnemonic rest` line.

    ikdasm renders switch targets on continuation lines without an IL_
    prefix; those get absorbed into the switch instruction's remainder.
    """
    out = []
    pending = None
    for line in text.splitlines():
        line = line.strip()
        m = re.match(r"IL_([0-9A-Fa-f]{4}):\s*(.*)$", line)
        if m:
            if pending is not None:
                out.append(tuple(pending))
                pending = None
            offset = int(m.group(1), 16)
            rest = m.group(2).split(None, 1)
            mnemonic = rest[0] if rest else ""
            remainder = rest[1] if len(rest) > 1 else ""
            if mnemonic == "switch" and remainder.rstrip().endswith("("):
                pending = [offset, mnemonic, remainder]
                continue
            out.append((offset, mnemonic, remainder))
        elif pending is not None and "IL_" in line:
            pending[2] += " " + line
    if pending is not None:
        out.append(tuple(pending))
    return out


def ikdasm_section(dump: str, marker: str) -> str | None:
    """The method section ending at `// end of method {marker}`."""
    ends = [m.start() for m in re.finditer(r"// end of method " + re.escape(marker) + r"\b", dump)]
    if not ends:
        return None
    end = ends[0]
    if len(ends) > 1:
        # Overloaded or same-named types: return every candidate section so
        # the caller can pick the one that matches.
        candidates = []
        for e in ends:
            start = dump.rfind("\n  .method", 0, e)
            candidates.append(dump[start:e] if start >= 0 else "")
        return "\n@@SECTION@@\n".join(candidates)
    start = dump.rfind("\n  .method", 0, end)
    return dump[start:end] if start >= 0 else None


def compare(method_key: str, quarry_out: str, ikdasm_sections: list[str]) -> tuple[str, list[str]]:
    quarry = il_lines(quarry_out)
    notes: list[str] = []
    status = "ok"
    for section in ikdasm_sections:
        reference = il_lines(section)
        if len(reference) != len(quarry):
            notes.append(f"candidate length {len(reference)} != quarry {len(quarry)}")
            continue
        offsets_ok = all(q[0] == r[0] for q, r in zip(quarry, reference))
        mnemonics_ok = all(q[1] == r[1] for q, r in zip(quarry, reference))
        if not (offsets_ok and mnemonics_ok):
            first = next(
                (i for i, (q, r) in enumerate(zip(quarry, reference)) if q[:2] != r[:2]), None
            )
            notes.append(
                f"stream differs at instruction {first}: "
                f"quarry {quarry[first][:2] if first is not None else '?'} "
                f"vs ikdasm {reference[first][:2] if first is not None else '?'}"
            )
            status = "fail"
            continue
        # Branch targets must match exactly (case-insensitive: quarry prints
        # uppercase hex, ikdasm lowercase).
        for q, r in zip(quarry, reference):
            if q[1].startswith(("b", "leave")) or q[1] == "switch":
                q_targets = [int(t, 16) for t in re.findall(r"IL_([0-9A-Fa-f]{4})", q[2])]
                r_targets = [int(t, 16) for t in re.findall(r"IL_([0-9A-Fa-f]{4})", r[2])]
                if q_targets != r_targets:
                    status = "fail"
                    notes.append(f"branch target differs at IL_{q[0]:04X}: {q[2]!r} vs {r[2]!r}")
        # Resolved names: quarry's token rendering must appear inside the
        # ikdasm signature (warn-only; the two formats legitimately differ).
        # ikdasm quotes C# contextual keywords ('flags'); quarry does not.
        for q, r in zip(quarry, reference):
            if q[1] in ("call", "callvirt", "newobj", "ldfld", "ldsfld", "stfld", "stsfld",
                        "ldflda", "ldsflda", "ldftn", "ldvirtftn", "jmp"):
                name = q[2].strip()
                if name and name not in r[2].replace("'", ""):
                    status = "warn" if status == "ok" else status
                    notes.append(f"resolved name not found in ikdasm line at IL_{q[0]:04X}: {name!r}")
        break
    else:
        if not ikdasm_sections:
            return "fail", ["no ikdasm section found for this method"]
        status = "fail" if status == "ok" else status
        notes.append("no candidate section matched quarry's instruction count")
    return status, notes


def main() -> None:
    argv = sys.argv[1:]
    dump_path = None
    if "--ikdasm" in argv:
        split = argv.index("--ikdasm")
        dump_path = argv[split + 1]
        argv = argv[:split] + argv[split + 2 :]
    if len(argv) < 2:
        raise SystemExit(__doc__)
    assembly, method_keys = argv[0], argv[1:]

    if dump_path:
        dump = Path(dump_path).read_text()
    else:
        handle, dump_path = tempfile.mkstemp(suffix=".ikdasm.txt")
        import os

        os.close(handle)
        result = subprocess.run(["ikdasm", assembly, "-out", dump_path],
                                capture_output=True, text=True)
        if result.returncode != 0:
            raise SystemExit(f"ikdasm failed: {result.stderr.strip()}")
        dump = Path(dump_path).read_text()

    failures = 0
    for key in method_keys:
        # quarry key "Type.Name" -> ikdasm marker "Type::Name" (last dot
        # splits type from method; the type part keeps its own dots).
        type_part, _, method_name = key.rpartition(".")
        marker = f"{type_part}::{method_name}" if type_part else key
        result = subprocess.run(
            [QUARRY, "decode", "--input", assembly, "--method", key],
            capture_output=True, text=True,
        )
        if result.returncode != 0:
            print(f"FAIL {key}: quarry decode: {result.stderr.strip()}")
            failures += 1
            continue
        section = ikdasm_section(dump, marker)
        if section is None:
            print(f"FAIL {key}: method not found in ikdasm dump (marker {marker!r})")
            failures += 1
            continue
        sections = section.split("\n@@SECTION@@\n")
        status, notes = compare(key, result.stdout, sections)
        instructions = len(il_lines(result.stdout))
        print(f"{status.upper():4} {key}: {instructions} instructions")
        for note in notes[:6]:
            print(f"     {note}")
        if status == "fail":
            failures += 1
    raise SystemExit(1 if failures else 0)


if __name__ == "__main__":
    main()

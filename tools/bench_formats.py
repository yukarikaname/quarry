#!/usr/bin/env python3
"""Benchmarks Quarry's parse/load and query performance across formats.

Measurement design (uses only shipped quarry commands, no instrumentation):

  cold   = one-shot `quarry query --input X --sql <representative>` wall
           time — parse + build the full in-memory dataset + answer, the
           same methodology as the README performance table.
  load   = `quarry prepare-cache` wall time — parse every table and build
           the SQLite database file, i.e. the persistent-cache cost.
  query  = `quarry query-cache` wall time on representative agent queries —
           pure SQL latency over the cached database.
  RSS    = peak resident set of the quarry child (wait4 rusage).

Native tools (objdump/nm/otool) are timed on their closest equivalent dump
as a reference point; they are not work-equivalent (quarry builds a full
relational database, they print text), so the numbers frame the overhead
rather than rank the tools.

Corpus and reference-tool locations come from the environment (QUARRY,
QUARRY_BENCH_INPUTS, QUARRY_BENCH_NEWTONSOFT, DEXSQL; the Android SDK via
ANDROID_HOME/ANDROID_SDK_ROOT or the default user install). Targets whose
inputs or tools are unset or absent are skipped with a note; fixtures are
always present.

Usage: QUARRY_BENCH_INPUTS=/path/to/corpora python3 tools/bench_formats.py [--runs N]
"""

import argparse
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
QUARRY = os.environ.get("QUARRY", os.path.join(REPO, "target", "release", "quarry"))

# Corpus and reference-tool locations come from the environment — nothing
# here hardcodes a machine-specific directory. Unset or absent inputs and
# tools skip their target or reference with a note.
#   QUARRY                  quarry binary (defaults to this repo's release build)
#   QUARRY_BENCH_INPUTS     directory with the persistent corpora:
#                           libavcodec.so, classes.dex, Telegram*.apk,
#                           benchmark-large.spv, benchmark.wasm
#   QUARRY_BENCH_NEWTONSOFT Newtonsoft.Json.dll (.NET corpus)
#   DEXSQL                  dexsql binary (DEX reference)
#   PYTHON_DIS              CPython interpreter matching the pyc corpus
#                           (its `dis` module is the Python reference)
# The Android SDK is located via ANDROID_HOME / ANDROID_SDK_ROOT, falling
# back to the default per-user install directory.
RE_TOOLS = os.environ.get("QUARRY_BENCH_INPUTS", "")
NEWTONSOFT = os.environ.get("QUARRY_BENCH_NEWTONSOFT", "")
DEXSQL = os.environ.get("DEXSQL", "")
# Interpreter matching the CPython pyc corpus file (3.14 for argparse-314);
# its `dis` module is the same-category full-decode reference. Unset skips
# the Python reference.
PYTHON_DIS = os.environ.get("PYTHON_DIS", "")
DYLD = "/usr/lib/dyld"  # a system path, identical on every macOS install


def corpus(name):
    """A path inside the corpus directory, or "" when none is configured."""
    return os.path.join(RE_TOOLS, name) if RE_TOOLS else ""


def resolve_in_android_sdk(*patterns):
    """Glob the Android SDK: $ANDROID_HOME/$ANDROID_SDK_ROOT first, then the
    default per-user install directory. Returns "" when nothing matches."""
    import glob

    roots = [
        root
        for root in (
            os.environ.get("ANDROID_HOME", ""),
            os.environ.get("ANDROID_SDK_ROOT", ""),
            os.path.expanduser("~/Library/Android/sdk"),
        )
        if root
    ]
    for root in roots:
        for pattern in patterns:
            candidates = sorted(glob.glob(os.path.join(root, pattern)))
            if candidates:
                return candidates[-1]
    return ""


# Stripped arm64 libc++_shared.so (NDK), newest installed NDK.
NDK_SO = resolve_in_android_sdk(
    "ndk/*/toolchains/llvm/prebuilt/*/sysroot/usr/lib/aarch64-linux-android/"
    "libc++_shared.so"
)

# Stripped arm64 libavcodec.so (FFmpeg), kept in the corpus dir so the ELF
# benchmark row survives reboots.
AVCODEC = corpus("libavcodec.so")


def resolve_android_jar():
    """Newest installed Android platform jar (a large JVM corpus)."""
    return resolve_in_android_sdk("platforms/*/android.jar")


def resolve_telegram_apk():
    """Official Telegram APK corpus (telegram.org/dl/android/apk)."""
    import glob

    if not RE_TOOLS:
        return ""
    candidates = sorted(glob.glob(os.path.join(RE_TOOLS, "Telegram*.apk")))
    return candidates[-1] if candidates else ""

# (label, path, cold-open SQL, row-count tables, queries, tool references)
TARGETS = [
    (
        "ELF libavcodec.so (stripped, 12MB)",
        AVCODEC,
        "select count(*) from elf_symbols",
        ["elf_sections", "elf_symbols", "elf_relocations", "elf_dynamic"],
        [
            ("imports", "select count(*) from elf_symbols where undefined = 1"),
            (
                "top reloc symbols",
                "select symbol, count(*) c from elf_relocations "
                "where symbol != '' group by symbol order by c desc limit 10",
            ),
        ],
        [("objdump -t", ["objdump", "-t", None])],
    ),
    (
        "ELF libc++_shared.so (NDK, 9MB)",
        NDK_SO,
        "select count(*) from elf_symbols",
        ["elf_sections", "elf_symbols", "elf_relocations"],
        [
            ("imports", "select count(*) from elf_symbols where undefined = 1"),
            ("exports", "select count(*) from elf_symbols where table_name = 'dynsym' "
                        "and bind = 'GLOBAL' and type = 'FUNC' and undefined = 0"),
        ],
        [("objdump -t", ["objdump", "-t", None])],
    ),
    (
        "Mach-O dyld (fat, 3 slices, 4MB)",
        DYLD,
        "select count(*) from macho_symbols",
        ["macho_files", "macho_sections", "macho_symbols"],
        [
            ("imports", "select count(*) from macho_symbols where undefined = 1"),
            ("globals", "select count(*) from macho_symbols "
                        "where binding = 'GLOBAL' and type = 'SECT'"),
        ],
        [("otool -l", ["otool", "-l", None])],
    ),
    (
        ".NET Newtonsoft.Json.dll (706KB)",
        NEWTONSOFT,
        "select count(*) from dotnet_methods",
        ["dotnet_methods", "dotnet_user_strings", "dotnet_method_calls"],
        [
            ("methods", "select count(*) from dotnet_methods"),
            ("secret triage", "select value from dotnet_user_strings "
                              "where value like '%password%' or value like '%token%' "
                              "limit 100"),
        ],
        # monodis (the nominal tool) segfaults on this corpus under mono
        # 6.14.1; ikdasm is the same-category disassembler that runs.
        [("ikdasm", ["ikdasm", None])],
    ),
    (
        "SPIR-V benchmark-large.spv (1.3MB)",
        corpus("benchmark-large.spv"),
        "select count(*) from spirv_functions",
        ["spirv_functions", "spirv_instructions"],
        [("functions", "select count(*) from spirv_functions")],
        [("spirv-dis", ["spirv-dis", None])],
    ),
    (
        "WASM ffmpeg.wasm (30MB, SIMD+atomics)",
        corpus("ffmpeg.wasm"),
        "select count(*) from wasm_functions",
        ["wasm_functions", "wasm_exports"],
        [("functions", "select count(*) from wasm_functions")],
        [("wasm-objdump -h", ["wasm-objdump", "-h", None])],
    ),
    (
        "DEX classes.dex (9.8MB)",
        corpus("classes.dex"),
        "select count(*) from methods",
        ["methods", "method_calls", "strings"],
        [("methods", "select count(*) from methods")],
        [
            (
                "dexsql",
                [DEXSQL, "query", "--input", None, "--sql", "SELECT count(*) FROM methods"],
            )
        ],
    ),
    (
        "DEX Telegram APK",
        resolve_telegram_apk(),
        "select count(*) from methods",
        ["methods", "method_calls", "strings"],
        [("methods", "select count(*) from methods")],
        [
            (
                "dexsql",
                [DEXSQL, "query", "--input", None, "--sql", "SELECT count(*) FROM methods"],
            )
        ],
    ),
    (
        "JVM android.jar (46MB, 6.4k classes)",
        resolve_android_jar(),
        "select count(*) from jvm_classes",
        ["jvm_classes", "jvm_methods", "jvm_fields"],
        [("methods", "select count(*) from jvm_methods")],
        [],
    ),
    (
        "CPython argparse-314.pyc (100KB, py3.14)",
        corpus("pyc/argparse-314.pyc"),
        "select count(*) from python_instructions",
        ["python_code_objects", "python_instructions"],
        [("instructions", "select count(*) from python_instructions")],
        # CPython's own `dis` is the same-category reference: every code
        # object fully decoded. PYTHON_DIS must match the pyc version.
        [
            (
                "CPython dis",
                [
                    PYTHON_DIS,
                    "-c",
                    "import dis, marshal, sys; "
                    "dis.dis(marshal.loads(open(sys.argv[1],'rb').read()[16:]))",
                    None,
                ],
            )
        ],
    ),
    (
        "ELF minimal.so (fixture)",
        os.path.join(REPO, "tests/fixtures/minimal.so"),
        "select count(*) from elf_symbols",
        ["elf_sections", "elf_symbols", "elf_relocations"],
        [("imports", "select count(*) from elf_symbols where undefined = 1")],
        [],
    ),
    (
        "Mach-O minimal_univ.dylib (fixture, fat)",
        os.path.join(REPO, "tests/fixtures/minimal_univ.dylib"),
        "select count(*) from macho_symbols",
        ["macho_files", "macho_sections", "macho_symbols"],
        [("globals", "select count(*) from macho_symbols "
                     "where binding = 'GLOBAL' and type = 'SECT'")],
        [],
    ),
    (
        ".NET minimal.dll (fixture)",
        os.path.join(REPO, "tests/fixtures/minimal.dll"),
        "select count(*) from dotnet_methods",
        ["dotnet_methods", "dotnet_user_strings"],
        [("user strings", "select count(*) from dotnet_user_strings")],
        [],
    ),
]


def time_cmd(cmd, runs, devnull):
    """Median wall time (ms) + peak RSS (bytes) of `cmd` over `runs` runs.

    Output goes to /dev/null (timing only); the child is reaped with wait4
    so its rusage carries the true per-child peak RSS.
    """
    times = []
    rss = 0
    saved = [os.dup(1), os.dup(2)]
    try:
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
        for _ in range(runs):
            start = time.perf_counter()
            pid = os.posix_spawn(cmd[0], cmd, os.environ)
            _, status, usage = os.wait4(pid, 0)
            times.append((time.perf_counter() - start) * 1000)
            rss = max(rss, usage.ru_maxrss)
            if not os.WIFEXITED(status) or os.WEXITSTATUS(status) != 0:
                raise RuntimeError(f"{cmd[0]} exited with {status}")
    finally:
        os.dup2(saved[0], 1)
        os.dup2(saved[1], 2)
        os.close(saved[0])
        os.close(saved[1])
    return statistics.median(times), rss


def query_count(cache, sql):
    """Run one query-cache query, return the first integer it yields."""
    out = subprocess.run(
        [QUARRY, "query-cache", "--cache-file", cache, "--sql", sql, "--format", "csv"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    for line in out.splitlines()[1:]:
        cell = line.split(",")[0].strip('"')
        try:
            return int(cell)
        except ValueError:
            continue
    return -1


def human_size(path):
    size = os.path.getsize(path)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.1f}{unit}" if unit != "B" else f"{size}B"
        size /= 1024
    return f"{size:.1f}GB"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runs", type=int, default=5, help="repetitions per measurement")
    args = parser.parse_args()

    if not os.path.exists(QUARRY):
        sys.exit(f"quarry binary not found: {QUARRY} (build with cargo build --release)")

    devnull = os.open(os.devnull, os.O_WRONLY)
    print(f"quarry: {QUARRY}")
    print(f"repetitions: {args.runs} (median reported)\n")
    header = (
        f"{'target':<42} {'size':>8} {'cold ms':>8} {'load ms':>8} {'RSS MB':>7} "
        f"{'rows':>9}  queries"
    )
    print(header)
    print("-" * len(header))

    for label, path, cold_sql, row_tables, queries, tools in TARGETS:
        if not os.path.exists(path):
            print(f"{label:<42} {'—':>8} SKIPPED (path not on this host)")
            continue
        size = human_size(path)
        # Alternate quarry's cold open with the reference tools' dumps
        # within each round so both are timed under the same machine state;
        # block-sequential timing lets the ratio drift with run order.
        resolved_tools = []
        for tname, tcmd in tools:
            # posix_spawn does not search PATH; resolve the tool first.
            # None placeholders in tcmd stand for the target file.
            tool_path = shutil.which(tcmd[0])
            if tool_path is None:
                print(f"  ref: {tname}: not installed")
                continue
            resolved_tools.append(
                (tname, [tool_path] + [path if c is None else c for c in tcmd[1:]])
            )
        ref_times: dict[str, list[tuple[float, float]] | None] = {
            name: [] for name, _ in resolved_tools
        }
        cold_times = []
        for _ in range(args.runs):
            cold_times.append(
                time_cmd(
                    [QUARRY, "query", "--input", path, "--sql", cold_sql], 1, devnull
                )[0]
            )
            for name, resolved in resolved_tools:
                if ref_times[name] is None:
                    continue
                try:
                    ref_times[name].append(time_cmd(resolved, 1, devnull))
                except (FileNotFoundError, RuntimeError) as error:
                    print(f"  ref: {name}: failed ({error})")
                    ref_times[name] = None
        cold_ms = statistics.median(cold_times)
        load_times = []
        rss = 0
        cache_path = None
        for _ in range(args.runs):
            fd, cache_path = tempfile.mkstemp(suffix=".sqlite")
            os.close(fd)
            os.unlink(cache_path)  # prepare-cache refuses to overwrite
            t, r = time_cmd(
                [QUARRY, "prepare-cache", "--input", path, "--output", cache_path],
                1,
                devnull,
            )
            load_times.append(t)
            rss = max(rss, r)
        load_ms = statistics.median(load_times)

        rows = 0
        for table in row_tables:
            rows += query_count(cache_path, f"select count(*) from {table}")

        query_parts = []
        for qname, qsql in queries:
            qt = time_cmd(
                [QUARRY, "query-cache", "--cache-file", cache_path, "--sql", qsql],
                args.runs,
                devnull,
            )[0]
            query_parts.append(f"{qname} {qt:.1f}ms")
        os.unlink(cache_path)

        print(
            f"{label:<42} {size:>8} {cold_ms:>8.1f} {load_ms:>8.1f} "
            f"{rss / 1024 / 1024:>7.1f} {rows:>9}  {', '.join(query_parts)}"
        )
        for name, _ in resolved_tools:
            values = ref_times[name]
            if values:
                tt = statistics.median([t for t, _ in values])
                tr = max(r for _, r in values) / 1048576
                print(f"{'  ref: ' + name:<40} {'':>8} {tt:>8.1f} ms, {tr:>6.1f} MB RSS")

    os.close(devnull)


if __name__ == "__main__":
    main()
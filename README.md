# Quarry

SQL for binary formats. One offline binary parses DEX/APK, JVM class files,
WebAssembly, SPIR-V, CPython `.pyc`, .NET assemblies, ELF, and Mach-O into
relational tables in a general-purpose SQLite session — served through a CLI,
a REPL, or a stdio MCP server.

Written in Rust with zero third-party crates; links only the system
`libsqlite3` and `libz`. **It is not a decompiler** — the product is the
relational layer: ask questions of a binary in SQL, get answers back.

## Why

Agents that dump binaries into context burn 90-150M tokens on a large APK.
Quarry filters and aggregates inside the database, so an agent's context holds
answers — O(answer size), never O(binary size). "Who calls Runtime.exec?" on a
176 MB multi-DEX APK: one SQL query, ~330 tokens. Deep single-method reading
(`decode`) costs the same as with any disassembler — quarry saves the
discovery and triage phase, where agent token spend actually goes.

## Run the CLI

Place the `quarry` executable on your `PATH`, or invoke it by full path. Every
command's `--help` lists its options.

- `query --input app.apk --sql "..."`: run SQL over one or more inputs.
- `query --database demo.sqlite --interactive`: persistent REPL over a SQLite database.
- `decode --input app.apk --method 'Lcom/example/Foo;->bar(I)V'`: disassemble one method (Smali, javap-style, WAT, SPIR-V text, `dis`-style, or CIL depending on format; ELF/Mach-O are metadata-only and say so).
- `prepare-cache --input app.apk --output cache.sqlite` / `query-cache --cache-file cache.sqlite --sql "..."`: parse once, query repeatedly.
- `import csv people.csv --table people --database demo.sqlite`: CSV import with type inference.
- `mcp`: serve MCP tools and schemas over stdio.

Output formats: `--format table|json|jsonl|csv`. Multiple statements, paging
(`--limit`/`--offset`), and named views (`--cache NAME=SELECT`).

## Query examples

```sql
-- Callees and callers of one method (DEX)
SELECT DISTINCT callee FROM method_calls WHERE method = 'Lcom/example/Foo;->bar()V';
SELECT DISTINCT method FROM method_calls WHERE callee = 'Lcom/example/Foo;->bar()V';

-- String literals that look like secrets (DEX / .NET)
SELECT value FROM strings WHERE value LIKE '%password%' OR value LIKE '%token%' LIMIT 100;
SELECT value FROM dotnet_user_strings WHERE value LIKE '%password%' OR value LIKE '%token%' LIMIT 100;

-- Sensitive Android API usage
SELECT DISTINCT method, callee FROM method_calls
WHERE callee LIKE 'Landroid/location/%' OR callee LIKE 'Ljava/lang/Runtime;->exec%' LIMIT 100;

-- Manifest triage (APK)
SELECT name FROM manifest_permissions WHERE name LIKE '%CAMERA%';
SELECT kind, name, line FROM manifest_components WHERE exported = 1 LIMIT 20;

-- ELF imports and exports
SELECT name FROM elf_symbols WHERE undefined = 1 AND type = 'FUNC';
SELECT name FROM elf_dynamic WHERE tag = 'NEEDED';

-- Mach-O imports and slices (fat binaries carry one row set per arch)
SELECT name FROM macho_symbols WHERE undefined = 1;
SELECT slice_idx, arch, filetype FROM macho_files;

-- Entry points and opcode histogram (SPIR-V)
SELECT name, execution_model FROM spirv_entry_points LIMIT 20;
SELECT op_name, count(*) n FROM spirv_instructions GROUP BY op_name ORDER BY n DESC;
```

The `decode` key differs per format: DEX uses the member descriptor
(`methods.descriptor`), JVM the method descriptor, WASM an export name or
`func[N]`, SPIR-V an entry-point name or function id, Python a code-object
qualname, .NET `TypeName.MethodName`.

## Unified cross-format views

Every dataset exposes three views with identical schemas — one query pattern,
any format:

- `v_units(format, id, name, parent, flags)` — classes, entry points, code objects, .NET typedefs (empty for WASM/ELF/Mach-O: no unit concept).
- `v_members(format, id, unit_id, name, kind, size, flags, signature)` — methods, fields, functions, native symbols.
- `v_calls(format, caller, callee, kind)` — resolved reference edges.

```sql
SELECT format, caller, callee FROM v_calls WHERE callee LIKE '%Foo%' LIMIT 50;
SELECT format, name, kind, size FROM v_members ORDER BY size DESC NULLS LAST LIMIT 20;
```

## MCP server

`quarry mcp` speaks newline-delimited JSON-RPC 2.0 over stdio.

Tools: `open_dataset`, `list_datasets`, `close_dataset`, `query`,
`list_tables`, `describe_table`, `decode`. Resources: `quarry://README.md`
and per-format schemas `quarry://schema/<format>.md` (generated from the
loaders' own table definitions, so they never drift).

Agent workflow: `open_dataset` once, discover schema from the resources, then
run many cheap queries. Datasets are reused for identical inputs (path, size,
mtime); one-shot opens answer count-style scans from format headers without
building tables, and repeated queries stay in the millisecond range.

## Agent skill

`skills/quarry/SKILL.md` is a drop-in agent skill (OpenCode / Claude Code
format): when to use Quarry, the MCP workflow, decode-key conventions, and
pitfalls. Copy the `skills/quarry` directory into your agent's skills
directory.

## Formats

| Format | Relational tables | `decode` |
|---|---|---|
| DEX/APK 035–041 (+ AndroidManifest, resources.arsc) | classes, methods, calls, strings, debug line/locals, opcodes, manifest, resources | Smali |
| JVM .class/.jar | constant pool, methods, fields, wordcode refs | javap-style |
| WebAssembly | sections, calls, globals, constants | WAT-style |
| SPIR-V | types, constants, entry points, functions | SPIR-V text |
| CPython .pyc (3.9–3.15) | code objects, wordcode, inline caches | `dis`-style |
| .NET PE/CLI | 43 ECMA-335 tables, IL call edges, signatures, locals, #US strings | CIL |
| ELF 32/64, both endiannesses | symbols, relocations, dynamic tags | metadata only |
| Mach-O fat/thin | per-slice load commands, segments, sections, symbols | metadata only |

Unsupported inputs fail with explicit errors; quarry never silently misparses
a format it does not fully implement.

## Performance

Apple M6 (12 cores), median of 5, quarry and reference alternated within each
round. "Cold" is a one-shot `query --input` answering a representative count;
the reference runs the same file through its dump.
`tools/bench_formats.py` reproduces every row plus cache load time, warm-query
latency and peak RSS; corpus and tool paths come from the environment
(`QUARRY_BENCH_INPUTS`, `QUARRY_BENCH_NEWTONSOFT`, `DEXSQL`, `ANDROID_HOME`).

| Input | quarry cold | Reference tool | Result |
|---|---|---|---|
| WASM ffmpeg.wasm (30 MB, SIMD+atomics) | 3.1 ms | wasm-objdump -h 10.6 ms | 3.4x |
| Vulkan shader benchmark-large.spv (1.2 MB) | 4.3 ms | spirv-dis 37.6 ms | 8.7x |
| Newtonsoft.Json.dll (706 KB) | 9.3 ms | ikdasm 484.5 ms | 52x |
| JVM android.jar (46 MB, 6.4k classes) | 3.3 ms | — (javap has no batch mode) | absolute |
| DEX classes.dex (9.4 MB) | 3.5 ms | dexsql 9.5 ms | 2.7x |
| Telegram.apk (98 MB, 4 DEX, 148k methods) | 4.5 ms | dexsql 26.1 ms | 5.8x |
| ELF libavcodec.so (12 MB, stripped) | 2.9 ms | objdump -t 5.4 ms | 1.9x |
| ELF libc++_shared.so (8.9 MB, NDK, unstripped) | 5.2 ms | objdump -t 8.4 ms | 1.6x |
| Mach-O dyld (4.0 MB fat, 3 slices) | 2.8 ms | otool -l 6.7 ms | 2.4x |
| CPython argparse-314.pyc (100 KB, py3.14) | 15.1 ms | CPython dis 47 ms | 3.1x |

Cold opens are lazy where the format allows: a scan that never reads a cell is
answered from headers alone (DEX `method_ids` counts over a prefix-inflated zip
window; ELF symtab section sizes; Mach-O `LC_SYMTAB.nsyms`; JVM class counts
from the ZIP central directory; WASM function counts from the section
headers), and the first cell access builds the tables once through a memoized
recipe. NTE.app (556 MB UE5 arm64, 2.3M symbols): `count(*)` in 17 ms instead
of 1025 ms.

The persistent cache is where the relational layer pays off. Telegram
`prepare-cache`: 10.4 s into a 2.1 GB, 33-table file (18.1M debug line entries,
opcode hex, locals, manifest, resources) at **180 MB peak RSS** — rows stream
into the file, instructions decode on demand and are never held. Warm
`query-cache` on the same count: 7.6 ms vs dexsql's 193.8 ms.

## Build

```sh
cargo build --release --offline
cargo test --offline
cargo clippy --offline --all-targets -- -D warnings
```

No third-party crates, no network needed. The suite covers every format
against hermetic fixtures, the unified view schemas, and a real stdio MCP
workflow.

## License

MIT — see [LICENSE](LICENSE).
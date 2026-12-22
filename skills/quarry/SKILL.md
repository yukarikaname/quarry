---
name: quarry
description: Query compiled artifacts with SQL — DEX/APK (Android), JVM .class/.jar, WebAssembly .wasm, SPIR-V .spv, CPython .pyc, .NET PE/CLI assemblies, and ELF/Mach-O native binaries (metadata only). Use for binary triage and inventory questions: who calls what, where secrets or endpoints hide, what a shader entry point or pyc constant pool contains, .NET assembly structure, native library symbols/imports/exports. One offline binary via CLI or stdio MCP. Not a decompiler: no source reconstruction, no taint or dataflow analysis.
---

# Quarry

Quarry parses eight binary formats into relational SQLite tables and answers
SQL over them. One binary, zero third-party dependencies, offline. Formats:
Android DEX/APK, JVM, WebAssembly, SPIR-V, CPython, .NET, ELF, Mach-O.

## Interfaces

- **MCP agent**: `quarry mcp` (stdio, newline-delimited JSON-RPC).
  Tools: `open_dataset`, `list_datasets`, `close_dataset`, `query`,
  `list_tables`, `describe_table`, `decode`.
- **CLI / scripts**: `quarry query --input FILE --sql "..." --format json`.

## Workflow

1. Open the dataset: `open_dataset` with one or more local file paths (the
   CLI equivalent is `--input`; repeated queries on one dataset are cheap).
   Opens are lazy where the format allows: a scan that never reads a cell
   (`count(*)` and friends) is answered from headers or the ZIP central
   directory alone in milliseconds, and the first cell access builds the
   tables once through a memoized recipe.
2. Discover the schema: read the MCP resource
   `quarry://schema/<format>.md` (formats: `android`, `jvm`, `wasm`,
   `spirv`, `python`, `dotnet`, `elf`, `macho`), or call `list_tables` /
   `describe_table`.
3. Start with the unified views — identical schema on every dataset, so one
   query pattern works across formats:
   - `v_units(format, id, name, parent, flags)` — classes, entry points,
     code objects, .NET typedefs
   - `v_members(format, id, unit_id, name, kind, size, flags, signature)` —
     methods, fields, functions, code objects, ELF/Mach-O symbols
   - `v_calls(format, caller, callee, kind)` — reference edges
4. Drill into format-native tables for detail: DEX `method_calls`,
   `strings`, `method_strings`, `method_field_accesses`, plus the
   `manifest*` tables for APK triage (identity, permissions, exported
   components, intent filters, `<queries>` visibility); JVM `jvm_*`;
   WASM `wasm_*`; SPIR-V `spirv_*`; Python `python_*`; .NET `dotnet_*`;
   ELF `elf_symbols` / `elf_relocations` / `elf_dynamic` / `elf_sections`;
   Mach-O `macho_symbols` / `macho_sections` / `macho_segments`.
5. `decode` a single method when you need disassembly context.

## Decode keys

| Format | Key |
|---|---|
| DEX | full member descriptor, e.g. `Lcom/example/Foo;->bar(I)V` (column `methods.descriptor`) |
| JVM | full method descriptor |
| WASM | export name, or `func[N]` |
| SPIR-V | entry-point name, or function id |
| Python | code-object qualname |
| .NET | `TypeName.MethodName`, or a unique method name |
| ELF / Mach-O | not supported — metadata only; `decode` errors explicitly |

## Conventions and pitfalls

- Multi-DEX APKs: each `classes*.dex` carries a `file_id`; pass
  `--file-id N` to `decode` to disambiguate.
- Large inputs: `quarry prepare-cache --input X --output cache.sqlite`,
  then `quarry query-cache --cache-file cache.sqlite` for repeated access.
  Datasets are reused automatically for identical inputs (same path, size,
  mtime).
- Unsupported inputs fail with explicit errors; nothing is silently
  misparsed. ELF and Mach-O have no disassembler (metadata only).
  WebAssembly decodes SIMD and atomic load/store/rmw; atomic notify/wait/fence
  are not decoded yet and error explicitly. CPython .pyc covers 3.9 through
  3.15 with per-version wordcode tables (each verified instruction-for-
  instruction against that interpreter's own `dis`); other versions fail
  explicitly on the pyc magic number.
- `.NET` `v_calls` carries IL-level call edges (caller is
  `dotnet_methods.method_idx`); per-method local variable types live in
  `dotnet_locals`; string literals live in `dotnet_user_strings` (the
  `offset` column ties a string to its `ldstr` token, 0x70000000 | offset).
- ELF and Mach-O are metadata only: `v_members` maps their symbols (ELF
  prefers `.symtab`, falling back to `.dynsym` when stripped; Mach-O maps
  defined non-stab symbols), while `v_units` and `v_calls` stay empty —
  relocations and code signatures are not attributed call edges without
  disassembly. ELF imports are `elf_symbols` rows with `undefined = 1`;
  dependencies are `elf_dynamic` rows with `tag = 'NEEDED'`.
- Lazy formats (Android, ELF, Mach-O, JVM, WASM): count-only scans stay in the
  millisecond range off header counts; reading any cell builds the tables
  once. JVM `jvm_classes` counts come from the JAR/ZIP central directory;
  WASM `wasm_functions` counts come from the module section headers.

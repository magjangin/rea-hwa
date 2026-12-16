# REA Specialized Binary & IL2CPP Slicing and Search Tools

This directory contains standalone slicing and disassembling tools designed to optimize reverse engineering workflows for large binaries and Unity IL2CPP games.

## Background & Problem

When analyzing huge Windows PE binaries (such as Unity's `GameAssembly.dll`, often 50MB–100MB+) with REA's Ghidra provider, full-binary auto-analysis often exceeds MCP/agent request timeouts (1–2 minutes) and exhausts system memory.

Additionally, Windows hosts cannot directly run REA Ghidra analysis on Android ELF (`libil2cpp.so`) or iOS/macOS Mach-O (`UnityFramework` / `GameAssembly.dylib`).

## Tools Overview

### 1. `pe_slice.py` (`pe-slice.mjs`)

- **Purpose**: Creates a minimal slice PE (a few hundred KB) containing only the requested function(s), their unwind `.pdata` chains, direct callee stubs, and referenced RIP-relative data pages.
- **Benefits**:
  - Drops analysis time from 10+ minutes (or timeout) to under **1 minute**.
  - Embeds Il2CppDumper `script.json` method and string names into the sliced PE export table, allowing Ghidra pseudocode to display real method and string names.
- **Usage**:
  ```bash
  # Via Node wrapper:
  node tools/pe-slice.mjs --dll GameAssembly.dll --script-json script.json --class TargetClass --out slices/TargetClass.dll
  node tools/pe-slice.mjs --dll GameAssembly.dll --script-json script.json --method "TargetClass::TargetMethod" --out slices/TargetMethod.dll
  node tools/pe-slice.mjs --dll Game.exe --rva 0x1234 --out slices/sub_1234.dll

  # Via Python directly:
  python tools/pe_slice.py --dll GameAssembly.dll ...
  ```

### 2. `il2cpp_asm.py` (`il2cpp-asm.mjs`)

- **Purpose**: Direct instruction-level disassembly with symbol annotation for Unity IL2CPP binaries (ARM64 & x64, ELF / Mach-O / PE).
- **Benefits**:
  - Works on Android `libil2cpp.so` and iOS `UnityFramework` directly on Windows without requiring heavy emulators or platform-specific Ghidra loaders.
  - Automatically annotates `bl`/`call` targets and ADRP+LDR string/type info from Il2CppDumper `dump.cs` and `script.json`.
  - Includes `--check-encryption` to check iOS FairPlay Mach-O `cryptid`.
- **Usage**:
  ```bash
  node tools/il2cpp-asm.mjs --binary libil2cpp.so --dump dump.cs --script-json script.json --class PlayerController --out logs/PlayerController.asm
  node tools/il2cpp-asm.mjs --check-encryption Payload/Game.app/Frameworks/UnityFramework.framework/UnityFramework
  ```

### 3. `il2cpp_scan.py` (`il2cpp-scan.mjs`)

- **Purpose**: Whole-binary searches that answer "what calls this?", "what touches this field?" and "what changed in this update?" for IL2CPP games (ARM64 & x64, ELF / Mach-O / PE), without a disassembler session.
- **Subcommands**:
  - `callers`: every direct `call`/`jmp` (x64) or `bl`/`b` (ARM64) to the given method(s) or RVA(s). Found by a byte scan of the code range; on x64 each hit is confirmed to start on an instruction boundary by disassembling the containing method (mid-instruction matches are dropped and counted).
  - `fields`: instance-field reads, writes, read-modify-writes and address-taking (`[reg + offset]`, stack and RIP bases excluded) in the field's class, `--scan-class` classes, or every method (`--all`). `--field Count` also finds `<Count>k__BackingField`.
  - `diff`: classes and methods (keyed by full signature, so overloads stay apart) added or removed between two `dump.cs` files; with both binaries, method bodies are compared after replacing branch targets and data references by names and dropping padding, so code that only moved is reported as moved, not changed.
- **Usage**:
  ```bash
  node tools/il2cpp-scan.mjs callers --binary GameAssembly.dll --dump dump.cs --script-json script.json --method "ScoreManager::AddScore"
  node tools/il2cpp-scan.mjs fields --binary GameAssembly.dll --dump dump.cs --class ScoreManager --field score
  node tools/il2cpp-scan.mjs diff --old-binary old/GameAssembly.dll --old-dump old/dump.cs \
                                  --new-binary new/GameAssembly.dll --new-dump new/dump.cs --out diff.txt
  ```
- **Limits**:
  - Virtual, interface, delegate and reflection calls resolve at run time and are not found by `callers`.
  - MSVC folds identical functions, so one RVA can belong to hundreds of methods (trivial getters, setters, empty constructors). `callers` warns when a target is such an address; its callers may be calling any of them.
  - `fields` does not track types: another class's field at the same offset shows up too, so treat hits as candidates. Static fields are refused (they are reached through the class's static-field pointer).
  - Without `script.json`, `diff` masks string and TypeInfo references as `?`, so a changed string literal alone is not reported.
- **Measured** on a 94MB x64 `GameAssembly.dll` (Unity 2022.3, ~335k methods): `callers` 3–4 s, `fields` on one or two classes 3 s, `fields --all` 23 s, full `diff` with both `script.json` files 90 s.

### 4. `il2cpp_vtable.py` (`il2cpp-vtable.mjs`)

- **Purpose**: Tracks inheritance trees, interface implementations, override chains, and inherited vtable slots directly from Il2CppDumper's `dump.cs` (no binary or third-party packages required). Complements `il2cpp_scan.py callers` for `virtual` / `interface` / `abstract` calls.
- **Subcommands**:
  - `tree`: ancestor chain, implemented interfaces, and full descendant tree for a type.
  - `impls`: all implementing/derived types for an interface or base class, optionally filtered by `--method` and `--concrete-only` to list real target RVAs.
  - `overrides`: full base-to-subclass override chain (RVA and `Slot`) for a given `Class::Method`.
  - `slots`: resolved vtable slot map for a class in `Slot` order, showing own vs. inherited implementations.
- **Usage**:
  ```bash
  node tools/il2cpp-vtable.mjs tree      --dump dump.cs --type IDamageable
  node tools/il2cpp-vtable.mjs impls     --dump dump.cs --type IDamageable --method TakeDamage --concrete-only
  node tools/il2cpp-vtable.mjs overrides --dump dump.cs --method "Entity::TakeDamage"
  node tools/il2cpp-vtable.mjs slots     --dump dump.cs --type Boss
  ```

### 5. `il2cpp_meta.py` (`il2cpp-meta.mjs`)

- **Purpose**: Fast diagnostics and string/symbol search directly on Unity's `global-metadata.dat` before running Il2CppDumper (Python stdlib only).
- **Subcommands**:
  - `info`: checks magic (`0xFAB11BAF`), metadata version + Unity range hint, section bounds, header/overall Shannon entropy, and probes for single-byte XOR keys or shifted magic offsets when obfuscated.
  - `strings`: regex/literal search or dump of C# string literals (`stringLiteral`).
  - `symbols`: regex/literal search or dump of metadata identifier pool (class, method, namespace, assembly names).
- **Usage**:
  ```bash
  node tools/il2cpp-meta.mjs info    --meta global-metadata.dat
  node tools/il2cpp-meta.mjs strings --meta global-metadata.dat --pattern "https?://|dlc" -i
  node tools/il2cpp-meta.mjs symbols --meta global-metadata.dat --pattern "SteamAPI|DLCVerify"
  ```

### 6. `aob_scan.py` (`aob-scan.mjs`)

- **Purpose**: Automatic wildcard (`??`) AOB pattern generation, fast anchor-based scanning, and cross-version RVA verification for PE / ELF / Mach-O (x64 & ARM64).
- **Subcommands**:
  - `make`: generates a minimal unique-matching IDA-style AOB pattern from `--rva` or `--script-json` + `--method`, auto-masking relative branches and RIP/PC-relative offsets (requires `capstone`).
  - `scan`: scans a binary for an IDA-style AOB pattern and optionally resolves containing IL2CPP method names via `--script-json`.
  - `verify`: generates a unique AOB from `--old-binary` and verifies its new RVA/delta in `--new-binary` in one step.
- **Usage**:
  ```bash
  node tools/aob-scan.mjs make   --binary GameAssembly.dll --script-json script.json --method "ScoreManager::AddScore"
  node tools/aob-scan.mjs scan   --binary GameAssembly.dll --pattern "48 89 5C 24 08 E8 ?? ?? ?? ??"
  node tools/aob-scan.mjs verify --old-binary old/GameAssembly.dll --old-script-json old/script.json --method "ScoreManager::AddScore" --new-binary new/GameAssembly.dll
  ```

### 7. `native_scan.py` (`native-scan.mjs`)

- **Purpose**: Fast pre-slicing scanner for large non-Unity (C++ / Unreal / native) PE, ELF, and Mach-O binaries without `dump.cs` or `script.json` (Python stdlib only). Resolves containing function RVAs via PE `.pdata` so targets can be fed directly into `pe_slice.py --rva`.
- **Subcommands**:
  - `strings-xref`: finds ASCII / UTF-16LE strings in data sections and locates x64 RIP-relative (`lea`/`mov`) or ARM64 `adrp+add` references in code sections.
  - `imports`: parses PE64 Import Table (IAT) and optionally locates all `call`/`jmp [rip+disp32]` callers (`--xrefs`).
  - `rtti`: locates MSVC x64 RTTI (`TypeDescriptor` -> `CompleteObjectLocator` -> `vtable`) and lists virtual method RVAs.
- **Usage**:
  ```bash
  node tools/native-scan.mjs strings-xref --binary Game.exe --pattern "SteamAPI|License" -i
  node tools/native-scan.mjs imports      --binary Game.exe --filter "CreateFile|WinHttp|Steam" -i --xrefs
  node tools/native-scan.mjs rtti         --binary Game.exe --pattern "PlayerController|Inventory" -i
  ```

### 8. `tool_batch.py` (`tool-batch.mjs`)

- **Purpose**: Runs multiple `tools/` Python scripts in parallel while enforcing an agent-specified per-job timeline (default: `120` seconds / 2 minutes). If one job exceeds its timeout, only that child process is killed (`status: "timeout"`, exit code `124`) while the remaining parallel jobs run to completion.
- **Usage**:
  ```bash
  # Parallel inline commands with a 2-minute per-job limit:
  node tools/tool-batch.mjs --timeout 120 --workers 4 \
    --cmd "il2cpp_vtable.py overrides --dump dump.cs --method Entity::TakeDamage" \
    --cmd "il2cpp_meta.py strings --meta global-metadata.dat --pattern dlc -i"

  # Or via JSON plan with individual per-job timeouts:
  node tools/tool-batch.mjs --jobs plan.json --workers 4 --timeout 120 --json
  ```
- **Single-tool timeout**: Any `*.mjs` wrapper also respects `REA_TOOL_TIMEOUT_SEC` (e.g., `REA_TOOL_TIMEOUT_SEC=120`) and exits with code `124` if the child exceeds the limit.

## Agent Routing Guideline

When encountering a PE binary larger than **10MB** or any Unity `GameAssembly.dll`:

1. **NEVER** blindly call `open_binary` on the entire large PE.
2. Identify the target class or method name from `dump.cs` or user query.
3. To find which function matters (callers of a method, writers of a field, what changed after an update), run `tools/il2cpp_scan.py` first.
4. Call `tools/pe_slice.py` to create a lightweight slice DLL for that function/class.
5. Call `open_binary` on the generated slice DLL and inspect with `procedure_pseudo_code`.

## Requirements

- Python 3 (no third-party packages needed for `pe_slice.py` on `--rva` slices).
- `capstone` (`pip install capstone`) is **required** for `il2cpp_asm.py`, `il2cpp_scan.py fields` and `diff` with binaries, and recommended for `pe_slice.py` and `il2cpp_scan.py callers` (without it x64 hits are not boundary-checked)
  (without it `pe_slice.py` only finds E8/E9 call targets and attaches no string/metadata names).
- Node.js only for the `*.mjs` wrappers, which locate Python (`python`, `py -3`, `python3`) and forward stdio and exit codes.

## Outputs and exit codes

- `pe_slice.py` writes `<out>.dll` plus `<out>.dll.names.json` (functions, exported names, string values, unnamed call targets).
- `il2cpp_asm.py` writes the `.asm` file (or stdout); oversized functions are cut at `MAX_FUNC` (0x4000) with a stderr warning and a `; ※ 잘림` marker.
- `il2cpp_scan.py` prints its report (or writes `--out` and prints a summary); progress notes go to stderr. Errors exit `1`.
- `--check-encryption` exits `2` when an iOS Mach-O is FairPlay-encrypted. Any other failure exits `1`; a wrapper child killed by a signal also exits `1`.

## Design notes

- The scripts intentionally duplicate binary-format detection and the `script.json` name loading. Tests run them with `python -I`
  (isolated mode, no script directory on `sys.path`), so each script stays self-contained and relocatable. Change them together.
- `il2cpp_scan.py` reads `dump.cs` itself (class, namespace, field offsets, method signatures and `GenericInstMethod` blocks) because
  `script.json` has no field offsets or signatures. `RVA:` comments that follow an attribute on the same line belong to the attribute's
  generator, not to a method, and are skipped.
- Function ends come from `.pdata` unwind chains (PE) or the next `dump.cs` RVA (all formats); both are estimates, never exact boundaries.
- Both scripts use `mmap` for zero-copy binary reads (touching only headers and requested function/data pages), and `il2cpp_asm.py` streams `dump.cs` line-by-line rather than loading the whole file into memory, keeping RAM and startup latency low even on 100MB+ targets.
- For direct Ghidra sessions on large binaries when you already have a seed file, you can also set `REA_GHIDRA_ANALYSIS_MODE=seed-only` together with `REA_GHIDRA_SEED_FILE` to pass `-noanalysis` and analyze only seeded addresses.

## Tests

```bash
python -I -m unittest discover -s tools -p "test_*.py" -v
```

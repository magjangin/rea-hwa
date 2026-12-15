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

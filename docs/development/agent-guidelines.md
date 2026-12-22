# Detailed Agent Guidelines

This document holds the full engineering, performance, slicing, development, and
review rules referenced from
[AGENTS.md](https://github.com/morluto/rea/blob/main/AGENTS.md).

## Product and Authority

REA is a local-only reverse-engineering tool with shared CLI/MCP workflows.
Distinguish observations, derivations, inferences, and unknowns; preserve
Evidence provenance and session semantics through both adapters. Provider
support and setup live in
[README.md](https://github.com/morluto/rea/blob/main/README.md#choosing-a-deep-analysis-provider)
and its linked guides.

Follow the
[contribution scope](https://github.com/morluto/rea/blob/main/CONTRIBUTING.md#contribution-scope)
and
[fail-closed integration rule](https://github.com/morluto/rea/blob/main/CONTRIBUTING.md#fail-closed-integration),
including the maintainer scope decision required before substantial
implementation of a new provider or of target execution, injection, mutation, or
protection recovery.

Ghidra uses ephemeral databases without modifying executable bytes or
controlling a GUI; Windows Ghidra P0 has no mutation authority. IDA analysis is
read-only; never save or close an attached GUI database.

Configuration changes must be additive and idempotent, with backups. Installers
must not install or upgrade unrelated software, including Homebrew, Node.js,
npm, Java, or Ghidra; Ghidra and IDA are bring-your-own. `rea setup` must show
its planned changes and require approval before writing files or installing
Hopper.

Preserve caller-selected inputs and local evidence, including output, URLs,
paths, digests, and metadata. Redact transport authentication credentials and
explicitly marked sensitive values; do not infer secrecy from names or text
patterns. Do not persist the ambient environment merely because a child inherits
it.

## Architecture and Cleanup

Dependencies flow inward: domain semantics and contracts, provider adapters,
shared application workflows, then CLI/MCP adapters. Keep engine protocols and
provider-specific code out of domain/application layers. Read the relevant
wiring in `src/composition/` when changing composition.

Give each interpretation and resource a clear owner. Consumers must use that
owner's parsed facts rather than reinterpret raw source. Preserve identity,
omission, uncertainty, and source evidence across boundaries. Retain ownership
of resources whose cleanup failed. Reuse `src/process/` supervision and identity
primitives; a PID and executable path alone do not establish ownership after
exit or reuse.

Keep proof of ownership separate from validity, editability, and readiness.
Malformed owned data may still be safely removable. Unresolved identity or
applicability must remain unknown rather than be treated as absent, foreign, or
aligned.

For lifecycle changes, follow
[ownership and completion invariants](tool-design.md#own-the-lifecycle) and
select the applicable [lifecycle regressions](testing.md#lifecycle-regressions).
Include late handshakes, cancellation during final cleanup, mixed child
outcomes, and cleanup retry where those stages exist; active-execution
cancellation alone does not cover finalization.

Before adding complexity for a speculative or vanishingly unlikely race or
security edge case, explain its concrete failure mode, likelihood, and
complexity cost to the user and get their buy-in. Do not silently expand scope
for theoretical robustness.

Whenever you implement, debug, review, or maintain code, check what you touch
for brittleness: duplicated decisions, unclear ownership, and assumptions about
state or lifecycle. Trace affected behavior through its consumers, and fix the
producing representation or ownership rule before adding downstream repairs. When
interpreting formatted input,
[normalize once at the owning boundary using a format-aware parser](tool-design.md#interpret-boundary-facts-once).

Include directly related refactoring in the fix; passing regressions alone
cannot establish that the root cause is gone. After verifying affected
consumers, remove superseded representations, aliases, wrappers, and redundant
tests. Introduce abstractions only when they remove observed complexity. Explain
any remaining cleanup and why it remains.

Check sibling paths for the same failure, verify suspected matches with working
controls, and group findings by root cause. Before resolving a review thread,
explain the root cause, structural fix, validation, and any remaining cleanup.

Parse unknown boundary values and model expected failures with the tagged error
algebra and `Result`. Preserve partial facts and meaningful failure reasons.
Keep identity and lookup values separate from display formatting; preserve source
values and explicit unknowns when normalization loses information. Absolute
paths, file URLs, and HTTP paths have different semantics.

Validate advertised JSON Schemas after SDK conversion against their declared
dialect and actual clients. Bind handlers to named contracts with exact types;
catalog ordering must never select an operation or schema.

### Source comments

Use names, types, checks and tests to explain behavior. Do not add prose
comments, including trailing notes, block comments or descriptive JSDoc. Keep
task history in the PR. Preserve legal notices, generated provenance,
machine-read directives, required JavaScript types and guard markers with their
reasons. Treat comments inside fixtures or caller data as data.

When removing a note, check its claim against the owner and callers. If it
describes a required rule the code misses, demonstrate the gap with a failing
regression and fix the owner. Drop stale claims. Preserve the evidence and flag
unresolved claims for review before deleting them.

Run `npm run lint:comments -- --audit [path]` to locate existing prose in JavaScript, TypeScript, YAML, TOML, Python, Ruby, Go, Solidity, C, C++, Objective-C, C#, Java, Swift, shell scripts, Husky hooks, PowerShell, Windows batch files and CSS. The guard also checks C-style comments in preprocessed assembly (`.S`) and linker scripts (`.ld`). Check plain assembly (`.s`) using the source dialect.

Keep shebangs, version tags on pinned GitHub Actions, Ghidra script category headers, Ruby magic comments, Go build constraints and tool directives such as `# noqa`, `# shellcheck` and `#Requires`. Preserve literal data in strings, heredocs and YAML block scalars.

`npm run lint:comments` checks local changes against HEAD. Pre-commit checks the
index and PR CI compares the tested merge with its first parent. An upstream
merge reports the upstream lines as new against the fork's first parent.

## Performance

Design analysis workflows and agent interfaces for efficiency from the first
implementation. Correctness, useful answers, Evidence provenance, caller
choices, compatibility and safe resource bounds remain required.

Optimize in this order:

1. Agent tokens and context. Return the smallest sufficient answer with
   necessary provenance, coverage and limitations. Use task selection,
   summaries, paging and retained Evidence where supported; honor requested
   detail and keep complete Evidence accessible. Count the whole task,
   including schemas, extra calls and retries.
2. Analysis time. Reuse validated results and shared work. Cache keys must cover
   result-affecting inputs; define invalidation and lifetime. Validate freshness
   before reporting cached live state as current.
3. CPU and memory. Avoid unnecessary work and copies; bound concurrency,
   retained state and serialization growth.

Measure performance only for changes that target it or have a concrete
regression concern. Routine cleanup, including changes to helper calls, imports,
or representations alone, uses correctness checks, not synthetic benchmarks.
When measurement is warranted, measure representative completed tasks and
compare equivalent workflows before and after where available. Report token
usage, elapsed time, CPU time and peak process-family memory. Separate cold and
warm runs, label estimates, and state unmeasured costs. Fewer bytes alone do not
establish fewer tokens or faster analysis.

## Large Target Routing and Slicing Guidelines

Agents encountering large Windows PE binaries (>10MB) or Unity IL2CPP
`GameAssembly.dll` MUST NOT blindly call `open_binary` on the entire binary.
Deep disassembler analysis (such as Windows Ghidra / REA) parses and
disassembles the entire binary, leading to MCP request timeouts and memory
exhaustion.

Required agent routing workflow:

1. **Pre-check Size and Engine**: Check if the target is a PE > 10MB or a Unity
   IL2CPP module (`GameAssembly.dll`, `libil2cpp.so`, `UnityFramework`).
2. **Prioritize Slicing**: Call `tools/pe_slice.py` (or
   `node tools/pe-slice.mjs`) with the desired `--class`, `--method`, or `--rva`
   (and `--script-json` from Il2CppDumper if available) to produce a lightweight
   slice DLL (<1MB). For Android/iOS/Mach-O IL2CPP binaries, use
   `tools/il2cpp_asm.py` (or `node tools/il2cpp-asm.mjs`) to generate annotated
   assembly directly. To decide which function to slice, `tools/il2cpp_scan.py`
   finds callers of a method, reads and writes of a field, or methods changed
   between two game versions across the whole binary.
3. **Open the Slice**: Call `open_binary` targeting the generated slice PE
   (`<name>.dll`), then inspect the target function with `procedure_pseudo_code`
   or `procedure_assembly` using the printed VA.
4. **Alternative — Ghidra Seed-Only Mode**: When running Ghidra directly on a
   large binary with known entry/function addresses, set
   `REA_GHIDRA_ANALYSIS_MODE=seed-only` with `REA_GHIDRA_SEED_FILE` to pass
   `-noanalysis` and skip whole-program auto-analysis. To trim MCP context
   tokens, set `REA_MCP_EXCLUDE_TOOLS` to a comma-separated list of tool names.

## Development

Treat code as the source of truth for implemented behavior and architecture.
Keep specs, implementation plans, task lists, ADRs, and architecture diagrams in
issue or pull request discussions or in local drafts outside Git. Use the
[documentation directory](../README.md) and
[authoring guide](documentation.md) for guides and references.

Use the toolchain pinned in
[`.nvmrc`](https://github.com/morluto/rea/blob/main/.nvmrc) and
`package.json#packageManager`. Cursor Cloud may place an older Node.js first on
`PATH`; its environment setup installs the pinned toolchain under
`/usr/local/bin`, so prefix `PATH="/usr/local/bin:$PATH"` before `node` and
`npm`.

- `npm ci`: install locked dependencies.
- `npm run build:cached`: build the runtime and packaged skill.
- `npm run test:local -- PATH...`: source tests without building.
- `npm run test:focused -- PATH...`: exact tests with their required artifacts.
- `npm run check:fast`: cached typecheck and lint, plus architecture guards.
- `npm run docs:check`: validate generated documentation.

Run the checks relevant to the change; the complete local gate,
`npm run check:pr`, is optional for broad changes or CI diagnosis.
[CONTRIBUTING.md](https://github.com/morluto/rea/blob/main/CONTRIBUTING.md)
covers development, generated-file ownership, and release conventions. When
changing installers or setup recovery, follow
[Checking installers and publisher downloads](testing.md#checking-installers-and-publisher-downloads).

Coordinate expensive checks across agents. If a test unexpectedly consumes
heavy CPU, stop its owned process family and profile a bounded representative
case before retrying. Inspect production work, fixture generation,
subprocesses, and repeated setup; preserve regression coverage when optimizing.
Follow the [test resource guidance](testing.md#developer-commands).

`docs/public/product-catalog.json`, `docs/verification/managed-conformance-*.json`,
and `skills/` are ignored outputs. Edit source contracts and
`.agents/skills/reverse-engineer-anything/`, then regenerate as needed. Never
commit binaries, provider project documents, credentials, `dist/`,
`node_modules/`, or local planning artifacts.

## Tool and Test Changes

For tool design, follow [tool-design.md](tool-design.md): start from the analyst
question, reuse existing contracts, preserve caller choices, and return useful
evidence inline. Admission limits, which refuse or stop work, must follow real
format, protocol, authority, or resource constraints; delivery budgets size
inline output for the consumer, never refuse, and keep the complete result
retrievable. Account for representation expansion before allocation; derive
completeness from examined coverage.

Choose the scope of a new limit from
[analysis settings, limits, and recovery](../reference/limits-and-recovery.md). A
registered runtime setting may have an optional launch seed; per-call and
launch-only controls have their own contracts. Report the effective limit and
recovery for the control that stopped the work. For changes that apply at
runtime, document the setting ID and `update_analysis_settings`.

For user- or agent-facing tool problems, fix the owning behavior, contract, and
actionable result or recovery at the point of use first. Document the result in
product docs when explanation is needed. Add skill guidance only for workflow
judgment or context that the tool cannot reasonably convey; a skill is not the
primary repair for a discoverability or contract defect.

For test changes or provider claims, use [testing.md](testing.md). Select
applicable [boundary regressions](testing.md#boundary-regressions) for parser,
inventory, snapshot, and projection fixes. Prefer real public CLI/MCP workflows,
then production-boundary integration, then producer goldens. Keep module tests
for distinct semantics stronger workflows cannot reliably reproduce. Preserve
malformed-input, cancellation, cleanup, permission, capacity, and
target-identity coverage when pruning. Report unverified coverage explicitly;
simulated providers do not establish real-provider behavior.

Test behavior through structured facts, and assert wording when it is part of
the contract. Follow [test design and pruning](testing.md#test-design-and-pruning)
and use the [supervised command owner](testing.md#verifier-scripts) for commands
launched by a verifier.

## Syncing the fork with upstream

The maintainer's installed `rea-hwa` MCP server runs `scripts/rea.mjs` from the
main checkout, so verify an upstream merge in a separate Git worktree:
`npm ci`, `npm run compile`, then the affected tests. Acceptance tests run
`dist/`, so compile before them.

Before moving `main` to a new package version, obtain the matching Windows
native artifact as described in
[native/windows/README.md](https://github.com/morluto/rea/blob/main/native/windows/README.md),
run `npm run build:cached`, and restart MCP clients.

Fork-specific dependency choices to keep:

- `plist` stays on the upstream version. With 5.1.3,
  `decode-interface-builder` rounded integers beyond 2^53.
- `release-please` is on 17.12.0. Port upstream patch changes into
  `patches/release-please+17.12.0.patch`. An installed copy that still carries
  the previous patch must be reinstalled before `prepare` can apply the new one.

Keep the `schedule` triggers out of `ci.yml` and `website-contributors.yml` when
an upstream merge brings them back. Full qualification expects the upstream
product identity, and GitHub Actions cannot create pull requests in this
repository.

## Issues and Pull Requests

Follow the
[issue reporting guidance](https://github.com/morluto/rea/blob/main/CONTRIBUTING.md#reporting-issues)
and the matching issue form, and the
[pull request ownership and readiness rules](https://github.com/morluto/rea/blob/main/CONTRIBUTING.md#pull-request-ownership-and-readiness).
Use Conventional Commit subjects and PR titles as specified there, and mark
breaking changes with `!` or a `BREAKING CHANGE:` footer. Describe behavior
changes, relevant validation, and real-provider verification scope. Leave human
readiness declarations to the human owner.

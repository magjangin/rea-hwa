# Repository Guidelines

REA (`rea-agents`) is a local-only CLI/MCP reverse-engineering tool. Separate
observations, derivations, inferences, and unknowns; keep Evidence provenance
and session semantics across adapters. Pin toolchain in [.nvmrc](.nvmrc) and
`package.json#packageManager` (Cursor Cloud: `PATH="/usr/local/bin:$PATH"`).

## Always-On Invariants

1. **Authority & Scope**: Follow
   [contribution scope](CONTRIBUTING.md#contribution-scope) and
   [fail-closed integration](CONTRIBUTING.md#fail-closed-integration) (maintainer
   decision before new providers or execution/injection/mutation/protection
   recovery). Ghidra uses ephemeral DBs (no byte edits/GUI control; Windows P0
   is non-mutating); IDA is read-only (never save/close GUI DBs).
2. **Config, Installers & Privacy**: Config edits are additive, idempotent, with
   backups; installers never touch unrelated software (Ghidra/IDA are BYO).
   `rea setup` previews changes and requires approval before writing or
   installing Hopper. Preserve evidence; redact only transport auth and marked
   sensitive values; never persist child ambient env.
3. **Architecture & Ownership**: Dependencies flow inward (`domain` ->
   `providers` -> `application` -> `cli`/`mcp`; check `src/composition/`). One
   owner per resource/fact (`src/process/` for supervision; separate ownership
   from validity/editability/readiness; keep unknowns explicit). Follow
   [lifecycle](docs/development/tool-design.md#own-the-lifecycle) and
   [boundary](docs/development/tool-design.md#interpret-boundary-facts-once)
   rules, `Result` + tagged errors, and validated JSON Schemas.
4. **Large Target Slicing (>10MB PE / IL2CPP)**: Never blindly `open_binary` on
   PE >10MB or IL2CPP (`GameAssembly.dll`, `libil2cpp.so`, `UnityFramework`).
   Slice via `tools/pe_slice.py` (`node tools/pe-slice.mjs`, `<1MB` DLL) or
   `tools/il2cpp_asm.py` (`node tools/il2cpp-asm.mjs` for Android/iOS/Mach-O),
   then `open_binary` the slice and inspect VAs via `procedure_pseudo_code` /
   `procedure_assembly`.
5. **Performance & Checks**: Optimize: (1) tokens/context, (2) analysis time,
   (3) CPU/memory. Coordinate expensive checks; stop owned process families on
   CPU spikes; report unverified real-provider coverage.
6. **Code Truth & Outputs**: Keep specs/plans/ADRs out of Git.
   `docs/public/product-catalog.json`,
   `docs/verification/managed-conformance-*.json`, and `skills/` are ignored
   outputs—edit source contracts and `.agents/skills/reverse-engineer-anything/`,
   then regenerate. Never commit binaries, provider docs, credentials, `dist/`,
   `node_modules/`, or local plans. Add no prose source comments
   ([rule](docs/development/agent-guidelines.md#source-comments)).

## Key Commands

- `npm ci` / `npm run build:cached` — deps / build runtime+skill
- `npm run test:local -- PATH...` / `npm run test:focused -- PATH...`
- `npm run check:fast` / `npm run check:pr` / `npm run docs:check`

## Onboarding & User-Facing Copy

- Keep `npx rea-agents setup` / `npx rea-agents@latest setup` working and self-repairing for stale registrations (changing this requires a maintainer decision).
- Write user-facing onboarding text (README quick starts, setup/update/doctor output) in plain language for non-developers; name the one command to run next and note when they can ask their agent. Keep technical detail in reference docs and JSON fields, and follow [recovery design](docs/development/tool-design.md#design-recovery-around-the-failure) when user decisions are needed.

## Documentation Routing

| Area         | Document                                                        | Covers                                                 |
| ------------ | --------------------------------------------------------------- | ------------------------------------------------------ |
| Guidelines   | [agent-guidelines.md](docs/development/agent-guidelines.md)     | Cleanup, schemas, slicing, PRs                         |
| Providers    | [README.md](README.md#choosing-a-deep-analysis-provider)        | Provider support and setup                             |
| Contributing | [CONTRIBUTING.md](CONTRIBUTING.md#contribution-scope)           | Scope, fail-closed, issues, PRs                        |
| Docs         | [docs/README.md](docs/README.md)                                | Index & [authoring](docs/development/documentation.md) |
| Tool Design  | [tool-design.md](docs/development/tool-design.md)               | Lifecycle, parsing, evidence                           |
| Limits       | [limits-and-recovery.md](docs/reference/limits-and-recovery.md) | Settings & recovery scopes                             |
| Testing      | [testing.md](docs/development/testing.md)                       | Regressions, pruning, verifiers                        |

<!-- BEGIN:turborepo-agent-rules -->

# This is NOT the Turborepo you know

Turborepo configuration, task behavior, and CLI commands can vary between installed versions and may differ from your training data. Resolve the `turbo` package from this file's directory or relevant workspace; in monorepos, it may not be visible from the repository root. For example, run `node -p "require.resolve('turbo/package.json')"` from a workspace that depends on `turbo`.

Read `docs/README.md` inside that installed package first, then read the relevant pages from its `docs/` directory before changing Turborepo configuration or commands. Heed deprecation notices. These bundled docs match the installed package version and are available without network access.

This block is written and re-added by `turbo` before repository-scoped commands when an AI agent is detected. In the Turborepo source repository, its template is defined in `crates/turborepo-cli/src/cli/agent_guidance.rs`. Removing the managed block while updates are enabled means a later qualifying invocation will add it again. Set `"agentGuidance": false` in the root `turbo.json` or `turbo.jsonc` to opt out; this does not remove an existing block. Keep the block committed with your work to avoid an uncommitted change on the next agent invocation.
<!-- END:turborepo-agent-rules -->

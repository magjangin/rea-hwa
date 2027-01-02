# Repository Guidelines

REA (`rea-agents`) is a local-only CLI/MCP reverse-engineering tool. Separate
observations, derivations, inferences, and unknowns; keep Evidence provenance
and session semantics across adapters. Pin toolchain in [.nvmrc](.nvmrc) and
`package.json#packageManager` (Cursor Cloud: `PATH="/usr/local/bin:$PATH"`).

## 현재 상태 · 포크 기준선 (2026-12-25 현행화)

- **버전 / HEAD 기준:** `rea-agents` `v7.1.0` (`package.json#mcpName`: `io.github.magjangin/rea-hwa`), `origin`=`https://github.com/magjangin/rea-hwa.git`, 기준 커밋 `1b0b29091a` (`upstream` `morluto/rea` `56aea0047f` 동기화 포함).
- **MCP 진입점 (stdio 스모크 기준 292개 도구):**
  - 실행: `node scripts/rea.mjs mcp` (내부에서 `dist/cli-runtime/cliBuiltinArguments.js` → `dist/mcp/main.js` 로드; `mcp-stdio` / `mcp-http` / `mcp-doctor` 분기).
  - 서버 식별자: `serverInfo.name = "rea-hwa"`, `version = "7.1.0"`. (`mcp.json` / `server.json`은 업스트림 호환 `rea-agents` 패키지 기준 유지.)
  - 도구 패밀리(20종, `src/contracts/toolFamilyIds.ts`, `REA_MCP_TOOL_FAMILIES`로 선별): `direct`, `enhanced`, `native`, `artifact`, `managed`, `firmware`, `uefi`, `android`, `pcap`, `flutter`, `frida`, `apktool`, `jvm`, `jeb`, `adb`, `browser`, `electron`, `javascript-runtime`, `application`, `session`.
  - 등록·호환: `npx rea-agents setup` / `npx rea-agents@latest setup` 자가 복구 동작 유지.
- **최신 반영 요약 (`cad52ea3ff` 이후 487커밋):**
  - **포크 전용:** FMOD/Wwise 오디오 리더, SWF 추출, CRIWARE `@UTF` float/double 보정, `tools/` 8종 스위트(UTF-8 stdio·창 숨김·타임아웃 검증), `plist 5.1.2` 고정, `ci.yml`·`website-contributors.yml` 스케줄 트리거 중지(`3a7d4c9ad4`, `1b0b29091a`).
  - **업스트림 동기화 (`56aea0047f`):** JVM 상수풀/바이트코드/직접 인터페이스/심볼릭 참조 검사 및 성능 개선, CLI JSON 필드 오류 구분, KTX2 ASTC SFLOAT mip 패딩 보정 등.
- **클라이언트 등록 검증 (2026-12-27):** 매주 화요일 도는 `Native MCP registration`이 실패하던 원인은 검증 스크립트에 업스트림 이름 `rea`가 박혀 있던 것이다. 포크의 등록 이름은 `rea-hwa`다(`PRODUCT_IDENTITY.mcpServerKey`). codex·claude·gemini·opencode 네 스크립트는 이 값을 읽게 고쳤고 GitHub에서 여섯 작업 모두 통과했다. 하이픈이 든 이름이라 OpenCode는 `tools["rea-hwa"].` 표기를 쓴다. 최신 클라이언트로 바로 확인하려면 워크플로를 수동 실행하며 `latest_clients`를 켠다. CI에 없는 나머지 8개(cline, commandcode, copilot, deepseek, grok, native-agent, omp, qwen)에는 아직 `rea`가 박혀 있고 확인하지 못해 그대로 두었다.
- **포크 풀코스 점검·보강 (`rea-hwa-v7.1.1`, 2027-01-02):**
  - `tools/`: `pe_slice.py`(PE 예외 디렉토리/섹션 `page()` 경계 클램핑, `merge()` 무한 루프 방지, `--rva`/`--max-functions` 검증, 서수 65535 가드), `il2cpp_asm.py`(속성 줄 `// RVA:` 건너뛰기, `fo < 0`/명령 크기 경계 검증), `il2cpp_scan.py`(zero-copy `mmap` 분기 스캔, `int(..., 16)`/`fo < 0` 가드), `native_scan.py`(Fat Mach-O/PE Optional Header/IAT 경계, `opcodes_only` OOB 수정, zero-copy `mmap` 스캔, 단일 패스 `memoryview.cast` RTTI/vtable 탐색, 데드 코드 제거), `aob_scan.py`(PE/ELF/Mach-O 헤더 경계, `mm.find` 상한 축소, 인자 검증), `il2cpp_meta.py`(음수 `--limit`/`--min-len` 거부), `tool_batch.py`(불리언 `timeout`·비배열 `args` 거부), `run-python.mjs`(Node `setTimeout` 32비트 오버플로 클램핑·`settled` 가드).
  - `src/`: `unrealPak.ts`(`UNREAL_PAK_MAX_FOOTER_BYTES` `205`→`222`로 v9 암호화 인덱스 플래그 절단 버그 수정), `criwareCpk.ts`(음수 `FileSize`/`ExtractSize`/`FileOffset` 거부), `fmodAudio.ts`(FSB5 샘플 오프셋 종료 계산 `O(N²)`→`O(N)` `Map`), `swfMovie.ts`(미종료 `DoABC` 태그 건너뛰기).
  - **Do-Not-Touch (버전 고정 사유):** `package.json`/`mcp.json`/`server.json`/`src/generatedPackageMetadata.ts`는 업스트림 `rea-agents` `7.1.0` 기준을 유지한다(`PRODUCT_IDENTITY.mcpCommand`가 존재하지 않는 npm 버전을 가리켜 `npx rea-agents setup` 자가 복구가 깨지는 것을 방지). 포크 자체 릴리즈 태그만 `rea-hwa-v7.1.1` 형식으로 구분한다.
  - **소규모 보류 관찰:** `src/config/environment.ts`의 `env.REA_GHIDRA_ANALYSIS_MODE === "seed-only"` 원문 비교는 대소문자/공백 변형(`SEED-ONLY`)을 정규화하지 않으므로, 필요 시 스키마 파싱 결과를 참조하도록 별도 수정 검토 가능.
- **포크 동기화 규칙:** 메인 체크아웃이 실사용 MCP 서버를 직접 구동하므로 업스트림 머지는 별도 Git worktree에서 `npm ci` → `npm run compile` → 영향 테스트 순으로 검증한다. 상세: [agent-guidelines.md#syncing-the-fork-with-upstream](docs/development/agent-guidelines.md#syncing-the-fork-with-upstream).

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
4. **Large Target Slicing (>10MB PE / IL2CPP) & `tools/` 8종 패밀리**: Never blindly `open_binary` on
   PE >10MB or IL2CPP (`GameAssembly.dll`, `libil2cpp.so`, `UnityFramework`).
   Use [tools/README.md](tools/README.md) standalone tools first:
   - `tools/pe_slice.py` (`pe-slice.mjs`) — `<1MB` 조각 PE 생성 후 `open_binary`로 분석.
   - `tools/il2cpp_asm.py` (`il2cpp-asm.mjs`) — Android/iOS/Mach-O/PE IL2CPP 심볼 주석 디스어셈블 및 FairPlay 체크.
   - `tools/il2cpp_scan.py` (`il2cpp-scan.mjs`) — `callers` / `fields` / `diff` 전체 바이너리 스캔.
   - `tools/il2cpp_vtable.py` (`il2cpp-vtable.mjs`) — `dump.cs` 기반 상속/인터페이스/오버라이드/vtable 슬롯 추적.
   - `tools/il2cpp_meta.py` (`il2cpp-meta.mjs`) — `global-metadata.dat` 무결성·난독화·문자열/심볼 사전 탐색.
   - `tools/aob_scan.py` (`aob-scan.mjs`) — 와일드카드 AOB 생성·스캔·버전 간 RVA 검증.
   - `tools/native_scan.py` (`native-scan.mjs`) — 비-Unity C++/Unreal `strings-xref` / `imports` / `rtti` 탐색.
   - `tools/tool_batch.py` (`tool-batch.mjs`) — 병렬 실행 및 작업별 타임아웃 격리(기본 `120`s, 초과 시 `124`; 단일 래퍼 `REA_TOOL_TIMEOUT_SEC`).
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
- `python -I -m unittest discover -s tools -p "test_*.py" -v` — `tools/` 8종 단위 테스트

## Onboarding & User-Facing Copy

- Keep `npx rea-agents setup` / `npx rea-agents@latest setup` working and self-repairing for stale registrations (changing this requires a maintainer decision).
- Write user-facing onboarding text (README quick starts, setup/update/doctor output) in plain language for non-developers; name the one command to run next and note when they can ask their agent. Keep technical detail in reference docs and JSON fields, and follow [recovery design](docs/development/tool-design.md#design-recovery-around-the-failure) when user decisions are needed.

## Documentation Routing

| Area         | Document                                                                                                                  | Covers                                                 |
| ------------ | ------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------ |
| Guidelines   | [agent-guidelines.md](docs/development/agent-guidelines.md)                                                               | Cleanup, schemas, slicing, PRs                         |
| Providers    | [README.md](README.md#choosing-a-deep-analysis-provider)                                                                  | Provider support and setup                             |
| Contributing | [CONTRIBUTING.md](CONTRIBUTING.md#contribution-scope)                                                                     | Scope, fail-closed, issues, PRs                        |
| Docs         | [docs/README.md](docs/README.md)                                                                                          | Index & [authoring](docs/development/documentation.md) |
| Tool Design  | [tool-design.md](docs/development/tool-design.md)                                                                         | Lifecycle, parsing, evidence                           |
| Limits       | [limits-and-recovery.md](docs/reference/limits-and-recovery.md)                                                           | Settings & recovery scopes                             |
| Testing      | [testing.md](docs/development/testing.md)                                                                                 | Regressions, pruning, verifiers                        |
| Tools (8종)  | [tools/README.md](tools/README.md)                                                                                        | 대용량 PE/IL2CPP 슬라이싱·스캔·배치 타임아웃           |
| Fork Sync    | [agent-guidelines.md#syncing-the-fork-with-upstream](docs/development/agent-guidelines.md#syncing-the-fork-with-upstream) | 업스트림 머지·worktree 검증·의존성 고정·스케줄 CI 중지 |

<!-- BEGIN:turborepo-agent-rules -->

# This is NOT the Turborepo you know

Turborepo configuration, task behavior, and CLI commands can vary between installed versions and may differ from your training data. Resolve the `turbo` package from this file's directory or relevant workspace; in monorepos, it may not be visible from the repository root. For example, run `node -p "require.resolve('turbo/package.json')"` from a workspace that depends on `turbo`.

Read `docs/README.md` inside that installed package first, then read the relevant pages from its `docs/` directory before changing Turborepo configuration or commands. Heed deprecation notices. These bundled docs match the installed package version and are available without network access.

This block is written and re-added by `turbo` before repository-scoped commands when an AI agent is detected. In the Turborepo source repository, its template is defined in `crates/turborepo-cli/src/cli/agent_guidance.rs`. Removing the managed block while updates are enabled means a later qualifying invocation will add it again. Set `"agentGuidance": false` in the root `turbo.json` or `turbo.jsonc` to opt out; this does not remove an existing block. Keep the block committed with your work to avoid an uncommitted change on the next agent invocation.
<!-- END:turborepo-agent-rules -->

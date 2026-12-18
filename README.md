# rea-hwa

> [!IMPORTANT]
> **이 저장소는 원작 저장소가 아닙니다.**
> 원작은 [morluto/rea](https://github.com/morluto/rea)(MIT, 공식 사이트 [rea.tools](https://rea.tools/), npm 패키지 [`rea-agents`](https://www.npmjs.com/package/rea-agents))이고,
> 이 저장소는 원작을 바탕으로 게임 리버싱과 대용량 바이너리 분석용 도구를 얹은 **비공식 포크**입니다.
> 원작자와 관계가 없으며, 원작자의 검토나 지원을 받지 않습니다.
> 버그 제보, 기능 요청, 공식 릴리스처럼 원작에 관한 일은 [원작 저장소](https://github.com/morluto/rea)를 이용해 주세요.
>
> **This is not the original repository.** It is an unofficial, independent fork of
> [morluto/rea](https://github.com/morluto/rea) maintained by [@magjangin](https://github.com/magjangin).
> It is not affiliated with or endorsed by the upstream authors. Please report upstream issues there.

## 원작과 다른 점

- **PE 슬라이싱 도구를 추가했습니다:** `tools/pe_slice.py`, `tools/pe-slice.mjs`. Unity `GameAssembly.dll`처럼 10MB가 넘는 PE에서 필요한 함수만 담은 1MB 미만 슬라이스 DLL을 만들어, Ghidra 분석 타임아웃과 메모리 부족을 피합니다.
- **IL2CPP 어셈블리 도구를 추가했습니다:** `tools/il2cpp_asm.py`, `tools/il2cpp-asm.mjs`. Android `libil2cpp.so`, iOS `UnityFramework` 같은 ARM64/x64 바이너리를 `dump.cs`, `script.json` 주석이 달린 어셈블리로 바로 뽑습니다.
- **IL2CPP 코드 검색 도구를 추가했습니다:** `tools/il2cpp_scan.py`, `tools/il2cpp-scan.mjs`. Ghidra 없이 게임 코드 전체에서 메서드를 부르는 곳(`callers`), 필드를 읽고 쓰는 곳(`fields`), 두 게임 버전 사이에 바뀐 메서드(`diff`)를 찾습니다.
- **추가 분석·배치 도구를 포함했습니다:** `il2cpp_vtable`(상속·오버라이드·vtable 슬롯), `il2cpp_meta`(`global-metadata.dat` 진단·문자열·심볼 검색), `aob_scan`(x64/ARM64 AOB 생성·스캔·버전 간 검증), `native_scan`(비-Unity 문자열 Xref·IAT·RTTI/vtable), `tool_batch`(도구 병렬 실행 및 작업별 타임아웃).
- **게임 아카이브·오디오/비디오·SWF 리더를 추가했습니다:** CriWare(`CPK`, `ACB`, `AWB`, `USM`), FMOD(`FSB5`, Studio bank), Wwise(`wem`, `bnk`, `pck`), SWF 리소스(ActionScript 2/3, 사운드, 이미지) 추출을 지원합니다.
- **에이전트 라우팅 지침을 `AGENTS.md`에 넣었습니다:** 큰 PE나 `GameAssembly.dll`은 `open_binary` 전에 슬라이싱부터 하도록 안내합니다.
- **Ghidra 시드 전용 임포트 모드(`REA_GHIDRA_ANALYSIS_MODE=seed-only`):** `REA_GHIDRA_SEED_FILE`과 함께 설정하면 전체 자동 분석(`-noanalysis`)을 건너뛰고 지정한 시드 주소만 빠르게 분석합니다.
- **MCP 도구 개별 제외(`REA_MCP_EXCLUDE_TOOLS`):** 쉼표로 구분한 도구 이름을 지정해 에이전트 컨텍스트 토큰을 절약할 수 있습니다.
- **Windows 자식 프로세스 창 숨김(`windowsHide: true`):** Windows에서 Python 도구 및 하위 프로세스 실행 시 콘솔 창 깜빡임을 방지합니다.
- **이름과 식별자가 원작과 다릅니다:** 패키지/MCP 서버 키는 `rea-hwa`입니다. `npx rea-agents ...`는 원작 패키지를 설치하므로 이 포크가 아닙니다.
- 그 외 분석 엔진과 MCP 도구는 원작 그대로입니다. 원작 업데이트를 자동으로 따라가지 않습니다.

슬라이싱 도구 사용법은 아래 [rea-hwa 개선 사항](#-specialized-enhancements-in-rea-hwa)과 [tools/README.md](tools/README.md)에 있습니다.

## 라이선스와 출처

원작과 같은 MIT 라이선스입니다. [LICENSE](LICENSE)의 원작 저작권 표시를 그대로 유지합니다. 아래 내용 중 슬라이싱 도구를 제외한 나머지는 원작 [morluto/rea](https://github.com/morluto/rea)의 문서입니다.

---

# 아래는 원작 REA 문서입니다 (Upstream README)

<div align="center">

<img src="docs/assets/rea-logo.png" alt="REA: Reverse Engineer Anything logo" width="200">

# REA: Reverse Engineer Anything (Fork: rea-hwa)

### Enhanced with Unity IL2CPP & Large Target PE Slicing Tools.

**See a feature you like. Understand how it works, down to the binary level.**

Ask your coding agent about an app, a game or a website. REA lets it look inside,<br />
explain how a feature works, show the evidence, and build a version for your project.

[![GitHub stars](https://img.shields.io/github/stars/morluto/rea?style=flat-square&logo=github)](https://github.com/morluto/rea/stargazers)
[![Monthly npm downloads](https://img.shields.io/npm/dm/rea-agents?style=flat-square&label=npm%20downloads)](https://www.npmjs.com/package/rea-agents)
[![MIT license](https://img.shields.io/badge/license-MIT-f4c430?style=flat-square)](LICENSE)
[![skills.sh](https://skills.sh/b/morluto/rea?style=flat-square)](https://skills.sh/morluto/rea/reverse-engineer-anything)

<sub>**English** · [简体中文](docs/readme/README_zh.md) · [繁體中文](docs/readme/README_zh-TW.md) · [日本語](docs/readme/README_ja.md) · [한국어](docs/readme/README_ko.md) · [Türkçe](docs/readme/README_tr.md) · [Русский](docs/readme/README_ru.md) · [Tiếng Việt](docs/readme/README_vi.md) · [ไทย](docs/readme/README_th.md) · [Deutsch](docs/readme/README_de.md) · [Español](docs/readme/README_es.md) · [Français](docs/readme/README_fr.md) · [Українська](docs/readme/README_uk.md) · [Polski](docs/readme/README_pl.md) · [Português (Brasil)](docs/readme/README_pt-BR.md) · [العربية](docs/readme/README_ar.md) · [فارسی](docs/readme/README_fa.md) · [Bahasa Indonesia](docs/readme/README_id.md) · [Italiano](docs/readme/README_it.md) · [Ελληνικά](docs/readme/README_el.md) · [മലയാളം](docs/readme/README_ml.md) · [Roman Urdu](docs/readme/README_ur-Latn.md) · [Română](docs/readme/README_ro.md) · [Български](docs/readme/README_bg.md) · [हिन्दी](docs/readme/README_hi.md) · [Nederlands](docs/readme/README_nl.md) · [বাংলা](docs/readme/README_bn.md)</sub>

<a href="https://rea.tools/get-started/"><img alt="Get started" src="https://img.shields.io/badge/Get%20started-4493F8?style=for-the-badge" height="40"></a> <a href="https://discord.gg/GkcryMnJDM"><img alt="Join us on Discord" src="https://img.shields.io/badge/Join%20us%20on%20Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white" height="40"></a> <a href="https://x.com/intent/follow?screen_name=reatools"><img alt="Follow REA on X" src="https://img.shields.io/badge/Follow%20us%20on%20X-000000?style=for-the-badge&logo=x&logoColor=white" height="40"></a>

[Get started](#get-started) · [⚡ rea-hwa Enhancements](#-specialized-enhancements-in-rea-hwa) · [Showcases](#showcases) · [How REA works](#how-rea-works) · [What you can analyze](#what-you-can-analyze) · [Questions](#questions) · [Documentation](#documentation)

<code>npx rea-agents setup</code> <sub>(upstream package — installs the original REA, not this fork)</sub>

<br />

<img src="docs/assets/readme/hero.jpg" alt="Your coding agent asks REA what /usr/bin/true does. REA opens it in Hopper, finds the entry point at 0x100000368, and shows the two instructions: mov w0, #0x0 and ret. The program reports success and exits." width="1000" />

<sub>REA opening a real program in Hopper for an agent. The answer comes with the instructions behind it.</sub>

</div>

## What REA does

See a feature in an app that you want in your own product? Ask your agent to
investigate it with REA. It can inspect the app without its source code,
explain how the feature works, show the evidence, and build a version for your
project.

REA connects your agent to tools for inspecting native binaries, JavaScript and
Electron apps, .NET assemblies, and websites. You can also use the same tools
from your terminal. Analysis runs on your computer, and results include the
evidence and limitations behind each conclusion.

## Get started

**[Follow the setup guide at rea.tools](https://rea.tools/get-started/)**. It
walks through each step for your computer and agent, and gives you a prompt
you can paste so your agent sets REA up for you.

---

## ⚡ Specialized Enhancements in `rea-hwa`

`rea-hwa` introduces specialized tooling and routing instructions to overcome disassembly bottlenecks when analyzing large Windows PE targets and Unity IL2CPP games:

### 1. Fast PE Slicing (`tools/pe_slice.py` / `tools/pe-slice.mjs`)

When running REA against massive Windows PE binaries (such as Unity's `GameAssembly.dll`, often 50MB–100MB+), full-binary Ghidra analysis can easily exceed MCP timeouts and exhaust RAM.

- **Minimal Slice Generation**: Extracts a lightweight slice PE (<1MB) with only the requested target functions, unwind `.pdata` chains, direct callee stubs, and RIP-relative data pages.
- **Il2CppDumper Integration**: Automatically embeds method and string names from Il2CppDumper `script.json` into the slice's export table, rendering readable symbols in Ghidra decompilation.
- **Usage**:
  ```bash
  node tools/pe-slice.mjs --dll GameAssembly.dll --script-json script.json --class TargetClass --out slices/TargetClass.dll
  node tools/pe-slice.mjs --dll GameAssembly.dll --script-json script.json --method "TargetClass::TargetMethod" --out slices/TargetMethod.dll
  ```

### 2. Cross-Platform IL2CPP Disassembly (`tools/il2cpp_asm.py` / `tools/il2cpp-asm.mjs`)

- **Direct Instruction Annotation**: Disassembles ARM64 / x64 IL2CPP binaries (ELF, Mach-O, PE) directly without requiring full disassembler sessions.
- **Mobile Support on Windows**: Inspect Android `libil2cpp.so` or iOS `UnityFramework` directly on Windows with annotated calls and strings from `dump.cs` and `script.json`.
- **FairPlay Check**: Includes `--check-encryption` to check iOS Mach-O `cryptid`.
- **Usage**:
  ```bash
  node tools/il2cpp-asm.mjs --binary libil2cpp.so --dump dump.cs --script-json script.json --class PlayerController --out logs/PlayerController.asm
  node tools/il2cpp-asm.mjs --check-encryption Payload/Game.app/Frameworks/UnityFramework.framework/UnityFramework
  ```

### 3. Whole-Game IL2CPP Search (`tools/il2cpp_scan.py` / `tools/il2cpp-scan.mjs`)

Answers three questions across the whole binary without a disassembler session, using only Il2CppDumper's `dump.cs` (`script.json` optional):

- **`callers`**: every direct `call`/`jmp` (x64) or `bl`/`b` (ARM64) to a method. x64 hits are confirmed to start on an instruction boundary. Methods that share one address after identical-code folding are reported, since a call there may target any of them.
- **`fields`**: reads, writes and read-modify-writes of an instance field (`[reg + offset]`) in the field's class, extra classes, or the whole game (`--all`). Auto-properties can be named by their property name.
- **`diff`**: methods and classes added or removed between two versions and, with both binaries, methods whose code changed. Branch targets and data references are compared by name, so code that only moved is not reported as changed.
- **Usage**:
  ```bash
  node tools/il2cpp-scan.mjs callers --binary GameAssembly.dll --dump dump.cs --script-json script.json --method "ScoreManager::AddScore"
  node tools/il2cpp-scan.mjs fields --binary GameAssembly.dll --dump dump.cs --class ScoreManager --field score
  node tools/il2cpp-scan.mjs diff --old-binary old/GameAssembly.dll --old-dump old/dump.cs --new-binary new/GameAssembly.dll --new-dump new/dump.cs --out diff.txt
  ```

### 4. Built-in Agent Routing Guidelines

`AGENTS.md` and `SKILL.md` are pre-configured to guide AI assistants: for PE binaries >10MB or `GameAssembly.dll`, agents automatically slice target functions first, ensuring responsive analysis without context freezes. See [tools/README.md](tools/README.md) for full documentation.

### 5. Ghidra Seed-Only Mode & Context Optimization

- **Seed-Only Import (`REA_GHIDRA_ANALYSIS_MODE=seed-only`)**: When paired with `REA_GHIDRA_SEED_FILE`, Ghidra skips whole-program auto-analysis (`-noanalysis`) and disassembles only seeded addresses and loader symbols. Mutually exclusive with `REA_GHIDRA_DISABLED_ANALYZERS`, `REA_GHIDRA_CHECKPOINT_DIR`, and `REA_GHIDRA_PROJECT_PATH`.
- **Per-Tool MCP Exclusion (`REA_MCP_EXCLUDE_TOOLS`)**: Comma-separated tool names to omit from MCP tool advertisement and instructions, reducing agent context token usage.
- **Windows Console Suppression**: Child process spawns set `windowsHide: true` / `CREATE_NO_WINDOW` to avoid console window flashes on Windows.

### 6. Additional CLI Tools & Game Format Readers

- **Standalone Analysis & Batch Tools (`tools/`)**:
  - `il2cpp_vtable.py` (`il2cpp-vtable.mjs`): Inheritance trees, interface implementations, override chains, and inherited vtable slots from `dump.cs`.
  - `il2cpp_meta.py` (`il2cpp-meta.mjs`): `global-metadata.dat` header/entropy/obfuscation probe, string literal and symbol search.
  - `aob_scan.py` (`aob-scan.mjs`): Wildcarded AOB pattern generation, scanning, and cross-version verification (PE/ELF/Mach-O, x64/ARM64).
  - `native_scan.py` (`native-scan.mjs`): Non-Unity native binary string xrefs, PE Import Table/IAT call sites, and MSVC x64 RTTI/vtable recovery.
  - `tool_batch.py` (`tool-batch.mjs`): Parallel runner for the `tools/` Python scripts with per-job timeouts.
- **Game Container, Audio & SWF Readers**:
  - CriWare (`CPK`, `ACB`, `AWB`, `USM`), FMOD (`FSB5`, Studio bank), Wwise (`wem`, `bnk`, `pck`), and SWF ActionScript/sound/image extraction.

---

Never used an AI agent? Start with the
[beginner's guide](https://rea.tools/guides/new-to-ai-agents/). New to the
term? Read [what reverse engineering is](https://rea.tools/guides/what-is-reverse-engineering/).

With [Node.js](https://rea.tools/get-started/#install-node) installed, run this
from a trusted folder outside the project you plan to analyze:

```bash
npx rea-agents setup
```

Choose your agent, approve the setup plan, then restart your agent. Setup
backs up your existing configuration first. Native analysis can use Hopper,
Ghidra, IDA or Kuna if you have one; setup can install Hopper for you after
asking. Then try [your first investigation](https://rea.tools/first-investigation/).

To update later, run `npx rea-agents@latest setup` again, or ask your agent to
update REA. Get REA only from this repository, [rea.tools](https://rea.tools/)
or the [rea-agents npm package](https://www.npmjs.com/package/rea-agents).

Setup works with the [supported agents](docs/getting-started/installation.md#supported-agents);
other agents that support local MCP servers can use
[manual registration](docs/getting-started/installation.md#mcp-registry). The
[installation guide](docs/getting-started/installation.md) also covers updates
and troubleshooting.

## Showcases

Each example starts with one question to an agent. Read the case study to see
the evidence REA returned and how the result was checked.

### Dinosaur game: change how fast it runs

<a href="https://rea.tools/examples/dino-lab/"><img src="docs/assets/readme/dino.jpg" alt="The rebuilt dinosaur game mid-jump with a speed slider, next to the agent's answer: the speed starts at 6 and grows by 0.001 each update while it is below 13." width="800" /></a>

Find the rule that makes the game speed up, then rebuild it with a speed slider.
[Play the rebuilt game](https://rea.tools/examples/dino-lab/)

### Notion: follow a copy from the page to the clipboard

<a href="https://rea.tools/showcase/notion/"><img src="docs/assets/readme/notion.jpg" alt="The path of Notion's copy action, from the page through the preload and main process to Electron's clipboard, joined by the notion:clipboard:write channel." width="800" /></a>

Trace how Notion's desktop app copies text and HTML, step by step, with the
code at each step. [Read the case study](https://rea.tools/showcase/notion/)

### Aegis: rebuild an Android app's login codes

<a href="https://rea.tools/showcase/aegis/"><img src="docs/assets/readme/aegis.jpg" alt="A demo that turns a clock time into a 30-second block and a six-digit code, next to the agent's answer: the app mixes the block number with the account key." width="800" /></a>

Find how the Aegis authenticator makes its six-digit login codes, then rebuild
the calculation with a clock you can move. [Read the case study](https://rea.tools/showcase/aegis/)

### DX-Ball: recover a game's sound panning

<a href="https://rea.tools/showcase/dx-ball/"><img src="docs/assets/readme/dx-ball.jpg" alt="The DX-Ball sound-pan calculation, from the function at 0x00406400 to maintained C code checked against 3,205 original cases." width="800" /></a>

Recover how a brick's position sets where you hear the hit, and check the
rebuilt C against the original in 3,205 cases.
[Read the case study](https://rea.tools/showcase/dx-ball/) ·
[Reconstruction repository](https://github.com/N0zoM1z0/dx-ball)

### CTF: solve a flag checker

<a href="https://rea.tools/showcase/ctf/"><img src="docs/assets/readme/ctf.jpg" alt="One of the flag checker's masks selecting a single position, next to the agent's answer: 26 masks give 26 equations, and solving them gives the flag." width="800" /></a>

Find the checks in DownUnderCTF's masked squares challenge, turn them into
equations, and confirm the flag with the original program.
[Read the case study](https://rea.tools/showcase/ctf/)

### TH04: recover a DOS game's bullet rings

<a href="https://rea.tools/showcase/th04/"><img src="docs/assets/readme/th04.jpg" alt="Two 16-bullet rings, one fixed and one aimed at the player, spaced 16 angle units apart." width="800" /></a>

Find how the PC-98 game spaces a ring of bullets and aims it at the player.
[Read the case study](https://rea.tools/showcase/th04/) ·
[Reconstruction repository](https://github.com/N0zoM1z0/th04)

[See all case studies](https://rea.tools/showcase/)

Used REA on something interesting? Share it in an
[issue](https://github.com/morluto/rea/issues) or a
[pull request](https://github.com/morluto/rea/pulls) with the target, your
question, and what you found.

## How REA works

1. **You ask** your agent about an app, a game or a website on your computer.
2. **REA looks inside** it for your agent, using tools such as Hopper, Ghidra
   or IDA, and finds the code behind the feature.
3. **Your agent reads the evidence**: the code, where it is used, and what is
   still unknown. It can ask REA follow-up questions.
4. **Your agent uses what it learned** to explain the feature, or to build and
   test a version for your project.

Agents connect to REA through MCP, and the command-line tool runs the same steps.

<a id="current-status"></a>

## What you can analyze

REA covers native binaries, JavaScript and Electron apps, websites, .NET
assemblies, Android apps, firmware, and recorded runtime and network activity.
See [supported targets and requirements](docs/reference/supported-targets.md)
and the [guides](https://rea.tools/guides/).

<a id="choosing-a-deep-analysis-provider"></a>

For native decompilation, choose a provider that supports your target format
and host OS. See [choosing a deep analysis provider](docs/reference/supported-targets.md#choosing-a-deep-analysis-provider).
Already use Ghidra or IDA? See [use Ghidra or IDA with an AI agent](https://rea.tools/guides/ghidra-ida-ai-agent/).

## Also in the box

- **A command-line tool.** Run the same analysis from your terminal, for
  example `npx -y rea-agents@latest analyze-javascript-application /path/to/app --json`.
  See the [CLI and Evidence guide](docs/getting-started/cli.md).
- **Practice environments for agents.** Build a local copy of a recorded web
  session or a Linux desktop app so an agent can practice a task and check its
  result. See [Build an RL environment](https://rea.tools/guides/rl-environments/).

## Questions

Wondering whether you need Hopper, whether your app gets uploaded, or what to
do when something breaks? The [FAQ](https://rea.tools/faq/) has answers, and
you're always welcome to ask on [Discord](https://discord.gg/GkcryMnJDM).

## Documentation

Start with the website's [worked guides](https://rea.tools/guides/).
For exact options, prerequisites and result contracts:

- [Installation and setup](docs/getting-started/installation.md): agent registration, provider configuration, updates and uninstall.
- [Readiness and troubleshooting](docs/getting-started/installation.md#check-readiness-for-your-task): diagnose one agent or analysis engine.
- [CLI and Evidence](docs/getting-started/cli.md): commands, provider selection, snapshots, import/export and exit statuses.
- [MCP contracts](docs/reference/mcp-contracts.md) and [agent prompts](docs/getting-started/mcp-prompts.md): tool results, sessions and guided investigations.
- [Tool catalog](docs/reference/mcp-contracts.md#generated-catalog): generated inventory of tools, providers and CLI commands.

Report vulnerabilities through [SECURITY.md](SECURITY.md).

## Community

- **[Discord](https://discord.gg/GkcryMnJDM)**: ask questions and share what you're investigating.
- **[X (@reatools)](https://x.com/reatools)**: releases and new showcases.
- **[GitHub issues](https://github.com/morluto/rea/issues)**: report a bug or ask for a feature or file format.

## Contributing

We'd love your help with REA! [Open an issue](https://github.com/morluto/rea/issues) to
report a bug or suggest a feature, or [send a pull request](https://github.com/morluto/rea/pulls)
to improve the code or docs. See [CONTRIBUTING.md](CONTRIBUTING.md) for
development setup and checks, and the [testing guide](docs/development/testing.md)
for verification lanes.

Thanks to everyone using REA, reporting bugs, testing builds, and contributing fixes.

<a href="https://rea.tools/contributors/">
  <img src="website/public/contributors/avatars.png" alt="REA contributors" />
</a>

<a href="https://www.star-history.com/?repos=morluto%2Frea&amp;type=date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=morluto/rea&amp;type=date&amp;theme=dark&amp;legend=top-left" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=morluto/rea&amp;type=date" />
    <img alt="REA GitHub star history" src="https://api.star-history.com/chart?repos=morluto/rea&amp;type=date" />
  </picture>
</a>

## Disclaimer

See [DISCLAIMER.md](DISCLAIMER.md) for responsible-use guidance.

The project's position on illegal or unauthorized use covers all REA versions,
distribution channels, and platforms; each copy retains its applicable licenses.

REA is for lawful research, education, interoperability, software preservation,
and analysis of software you own or are authorized to examine.

## License

[MIT](LICENSE)

REA-authored code is licensed under MIT. Third-party material retains its own
licenses and copyright notices; see
[Third-party notices](THIRD_PARTY_NOTICES.md) for the dependency inventory,
preserved license texts, and external-tool terms.

**You must legally obtain and be authorized to use commercial tools**, including
IDA Pro / Hex-Rays decompilers, Hopper, and JEB, under their applicable
licenses. REA grants no tool license, key, or activation entitlement. Trials and
demos remain subject to vendor terms, including user, feature, automation, and
output sharing restrictions. Cracked copies, stolen keys, unauthorized key
sharing, and bypassing license restrictions are not authorized. This guidance
does not amend MIT or third-party licenses.

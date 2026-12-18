<div align="center">

<img src="../assets/rea-logo.png" alt="REA: 무엇이든 리버스 엔지니어링 로고" width="200">

# REA: 무엇이든 리버스 엔지니어링 (포크: rea-hwa)

### Unity IL2CPP 및 대용량 타겟 PE 슬라이싱 도구 확장.

**마음에 드는 기능을 발견했다면, 바이너리 수준까지 작동 원리를 이해하세요.**

코딩 에이전트에게 앱, 게임, 웹사이트에 대해 물어보세요. REA를 쓰면 에이전트가 그 안을 들여다보고,<br />
기능의 작동 원리를 설명하고, 근거를 보여 주고, 내 프로젝트에 맞는 버전을 만들 수 있습니다.

[![GitHub 스타](https://img.shields.io/github/stars/morluto/rea?style=flat-square&logo=github)](https://github.com/morluto/rea/stargazers)
[![월간 npm 다운로드](https://img.shields.io/npm/dm/rea-agents?style=flat-square&label=npm%20downloads)](https://www.npmjs.com/package/rea-agents)
[![MIT 라이선스](https://img.shields.io/badge/license-MIT-f4c430?style=flat-square)](../../LICENSE)
[![skills.sh](https://skills.sh/b/morluto/rea?style=flat-square)](https://skills.sh/morluto/rea/reverse-engineer-anything)

<sub>[English](../../README.md) · [简体中文](README_zh.md) · [繁體中文](README_zh-TW.md) · [日本語](README_ja.md) · **한국어** · [Türkçe](README_tr.md) · [Русский](README_ru.md) · [Tiếng Việt](README_vi.md) · [ไทย](README_th.md) · [Deutsch](README_de.md) · [Español](README_es.md) · [Français](README_fr.md) · [Українська](README_uk.md) · [Polski](README_pl.md) · [Português (Brasil)](README_pt-BR.md) · [العربية](README_ar.md) · [فارسی](README_fa.md) · [Bahasa Indonesia](README_id.md) · [Italiano](README_it.md) · [Ελληνικά](README_el.md) · [മലയാളം](README_ml.md) · [Roman Urdu](README_ur-Latn.md) · [Română](README_ro.md) · [Български](README_bg.md) · [हिन्दी](README_hi.md) · [Nederlands](README_nl.md) · [বাংলা](README_bn.md)</sub>

<a href="https://rea.tools/ko/get-started/"><img alt="시작하기" src="https://img.shields.io/badge/Get%20started-4493F8?style=for-the-badge" height="40"></a> <a href="https://discord.gg/GkcryMnJDM"><img alt="Discord에서 함께해요" src="https://img.shields.io/badge/Join%20us%20on%20Discord-5865F2?style=for-the-badge&logo=discord&logoColor=white" height="40"></a> <a href="https://x.com/intent/follow?screen_name=reatools"><img alt="X에서 REA 팔로우하기" src="https://img.shields.io/badge/Follow%20us%20on%20X-000000?style=for-the-badge&logo=x&logoColor=white" height="40"></a>

[시작하기](#시작하기) · [⚡ rea-hwa 특화 확장 기능](#-rea-hwa-특화-확장-기능) · [사례](#사례) · [REA의 작동 방식](#rea의-작동-방식) · [분석할 수 있는 대상](#분석할-수-있는-대상) · [RL 환경 만들기](#build-rl-environments) · [자주 묻는 질문](#자주-묻는-질문) · [문서](#문서)

<code>npx rea-agents setup</code> <sub>(원작 패키지 — 이 포크가 아닙니다)</sub>

</div>

> [!NOTE]
> **포크 안내 (`magjangin/rea-hwa`)**:
> 본 저장소는 공식 업스트림 프로젝트인 [morluto/rea](https://github.com/morluto/rea)의 기능 특화 포크(Fork)이며, [@magjangin](https://github.com/magjangin)이 관리합니다.
> 오리지널 REA의 모든 핵심 저작권 및 라이선스는 MIT 라이선스에 따라 업스트림 [morluto/rea](https://github.com/morluto/rea) 저작자 및 기여자들에게 있습니다.
>
> **`rea-hwa`에서 추가/개선된 핵심 기능:**
>
> 1. **대용량 PE 및 Unity IL2CPP 슬라이싱 도구 (`tools/pe_slice.py`, `tools/il2cpp_asm.py`)**: Unity 게임의 `GameAssembly.dll`(50MB~100MB+ 이상) 또는 모바일 모듈(`libil2cpp.so`, `UnityFramework`) 분석 시 발생하는 Ghidra 메모리 고갈 및 MCP 요청 타임아웃 문제를 해결하기 위해, 필요한 함수와 심볼만 초경량 슬라이스 DLL(<1MB)로 추출하여 1분 이내에 정밀 디컴파일/역어셈블을 수행합니다.
> 2. **IL2CPP 코드 검색 도구 (`tools/il2cpp_scan.py`)**: Ghidra 없이 게임 코드 전체에서 메서드를 부르는 곳, 필드를 읽고 쓰는 곳, 두 게임 버전 사이에 바뀐 메서드를 몇 초~몇 분 안에 찾습니다.
> 3. **AI 에이전트 라우팅 가이드 내장**: Antigravity, Claude Code 등 AI 코딩 에이전트가 대용량 바이너리를 만났을 때 멈추지 않고 슬라이싱 도구를 우선 활용하도록 하는 전용 라우팅 지침이 포함되어 있습니다.
> 4. **Ghidra 시드 전용 임포트 모드 (`REA_GHIDRA_ANALYSIS_MODE=seed-only`)**: `REA_GHIDRA_SEED_FILE`과 함께 설정하면 전체 자동 분석(`-noanalysis`)을 건너뛰고 지정한 시드 주소만 빠르게 분석합니다.
> 5. **MCP 도구 개별 제외 (`REA_MCP_EXCLUDE_TOOLS`) & Windows 콘솔 숨김**: 쉼표로 구분한 도구 이름을 MCP 광고에서 제외해 토큰을 절약할 수 있으며, Windows에서 하위 프로세스 실행 시 콘솔 창 깜빡임을 방지합니다.
>
> _공식 메인라인 REA 릴리스를 찾으신다면 공식 저장소 [morluto/rea](https://github.com/morluto/rea)를 방문해 주세요. 슬라이싱 도구 사용법은 [tools/README.md](../../tools/README.md), 라이선스 원문은 [LICENSE](../../LICENSE)에 있습니다._

> [!IMPORTANT]
> **공식 배포처 안내:**
> 업스트림 공식 REA 배포처는 [morluto/rea](https://github.com/morluto/rea), [rea.tools](https://rea.tools/), 그리고 [rea-agents](https://www.npmjs.com/package/rea-agents) npm 패키지입니다.
> 공식 메인라인 릴리스는 공식 배포처를 참고하시기 바랍니다. 본 저장소(`magjangin/rea-hwa`)는 게임 리버스 엔지니어링 및 대용량 바이너리 슬라이싱을 위해 최적화된 독립 오픈소스 포크입니다.

<div align="center">

<br />

<img src="../assets/readme/hero.jpg" alt="코딩 에이전트가 REA에게 /usr/bin/true가 무슨 일을 하는지 묻습니다. REA는 Hopper에서 프로그램을 열어 0x100000368의 진입점을 찾고, mov w0, #0x0과 ret 두 명령을 보여 줍니다. 프로그램은 성공을 알리고 종료합니다." width="1000" />

<sub>REA가 에이전트를 위해 실제 프로그램을 Hopper에서 여는 모습. 답에는 그 근거가 된 명령이 함께 나옵니다.</sub>

</div>

## REA가 하는 일

앱에서 내 제품에도 넣고 싶은 기능을 발견했나요? 에이전트에게 REA로 조사해
달라고 요청하세요. 소스 코드가 없어도 앱을 살펴보고, 기능의 작동 원리를
설명하고, 근거를 보여 주고, 내 프로젝트에 맞는 버전을 만들 수 있습니다.

REA는 에이전트를 네이티브 바이너리, JavaScript와 Electron 앱, .NET 어셈블리,
웹사이트를 살펴보는 도구에 연결합니다. 같은 도구를 터미널에서도 쓸 수 있습니다.
분석은 내 컴퓨터에서 실행되며, 결과에는 각 결론의 근거와 한계가 함께 담깁니다.

## 시작하기

**[rea.tools의 설정 가이드를 따라 하세요](https://rea.tools/ko/get-started/)**.
내 컴퓨터와 에이전트에 맞춰 단계별로 안내하고, 붙여 넣기만 하면 에이전트가
REA를 대신 설정해 주는 프롬프트도 제공합니다.

---

## ⚡ rea-hwa 특화 확장 기능

`rea-hwa`는 대용량 Windows PE 타겟 및 Unity IL2CPP 게임을 리버스 엔지니어링할 때 발생하는 디컴파일러 병목 현상을 해결하기 위해 특화 도구 및 AI 에이전트 라우팅 지침을 제공합니다:

### 1. 초고속 PE 슬라이싱 (`tools/pe_slice.py` / `tools/pe-slice.mjs`)

Unity 게임의 `GameAssembly.dll`(통상 50MB~100MB+)과 같은 초대형 Windows PE 바이너리를 REA의 Ghidra 프로바이더로 분석하면 MCP 요청 타임아웃(1~2분) 및 메모리 고갈이 발생하기 쉽습니다.

- **최소 슬라이스 PE 생성**: 분석 대상 함수, 언와인드 `.pdata` 체인, 호출 스텁(callee stubs), RIP 상대 참조 데이터 페이지만 포함된 초경량 슬라이스 DLL(<1MB)을 추출합니다.
- **Il2CppDumper 연동**: Il2CppDumper의 `script.json` 메서드 및 문자열 이름을 슬라이스 PE의 Export 테이블에 자동 주입하여 Ghidra 디컴파일 시 원본 심볼 이름이 그대로 노출됩니다.
- **분석 시간 단축**: 10분 이상 걸리거나 타임아웃되던 분석을 **1분 이내**에 완료합니다.
- **사용법**:
  ```bash
  node tools/pe-slice.mjs --dll GameAssembly.dll --script-json script.json --class TargetClass --out slices/TargetClass.dll
  node tools/pe-slice.mjs --dll GameAssembly.dll --script-json script.json --method "TargetClass::TargetMethod" --out slices/TargetMethod.dll
  ```

### 2. 크로스 플랫폼 IL2CPP 역어셈블 (`tools/il2cpp_asm.py` / `tools/il2cpp-asm.mjs`)

- **실시간 명령어 심볼 주석**: 무거운 디컴파일러 세션을 띄우지 않고도 ARM64 / x64 IL2CPP 바이너리(ELF, Mach-O, PE)를 직접 디스어셈블합니다.
- **Windows에서 모바일 타겟 분석**: Windows 환경에서도 Android `libil2cpp.so`나 iOS `UnityFramework`를 `dump.cs` 및 `script.json`과 매핑하여 함수 호출 및 문자열 주석과 함께 즉시 분석할 수 있습니다.
- **FairPlay 암호화 검사**: iOS Mach-O의 `cryptid` 암호화 여부를 확인하는 `--check-encryption` 플래그를 지원합니다.
- **사용법**:
  ```bash
  node tools/il2cpp-asm.mjs --binary libil2cpp.so --dump dump.cs --script-json script.json --class PlayerController --out logs/PlayerController.asm
  node tools/il2cpp-asm.mjs --check-encryption Payload/Game.app/Frameworks/UnityFramework.framework/UnityFramework
  ```

### 3. IL2CPP 코드 전체 검색 (`tools/il2cpp_scan.py` / `tools/il2cpp-scan.mjs`)

디스어셈블러 세션 없이 Il2CppDumper의 `dump.cs`만으로(`script.json`은 선택) 게임 코드 전체를 훑어 세 가지를 찾습니다.

- **`callers` (누가 이 메서드를 부르나)**: 대상 메서드로 가는 직접 `call`/`jmp`(x64), `bl`/`b`(ARM64)를 모두 찾습니다. x64는 찾은 위치가 실제 명령 시작인지 확인합니다. 컴파일러가 같은 코드를 하나로 합쳐 여러 메서드가 한 주소를 쓰면, 그 호출이 그중 어느 것을 부른 것일 수 있다고 알려 줍니다.
- **`fields` (누가 이 필드를 읽고 쓰나)**: 필드가 있는 클래스(또는 지정한 클래스, `--all`이면 게임 전체)의 메서드에서 `[레지스터 + 필드 오프셋]` 읽기·쓰기·수정을 찾습니다. 자동 프로퍼티는 프로퍼티 이름으로도 찾을 수 있습니다.
- **`diff` (업데이트 전후 비교)**: 추가·삭제된 클래스와 메서드를 찾고, 두 바이너리를 주면 내용이 바뀐 메서드까지 찾습니다. 분기 대상과 데이터 참조를 이름으로 바꿔 비교하므로 위치만 옮겨진 메서드는 바뀐 것으로 치지 않습니다.
- **사용법**:
  ```bash
  node tools/il2cpp-scan.mjs callers --binary GameAssembly.dll --dump dump.cs --script-json script.json --method "ScoreManager::AddScore"
  node tools/il2cpp-scan.mjs fields --binary GameAssembly.dll --dump dump.cs --class ScoreManager --field score
  node tools/il2cpp-scan.mjs diff --old-binary old/GameAssembly.dll --old-dump old/dump.cs --new-binary new/GameAssembly.dll --new-dump new/dump.cs --out diff.txt
  ```

### 4. AI 에이전트 라우팅 가이드 내장

`AGENTS.md` 및 `SKILL.md`에 지침이 사전 구성되어 있어, AI 코딩 어시스턴트가 10MB 이상의 PE 바이너리나 `GameAssembly.dll`을 감지하면 자동으로 슬라이싱 도구를 먼저 호출하여 컨텍스트 멈춤 없이 효율적으로 분석합니다. 자세한 내용은 [tools/README.md](../../tools/README.md)를 참고하세요.

### 5. Ghidra 시드 전용 모드 및 컨텍스트 최적화

- **시드 전용 임포트 (`REA_GHIDRA_ANALYSIS_MODE=seed-only`)**: `REA_GHIDRA_SEED_FILE`과 함께 사용하면 Ghidra 전체 자동 분석(`-noanalysis`)을 건너뛰고 시드로 지정한 주소와 로더 심볼만 빠르게 분석합니다 (`REA_GHIDRA_DISABLED_ANALYZERS`, `REA_GHIDRA_CHECKPOINT_DIR`, `REA_GHIDRA_PROJECT_PATH`와는 함께 사용할 수 없습니다).
- **MCP 도구 개별 제외 (`REA_MCP_EXCLUDE_TOOLS`)**: 쉼표로 구분한 도구 이름을 MCP 도구 목록과 안내에서 제외하여 에이전트 컨텍스트 토큰을 절약합니다.
- **Windows 콘솔 창 숨김**: 하위 프로세스 실행 시 `windowsHide: true`를 적용해 Windows 환경에서 콘솔 창이 깜빡이지 않습니다.

---

AI 에이전트를 써 본 적이 없다면 [입문자 가이드](https://rea.tools/ko/guides/new-to-ai-agents/)부터 시작하세요. 리버스 엔지니어링이라는 말이 처음이라면 [리버스 엔지니어링이란?](https://rea.tools/ko/guides/what-is-reverse-engineering/)을 읽어 보세요.

[Node.js](https://rea.tools/ko/get-started/#install-node)가 설치되어 있다면,
분석하려는 프로젝트 밖의 신뢰할 수 있는 폴더에서 다음 명령을 실행하세요.

```bash
npx rea-agents setup
```

에이전트를 고르고 설정 계획을 승인한 다음, 에이전트를 다시 시작하세요. 설정
과정은 먼저 기존 설정을 백업합니다. 네이티브 분석에는 이미 가지고 있는 Hopper,
Ghidra, IDA 또는 Kuna를 사용할 수 있고, 설정 과정에서 물어본 뒤 Hopper를 대신
설치해 줄 수도 있습니다. 그다음 [첫 번째 조사](https://rea.tools/ko/first-investigation/)를 해 보세요.

나중에 업데이트하려면 `npx rea-agents@latest setup`을 다시 실행하거나,
에이전트에게 REA를 업데이트해 달라고 요청하세요. REA는 이 저장소,
[rea.tools](https://rea.tools/ko/), [rea-agents npm 패키지](https://www.npmjs.com/package/rea-agents)에서만 받으세요.

설정은 [지원하는 에이전트](../getting-started/installation.md#supported-agents)에서
작동합니다. 로컬 MCP 서버를 지원하는 다른 에이전트는
[수동 등록](../getting-started/installation.md#mcp-registry)을 이용할 수 있습니다.
[설치 가이드](../getting-started/installation.md)에서 업데이트와 문제 해결 방법도
확인할 수 있습니다.

## 사례

각 사례는 에이전트에게 던진 질문 하나에서 시작합니다. 사례 연구를 읽으면 REA가
돌려준 근거와 결과를 확인한 방법을 볼 수 있습니다.

### 공룡 게임: 달리는 속도 바꾸기

<a href="https://rea.tools/ko/examples/dino-lab/"><img src="../assets/readme/dino.jpg" alt="속도 슬라이더가 달린 재구현 공룡 게임이 점프하는 장면과 에이전트의 답: 속도는 6에서 시작해 13보다 낮은 동안 업데이트마다 0.001씩 늘어납니다." width="800" /></a>

게임이 빨라지는 규칙을 찾은 다음, 속도 슬라이더를 넣어 다시 만듭니다.
[재구현한 게임 해 보기](https://rea.tools/ko/examples/dino-lab/)

### Notion: 페이지에서 클립보드까지 복사 과정 따라가기

<a href="https://rea.tools/ko/showcase/notion/"><img src="../assets/readme/notion.jpg" alt="Notion의 복사 동작이 페이지에서 preload와 메인 프로세스를 거쳐 Electron 클립보드까지 이어지는 경로. notion:clipboard:write 채널로 연결됩니다." width="800" /></a>

Notion 데스크톱 앱이 텍스트와 HTML을 복사하는 과정을 단계마다 코드와 함께
따라갑니다. [사례 연구 읽기](https://rea.tools/ko/showcase/notion/)

### Aegis: Android 앱의 로그인 코드 다시 만들기

<a href="https://rea.tools/ko/showcase/aegis/"><img src="../assets/readme/aegis.jpg" alt="시계 시간을 30초 단위 구간과 여섯 자리 코드로 바꾸는 데모와 에이전트의 답: 앱은 구간 번호와 계정 키를 섞습니다." width="800" /></a>

Aegis 인증 앱이 여섯 자리 로그인 코드를 만드는 방법을 찾은 다음, 시계를 직접
움직여 볼 수 있게 계산을 다시 만듭니다. [사례 연구 읽기](https://rea.tools/ko/showcase/aegis/)

### DX-Ball: 게임의 사운드 패닝 복원하기

<a href="https://rea.tools/ko/showcase/dx-ball/"><img src="../assets/readme/dx-ball.jpg" alt="DX-Ball의 사운드 패닝 계산. 0x00406400의 함수에서 시작해 원본의 3,205가지 경우와 대조한 C 코드까지." width="800" /></a>

벽돌의 위치가 맞는 소리가 들리는 방향을 어떻게 정하는지 복원하고, 다시 만든
C 코드를 원본과 3,205가지 경우로 비교합니다.
[사례 연구 읽기](https://rea.tools/ko/showcase/dx-ball/) ·
[재구현 저장소](https://github.com/N0zoM1z0/dx-ball)

### CTF: 플래그 검사기 풀기

<a href="https://rea.tools/ko/showcase/ctf/"><img src="../assets/readme/ctf.jpg" alt="플래그 검사기의 마스크 하나가 한 위치를 고르는 모습과 에이전트의 답: 마스크 26개가 방정식 26개가 되고, 이를 풀면 플래그가 나옵니다." width="800" /></a>

DownUnderCTF의 masked squares 문제에서 검사 과정을 찾아 방정식으로 바꾸고,
원본 프로그램으로 플래그를 확인합니다.
[사례 연구 읽기](https://rea.tools/ko/showcase/ctf/)

### TH04: DOS 게임의 원형 탄막 복원하기

<a href="https://rea.tools/ko/showcase/th04/"><img src="../assets/readme/th04.jpg" alt="탄환 16개로 이루어진 고리 두 개. 하나는 고정되어 있고 하나는 플레이어를 겨냥하며, 16 각도 단위 간격으로 배치됩니다." width="800" /></a>

PC-98 게임이 탄환 고리의 간격을 정하고 플레이어를 겨냥하는 방법을 찾습니다.
[사례 연구 읽기](https://rea.tools/ko/showcase/th04/) ·
[재구현 저장소](https://github.com/N0zoM1z0/th04)

[모든 사례 보기](https://rea.tools/ko/showcase/)

REA로 흥미로운 것을 분석해 보셨나요? 대상, 질문, 알아낸 내용을 담아
[issue](https://github.com/morluto/rea/issues)나
[pull request](https://github.com/morluto/rea/pulls)로 공유해 주세요.

## REA의 작동 방식

1. **질문합니다.** 내 컴퓨터에 있는 앱, 게임, 웹사이트에 대해 에이전트에게 물어봅니다.
2. **REA가 안을 들여다봅니다.** Hopper, Ghidra, IDA 같은 도구를 사용해 에이전트
   대신 대상을 살펴보고, 기능 뒤에 있는 코드를 찾습니다.
3. **에이전트가 근거를 읽습니다.** 코드, 그 코드가 쓰이는 곳, 아직 모르는 점을
   확인합니다. 필요하면 REA에게 추가로 질문할 수 있습니다.
4. **에이전트가 알아낸 것을 활용합니다.** 기능을 설명하거나, 내 프로젝트에 맞는
   버전을 만들고 테스트합니다.

에이전트는 MCP를 통해 REA에 연결되고, 명령줄 도구도 같은 단계를 실행합니다.

<a id="current-status"></a>

## 분석할 수 있는 대상

REA는 네이티브 바이너리, JavaScript와 Electron 앱, 웹사이트, .NET 어셈블리,
Android 앱, 펌웨어, 그리고 기록된 실행 중 동작과 네트워크 활동을 다룹니다.
[지원 대상 및 요구 사항](../reference/supported-targets.md)과
[가이드](https://rea.tools/ko/guides/)를 참고하세요.

<a id="choosing-a-deep-analysis-provider"></a>

네이티브 디컴파일에는 대상 형식과 내 운영체제를 지원하는 제공자를 고르세요.
[심층 분석 제공자 선택](../reference/supported-targets.md#choosing-a-deep-analysis-provider)을 참고하세요. 이미 Ghidra나 IDA를 쓰고 있다면 [AI 에이전트로 Ghidra나 IDA 사용하기](https://rea.tools/ko/guides/ghidra-ida-ai-agent/)를 참고하세요.

## 함께 제공되는 것

- **명령줄 도구.** 같은 분석을 터미널에서 실행할 수 있습니다. 예:
  `npx -y rea-agents@latest analyze-javascript-application /path/to/app --json`.
  [CLI 및 Evidence 가이드](../getting-started/cli.md)를 참고하세요.
- **에이전트 연습 환경.** 기록한 웹 세션이나 Linux 데스크톱 앱의 로컬 사본을
  만들어 에이전트가 작업을 연습하고 결과를 확인하게 할 수 있습니다.
  [RL 환경 만들기](https://rea.tools/ko/guides/rl-environments/)를 참고하세요.

## 질문

Hopper가 꼭 필요한지, 내 앱이 업로드되는지, 문제가 생기면 어떻게 해야 하는지
궁금하신가요? [자주 묻는 질문](https://rea.tools/ko/faq/)에서 답을 찾을 수 있고,
[Discord](https://discord.gg/GkcryMnJDM)에서 언제든 편하게 물어보셔도 됩니다.

## 문서

웹사이트의 [실습 가이드](https://rea.tools/ko/guides/)부터 읽어 보세요.
정확한 옵션, 사전 요구 사항, 결과 계약은 다음 문서를 참고하세요.

- [설치 및 설정](../getting-started/installation.md): 에이전트 등록, 제공자 설정, 업데이트, 제거.
- [준비 상태 확인 및 문제 해결](../getting-started/installation.md#check-readiness-for-your-task): 특정 에이전트 또는 분석 엔진 진단.
- [CLI 및 Evidence](../getting-started/cli.md): 명령, 제공자 선택, 스냅샷, 가져오기/내보내기, 종료 상태.
- [MCP 계약](../reference/mcp-contracts.md) 및 [에이전트 프롬프트](../getting-started/mcp-prompts.md): 도구 결과, 세션, 안내에 따른 조사.
- [도구 카탈로그](../reference/mcp-contracts.md#generated-catalog): 자동 생성되는 도구, 제공자, CLI 명령 목록.

취약점은 [SECURITY.md](../../SECURITY.md)에 따라 보고하세요.

## 커뮤니티

- **[Discord](https://discord.gg/GkcryMnJDM)**: 질문하고, 조사 중인 내용을 공유하세요.
- **[X (@reatools)](https://x.com/reatools)**: 새 릴리스와 새 사례 소식.
- **[GitHub issues](https://github.com/morluto/rea/issues)**: 버그를 알리거나 기능 또는 파일 형식 지원을 요청하세요.

## 기여

REA에 도움을 보태 주세요! [issue를 등록](https://github.com/morluto/rea/issues)해
버그를 알리거나 기능을 제안하거나, [pull request를 보내](https://github.com/morluto/rea/pulls)
코드와 문서를 개선할 수 있습니다. 개발 환경과 검사 항목은
[CONTRIBUTING.md](../../CONTRIBUTING.md), 검증 절차는
[테스트 가이드](../development/testing.md)를 참고하세요.

REA를 사용하고, 버그를 보고하고, 빌드를 테스트하고, 수정에 기여해 주신 모든 분께 감사드립니다.

<a href="https://rea.tools/ko/contributors/">
  <img src="../../website/public/contributors/avatars.png" alt="REA 기여자" />
</a>

<a href="https://www.star-history.com/?repos=morluto%2Frea&amp;type=date">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=morluto/rea&amp;type=date&amp;theme=dark&amp;legend=top-left" />
    <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=morluto/rea&amp;type=date" />
    <img alt="REA GitHub 스타 기록" src="https://api.star-history.com/chart?repos=morluto/rea&amp;type=date" />
  </picture>
</a>

## 면책 조항

책임 있는 사용에 관한 안내는 [DISCLAIMER.md](../../DISCLAIMER.md)를 참고하세요.

불법적이거나 허가되지 않은 사용에 대한 프로젝트의 입장은 모든 REA 버전, 배포 채널, 플랫폼에 적용되며, 각 사본에는 해당 라이선스가 그대로 유지됩니다.

REA는 법을 준수하는 연구, 교육, 상호운용성 확보, 소프트웨어 보존, 그리고 본인이 소유하거나 조사 권한을 가진 소프트웨어의 분석을 위한 도구입니다.

## 라이선스

[MIT](../../LICENSE)

REA가 작성한 코드는 MIT 라이선스를 따릅니다. 제3자 자료에는 각자의 라이선스와 저작권 고지가 그대로 유지됩니다. 의존성 목록, 보존된 라이선스 원문, 외부 도구 약관은 [제3자 고지](../../THIRD_PARTY_NOTICES.md)를 참고하세요.

IDA Pro / Hex-Rays 디컴파일러, Hopper, JEB 등 상용 도구는 해당 라이선스에 따라 **합법적으로 취득하고 사용 권한을 갖춰야 합니다.** REA는 어떤 도구의 라이선스, 키, 활성화 권한도 부여하지 않습니다. 체험판과 데모는 사용자, 기능, 자동화, 출력 공유 제한을 포함한 공급업체 약관을 따릅니다. 크랙 버전, 도난 키, 무단 키 공유, 라이선스 제한 우회는 허용되지 않습니다. 이 안내는 MIT 라이선스나 제3자 라이선스를 변경하지 않습니다.

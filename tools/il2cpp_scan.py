#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
il2cpp_scan — Ghidra 없이 IL2CPP 게임 코드 전체를 훑는 세 가지 검색 (ARM64 · x64 / ELF · Mach-O · PE).

  callers  누가 이 메서드를 부르나: 직접 call/jmp(x64), bl/b(ARM64)로 대상 메서드에 가는 곳을 모두 찾습니다.
  fields   누가 이 필드를 읽고 쓰나: 지정한 클래스(또는 범위)의 메서드에서 [레지스터 + 필드 오프셋] 접근을 찾습니다.
  diff     두 게임 버전 비교: 추가·삭제된 메서드와, 바이너리를 주면 내용이 바뀐 메서드를 찾습니다.

Il2CppDumper의 dump.cs(클래스·필드 오프셋·메서드 RVA)가 필요하고, script.json은 선택입니다(문자열·TypeInfo 이름).
게임을 실행하지 않으며 파일을 읽기만 합니다.

사용 예:
  il2cpp_scan callers --binary GameAssembly.dll --dump dump.cs --method "ScoreManager::AddScore"
  il2cpp_scan fields  --binary GameAssembly.dll --dump dump.cs --class ScoreManager --field score
  il2cpp_scan diff    --old-binary old\\GameAssembly.dll --old-dump old\\dump.cs \\
                      --new-binary new\\GameAssembly.dll --new-dump new\\dump.cs --out diff.txt

한계: 가상 호출·델리게이트·리플렉션처럼 주소가 실행 중에 정해지는 호출은 찾지 못합니다. 필드 검색은
타입을 추적하지 않으므로 같은 오프셋을 쓰는 다른 클래스 접근이 섞일 수 있어 '후보'로 봐야 합니다.
"""

import argparse
import bisect
import contextlib
import hashlib
import json
import mmap
import os
import re
import struct
import sys

VERSION = "1.0"
MAX_FUNC = 0x4000          # 필드 검색·확인용 함수 길이 상한
MAX_DIFF_FUNC = 0x40000    # 비교용 함수 길이 상한
ADRP_WINDOW = 12

RVA_LINE_RE = re.compile(r"// RVA: 0x([0-9A-Fa-f]+) Offset: 0x([0-9A-Fa-f]+)")
GENERIC_RVA_RE = re.compile(r"\|-RVA: 0x([0-9A-Fa-f]+) Offset: 0x([0-9A-Fa-f]+)")
NAMESPACE_RE = re.compile(r"^// Namespace: ?(.*)$")
TYPE_RE = re.compile(r"^(?:\[[^\]]*\]\s*)*(?:[a-z]+\s+)*(class|struct|interface|enum)\s+([^\s:]+)")
FIELD_RE = re.compile(r"^\s+(?:\[[^\]]*\]\s*)*(.+?)\s+([^\s;=]+);\s*//\s*0x([0-9A-Fa-f]+)\s*$")
METHOD_NAME_RE = re.compile(r"([^\s(]+)\s*\(")
HEX_RE = re.compile(r"#?(0x[0-9a-f]+)")
RIP_RE = re.compile(r"\[rip ([+-]) (0x[0-9a-f]+|\d+)\]")
X64_MEM_RE = re.compile(r"\[(\w+) \+ (0x[0-9a-f]+|\d+)\]")
ARM_MEM_RE = re.compile(r"\[(\w+), #(0x[0-9a-f]+|\d+)\]")
OP_SPLIT_RE = re.compile(r",(?![^\[]*\])")
ARM_BRANCHES = ("b", "bl", "cbz", "cbnz", "tbz", "tbnz")
FIELD_MODIFIERS = {"public", "private", "protected", "internal", "static", "readonly", "const",
                   "volatile", "new", "unsafe", "fixed"}


def die(msg, code=1):
    print(f"[il2cpp_scan] 오류: {msg}", file=sys.stderr)
    sys.exit(code)


def note(msg):
    print(f"[il2cpp_scan] {msg}", file=sys.stderr)


def need_capstone():
    try:
        import capstone  # noqa: F401
    except ImportError:
        die("capstone이 필요합니다: pip install capstone")


# ───────────────────────── 바이너리 형식 ─────────────────────────

CPU_ARM64, CPU_X86_64 = 0x0100000C, 0x01000007


@contextlib.contextmanager
def open_binary_mmap(path):
    if not os.path.isfile(path):
        die(f"바이너리 파일이 없습니다: {path}")
    if os.path.getsize(path) < 4:
        die("PE · ELF · Mach-O가 아닙니다.")
    with open(path, "rb") as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            yield mm


def fat_slices(blob):
    if len(blob) < 8:
        return None
    magic = struct.unpack_from(">I", blob, 0)[0]
    if magic not in (0xCAFEBABE, 0xCAFEBABF):
        return None
    n = struct.unpack_from(">I", blob, 4)[0]
    if n == 0 or n > 32:
        return None
    entry_size = 20 if magic == 0xCAFEBABE else 32
    if 8 + n * entry_size > len(blob):
        return None
    out, pos = [], 8
    for _ in range(n):
        if magic == 0xCAFEBABE:
            cpu, _, off, size, _ = struct.unpack_from(">iiIII", blob, pos)
        else:
            cpu, _, off, size, _, _ = struct.unpack_from(">iiQQII", blob, pos)
        pos += entry_size
        out.append((cpu & 0xFFFFFFFF, off, size))
    return out


def detect(blob, want_arch):
    """(arch, 파일 안 시작 오프셋, 형식 이름)"""
    if blob[:2] == b"MZ":
        if len(blob) < 0x40:
            die("PE 헤더가 잘렸습니다.")
        pe = struct.unpack_from("<I", blob, 0x3C)[0]
        if pe + 6 > len(blob):
            die("PE 헤더가 잘렸습니다.")
        machine = struct.unpack_from("<H", blob, pe + 4)[0]
        arch = {0x8664: "x64", 0xAA64: "arm64"}.get(machine)
        if not arch:
            die(f"지원하지 않는 PE 머신 타입 0x{machine:X} (x64 · ARM64만 지원)")
        return arch, 0, "PE"
    if blob[:4] == b"\x7fELF":
        if len(blob) < 0x14:
            die("ELF 헤더가 잘렸습니다.")
        machine = struct.unpack_from("<H", blob, 0x12)[0]
        arch = {0xB7: "arm64", 0x3E: "x64"}.get(machine)
        if not arch:
            die(f"지원하지 않는 ELF 머신 타입 0x{machine:X} (ARM64 · x64만 지원)")
        return arch, 0, "ELF"
    slices = fat_slices(blob)
    if slices:
        want = CPU_ARM64 if want_arch == "arm64" else CPU_X86_64
        for cpu, off, _ in slices:
            if cpu == want:
                return want_arch, off, f"유니버설 Mach-O ({want_arch} 조각)"
        die(f"유니버설 Mach-O에 {want_arch} 조각이 없습니다. --arch 를 바꿔 주세요.")
    if blob[:4] == b"\xcf\xfa\xed\xfe":
        if len(blob) < 8:
            die("Mach-O 헤더가 잘렸습니다.")
        cpu = struct.unpack_from("<I", blob, 4)[0]
        arch = {CPU_ARM64: "arm64", CPU_X86_64: "x64"}.get(cpu)
        if not arch:
            die(f"지원하지 않는 Mach-O CPU 0x{cpu:X}")
        return arch, 0, "Mach-O"
    die("PE · ELF · Mach-O가 아닙니다.")


# ───────────────────────── dump.cs · script.json ─────────────────────────

class Method:
    __slots__ = ("rva", "offset", "cls", "name", "sig")

    def __init__(self, rva, offset, cls, name, sig):
        self.rva, self.offset, self.cls, self.name, self.sig = rva, offset, cls, name, sig

    @property
    def label(self):
        return f"{self.cls}::{self.name}"

    @property
    def key(self):
        """버전 비교용 이름 (오버로드를 구분하려고 시그니처 전체 사용)"""
        return f"{self.cls}::{self.sig}"


class Field:
    __slots__ = ("cls", "name", "type", "offset", "static")

    def __init__(self, cls, name, type_, offset, static):
        self.cls, self.name, self.type, self.offset, self.static = cls, name, type_, offset, static


def split_generic_name(full):
    """'List<System.Int32>.Add' → ('List<System.Int32>', 'Add') — <> 안의 점은 무시"""
    depth = 0
    for i in range(len(full) - 1, -1, -1):
        ch = full[i]
        if ch == ">":
            depth += 1
        elif ch == "<":
            depth -= 1
        elif ch == "." and depth == 0:
            return full[:i], full[i + 1:]
    return "", full


def clean_signature(line):
    sig = line.strip()
    for tail in (" { }", "{ }", ";"):
        if sig.endswith(tail):
            sig = sig[: -len(tail)].rstrip()
    return sig


class Dump:
    """dump.cs의 클래스 · 필드 · 메서드(RVA가 있는 것)"""

    def __init__(self, path):
        if not os.path.isfile(path):
            die(f"dump.cs가 없습니다: {path} (Il2CppDumper 덤프를 먼저 만들어 주세요)")
        self.methods, self.fields = [], {}
        namespace, cls, pending, generic = "", None, None, None
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                if generic is not None:
                    # GenericInstMethod 주석: |-RVA 줄 뒤의 |-이름 줄들이 그 주소를 쓰는 제네릭 인스턴스
                    stripped = line.strip()
                    if stripped.startswith("|-RVA:"):
                        m = GENERIC_RVA_RE.search(stripped)
                        generic = (int(m.group(1), 16), int(m.group(2), 16)) if m else ()
                    elif stripped.startswith("|-") and generic:
                        owner, name = split_generic_name(stripped[2:])
                        self.methods.append(Method(generic[0], generic[1], owner or "<generic>", name, stripped[2:]))
                    elif stripped.startswith("*/"):
                        generic = None
                    continue
                if "/* GenericInstMethod" in line:
                    generic = ()
                    continue
                if pending is not None:
                    if not line.strip():
                        continue
                    sig = clean_signature(line)
                    if cls is not None and not sig.startswith("//") and "(" in sig:
                        m = METHOD_NAME_RE.search(sig)
                        name = m.group(1) if m else sig
                        self.methods.append(Method(pending[0], pending[1], cls, name, sig))
                    pending = None
                if line.startswith("// Namespace:"):
                    m = NAMESPACE_RE.match(line.rstrip("\r\n"))
                    namespace = m.group(1).strip() if m else ""
                    continue
                if not line[:1].isspace() and "// TypeDefIndex" in line:
                    m = TYPE_RE.match(line)
                    if m:
                        cls = f"{namespace}.{m.group(2)}" if namespace else m.group(2)
                        self.fields.setdefault(cls, [])
                    continue
                # 속성 줄 끝의 RVA(속성 생성 코드)는 메서드가 아니므로 줄 맨 앞의 주석만 봄
                if line.lstrip().startswith("// RVA: 0x"):
                    m = RVA_LINE_RE.search(line)
                    if m:
                        pending = (int(m.group(1), 16), int(m.group(2), 16))
                    continue
                if cls is not None and line[:1].isspace() and "; // 0x" in line:
                    m = FIELD_RE.match(line.rstrip("\r\n"))
                    if m:
                        words = m.group(1).split()
                        mods = []
                        while words and words[0] in FIELD_MODIFIERS:
                            mods.append(words.pop(0))
                        self.fields[cls].append(Field(cls, m.group(2), " ".join(words) or "?", int(m.group(3), 16),
                                                      "static" in mods or "const" in mods))
        if not self.methods:
            die(f"dump.cs에서 'RVA: … Offset: …' 메서드를 찾지 못했습니다: {path}")
        self.classes = sorted(self.fields)
        self.extra = {}
        self._index()

    def _index(self):
        self.methods.sort(key=lambda m: m.rva)
        self.by_rva = {}
        for m in self.methods:
            self.by_rva.setdefault(m.rva, []).append(m)
        self.rvas = sorted(set(self.by_rva) | set(self.extra))

    def add_boundaries(self, script_methods):
        """script.json에만 있는 함수 주소(런타임 생성 메서드 등)를 경계 · 이름으로 더함"""
        for addr, name in script_methods.items():
            if addr > 0 and addr not in self.by_rva:
                self.extra[addr] = name.replace("$$", "::")
        self._index()

    def end_of(self, rva, cap):
        i = bisect.bisect_right(self.rvas, rva)
        nxt = self.rvas[i] if i < len(self.rvas) else rva + 0x400
        return min(nxt, rva + cap)

    def file_offset(self, rva):
        group = self.by_rva.get(rva)
        if group:
            return group[0].offset if group[0].offset >= 0 else None
        i = bisect.bisect_right(self.methods, rva, key=lambda m: m.rva) - 1
        if i < 0:
            return None
        near = self.methods[i]
        fo = rva + (near.offset - near.rva)
        return fo if fo >= 0 else None

    def containing(self, rva):
        """rva를 품은 (것으로 추정되는) 메서드 시작 RVA, 없으면 None"""
        i = bisect.bisect_right(self.rvas, rva) - 1
        if i < 0:
            return None
        start = self.rvas[i]
        return start if rva < self.end_of(start, MAX_DIFF_FUNC) else None

    def label_at(self, rva):
        group = self.by_rva.get(rva)
        if not group:
            return self.extra.get(rva)
        more = len({m.label for m in group}) - 1
        return group[0].label + (f" (+{more}개 같은 주소)" if more > 0 else "")

    def shared_count(self, rva):
        return len({m.label for m in self.by_rva.get(rva, ())})

    def match_classes(self, query):
        q = query.replace("::", ".")
        exact = [c for c in self.classes if c == q]
        if exact:
            return exact
        return [c for c in self.classes if c.endswith("." + q) or c.rsplit(".", 1)[-1] == q]

    def need_classes(self, query):
        got = self.match_classes(query)
        if not got:
            similar = [c for c in self.classes if query.lower() in c.lower()][:10]
            die(f"클래스를 찾지 못했습니다: {query}" + ("\n  비슷한 클래스: " + ", ".join(similar) if similar else ""))
        return got

    def find_methods(self, query):
        q = query.strip("'\"").replace("$$", "::")
        if "::" not in q:
            die(f"메서드는 Class::Method 형태로 지정해 주세요: {query}")
        cls_q, name = q.rsplit("::", 1)
        classes = set(self.need_classes(cls_q))
        hits = [m for m in self.methods if m.cls in classes and m.name == name]
        if not hits:
            names = sorted({m.name for m in self.methods if m.cls in classes})
            similar = [n for n in names if name.lower() in n.lower()][:10] or names[:10]
            die(f"메서드를 찾지 못했습니다: {query}" + ("\n  이 클래스의 메서드: " + ", ".join(similar) if similar else ""))
        return hits


def load_script_json(script_json):
    """script.json → (데이터 주소 → 이름, 메서드 주소 → 이름). 없으면 빈 dict 둘"""
    if not script_json:
        return {}, {}
    if not os.path.isfile(script_json):
        die(f"script.json이 없습니다: {script_json}")
    with open(script_json, encoding="utf-8", errors="replace") as f:
        d = json.load(f)
    methods = {}
    for x in d.get("ScriptMethod", []):
        methods.setdefault(x["Address"], x["Name"])
    names = {}
    for x in d.get("ScriptString", []):
        names.setdefault(x["Address"], "StringLiteral " + json.dumps(x["Value"], ensure_ascii=False)[:80])
    for key in ("ScriptMetadata", "ScriptMetadataMethod"):
        for x in d.get(key, []):
            names.setdefault(x["Address"], x["Name"])
    return names, methods


class Target:
    """바이너리 하나와 그 dump.cs · script.json"""

    def __init__(self, blob, arch, base_off, fmt, dump, data):
        self.blob, self.arch, self.base_off, self.fmt, self.dump, self.data = blob, arch, base_off, fmt, dump, data

    def code(self, rva, end):
        fo = self.dump.file_offset(rva)
        if fo is None or fo < 0:
            return b""
        start = self.base_off + fo
        return self.blob[start:start + (end - rva)] if start < len(self.blob) else b""

    def name_at(self, addr):
        return self.dump.label_at(addr) or self.data.get(addr)


@contextlib.contextmanager
def open_target(binary, dump_cs, script_json, want_arch):
    with open_binary_mmap(binary) as blob:
        arch, base_off, fmt = detect(blob, want_arch)
        dump = Dump(dump_cs)
        data, methods = load_script_json(script_json)
        dump.add_boundaries(methods)
        yield Target(blob, arch, base_off, fmt, dump, data)


def disassembler(arch):
    import capstone
    if arch == "x64":
        return capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs_arch = getattr(capstone, "CS_ARCH_ARM64", None) or getattr(capstone, "CS_ARCH_AARCH64")
    return capstone.Cs(cs_arch, capstone.CS_MODE_ARM)


def write_report(lines, out, summary):
    text = "\n".join(lines)
    if out:
        os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
        with open(out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
        print(f"결과: {os.path.abspath(out)}")
        for line in summary:
            print(line)
    else:
        print(text)


# ───────────────────────── callers ─────────────────────────

def code_segments(t):
    """dump.cs의 (RVA - 파일 오프셋)이 같은 메서드끼리 묶은 [(파일 시작, 파일 끝, 차이)]"""
    groups = {}
    for m in t.dump.methods:
        if m.offset < 0:
            continue
        groups.setdefault(m.rva - m.offset, []).append(m)
    segs = []
    limit = len(t.blob) - t.base_off
    for delta, ms in groups.items():
        lo = min(m.offset for m in ms)
        last = max(ms, key=lambda m: m.offset)
        hi = last.offset + (t.dump.end_of(last.rva, MAX_FUNC) - last.rva)
        hi = min(hi, limit)
        if hi > lo:
            segs.append((lo, hi, delta))
    return segs


def scan_direct_branches(t, targets):
    """[(호출 위치 RVA, 대상 RVA, 종류)] — 바이트 패턴으로 찾은 후보 (zero-copy mmap 스캔)"""
    hits = []
    i32 = struct.Struct("<i")
    u32 = struct.Struct("<I")
    blob = t.blob
    x64_re = re.compile(rb"[\xE8\xE9]")
    arm64_re = re.compile(rb"[\x14-\x17\x94-\x97]")
    for lo, hi, delta in code_segments(t):
        start = t.base_off + lo
        end = t.base_off + hi
        base = lo + delta
        if t.arch == "x64":
            for m in x64_re.finditer(blob, start, end):
                abs_p = m.start()
                if abs_p + 5 > end:
                    break
                site = base + (abs_p - start)
                dest = site + 5 + i32.unpack_from(blob, abs_p + 1)[0]
                if dest in targets:
                    hits.append((site, dest, "call" if blob[abs_p] == 0xE8 else "jmp"))
        else:
            for m in arm64_re.finditer(blob, start, end):
                p = m.start() - start - 3
                if p < 0 or (base + p) & 3:
                    continue
                word = u32.unpack_from(blob, start + p)[0]
                imm = word & 0x3FFFFFF
                if imm & 0x2000000:
                    imm -= 0x4000000
                site = base + p
                dest = site + imm * 4
                if dest in targets:
                    hits.append((site, dest, "bl" if word >> 26 == 0x25 else "b"))
    return hits


class InstructionStarts:
    """x64 후보가 실제 명령 시작인지: 담은 메서드를 처음부터 디스어셈블해 확인 (메서드별 캐시)"""

    def __init__(self, t):
        self.t, self.cache = t, {}
        try:
            self.md = disassembler(t.arch)
        except ImportError:
            self.md = None

    def check(self, site):
        if self.md is None:
            return None
        start = self.t.dump.containing(site)
        if start is None:
            return None
        if start not in self.cache:
            end = self.t.dump.end_of(start, MAX_DIFF_FUNC)
            self.cache[start] = {a for a, _, _, _ in self.md.disasm_lite(self.t.code(start, end), start)}
        return site in self.cache[start]


def cmd_callers(a):
    if not (a.method or a.rva):
        die("--method 또는 --rva 를 지정해 주세요.")
    with open_target(a.binary, a.dump, a.script_json, a.arch) as t:
        targets = {}
        for q in a.method:
            for m in t.dump.find_methods(q):
                targets.setdefault(m.rva, m.label)
        for r in a.rva:
            try:
                v = int(r, 16)
            except ValueError:
                die(f"--rva 형식이 잘못됐습니다: {r} (16진수, 예: 0x104000)")
            if v < 0:
                die(f"--rva 값이 음수일 수 없습니다: {r}")
            targets.setdefault(v, t.dump.label_at(v) or f"sub_{v:X}")
        hits = scan_direct_branches(t, targets)
        verify = InstructionStarts(t) if t.arch == "x64" else None
        rows, unverified, dropped = {}, 0, 0
        for site, dest, kind in sorted(hits):
            ok = verify.check(site) if verify else True
            if ok is False:
                dropped += 1
                continue
            unverified += ok is None
            owner = t.dump.containing(site)
            caller = t.dump.label_at(owner) if owner is not None else None
            rows.setdefault(caller or "(메타데이터에 없는 코드)", []).append((site, kind, dest, ok))

    lines = [f"; il2cpp_scan callers {VERSION} — {os.path.abspath(a.binary)} ({t.fmt}, {t.arch})",
             "; 대상:"]
    lines += [f";   {rva:#x}  {name}" for rva, name in sorted(targets.items())]
    shared = {rva: t.dump.shared_count(rva) for rva in targets if t.dump.shared_count(rva) > 1}
    for rva, count in sorted(shared.items()):
        lines.append(f"; ⚠ {rva:#x}는 메서드 {count}개가 같은 코드를 공유하는 주소입니다(컴파일러가 같은 함수를 합침). "
                     "아래 호출은 그중 어느 메서드를 부른 것일 수도 있습니다.")
    total = sum(len(v) for v in rows.values())
    lines += [f"; 직접 호출 {total}곳, 호출하는 메서드 {len(rows)}개", ""]
    for caller in sorted(rows):
        lines.append(caller)
        for site, kind, dest, ok in rows[caller]:
            mark = "" if ok else "  (명령 경계 미확인)"
            lines.append(f"  {site:#010x}  {kind:<4} → {targets[dest]}{mark}")
    lines.append("")
    lines.append("; 가상 호출 · 인터페이스 · 델리게이트 · 리플렉션 호출은 주소가 실행 중에 정해져 여기 나오지 않습니다.")
    if dropped:
        lines.append(f"; 명령 중간 바이트가 우연히 맞은 후보 {dropped}개는 버렸습니다.")
    if unverified:
        lines.append(f"; {unverified}곳은 메서드 범위 밖이거나 capstone이 없어 명령 경계를 확인하지 못했습니다.")
    write_report(lines, a.out, [f"  직접 호출 {total}곳, 호출하는 메서드 {len(rows)}개"]
                 + [f"  ⚠ {rva:#x}: 메서드 {n}개가 공유하는 주소" for rva, n in sorted(shared.items())]
                 + [f"  {c} ({len(v)}곳)" for c, v in sorted(rows.items())[:30]])


# ───────────────────────── fields ─────────────────────────

X64_READ_ONLY = {"cmp", "test", "ucomiss", "ucomisd", "comiss", "comisd", "bt", "push"}
X64_MODIFY = {"add", "sub", "inc", "dec", "and", "or", "xor", "neg", "not", "adc", "sbb", "shl", "shr",
              "sar", "rol", "ror", "xadd", "cmpxchg", "lock add", "lock xadd", "lock inc", "lock dec"}
PADDING = {"int3", "nop", "udf", "hlt"}
ARM_SIZES = {"x": 8, "w": 4, "q": 16, "d": 8, "s": 4, "h": 2, "b": 1}


def x64_field_access(mn, ops, offset):
    """(종류, True) 또는 None — x64 메모리 피연산자 [reg + offset]"""
    parts = [p.strip() for p in ops.split(", ")]
    for i, part in enumerate(parts):
        m = X64_MEM_RE.search(part)
        if not m or m.group(1) in ("rip", "rsp", "rbp", "esp", "ebp") or int(m.group(2), 0) != offset:
            continue
        if mn == "lea":
            return "주소"
        if mn in ("call", "jmp"):
            return "읽기"
        if mn in X64_READ_ONLY or i > 0:
            return "읽기"
        if mn in X64_MODIFY or (len(parts) == 1 and not mn.startswith("set")):
            return "수정"
        return "쓰기"
    return None


def arm_field_access(mn, ops, offset):
    m = ARM_MEM_RE.search(ops)
    if not m or m.group(1) in ("sp", "x29", "fp"):
        return None
    base = int(m.group(2), 0)
    first = ops.split(",", 1)[0].strip()
    size = ARM_SIZES.get(first[:1], 8)
    if mn.endswith("b") and mn.startswith(("ldr", "str", "ldur", "stur")):
        size = 1
    elif mn.endswith("h") and mn.startswith(("ldr", "str", "ldur", "stur")):
        size = 2
    pair = mn.startswith(("ldp", "stp", "ldnp", "stnp"))
    covered = (base, base + size) if pair else (base,)
    if offset not in covered:
        return None
    if mn.startswith(("ldr", "ldur", "ldar", "ldp", "ldnp", "ldax", "ldx")):
        return "읽기"
    if mn.startswith(("str", "stur", "stlr", "stp", "stnp", "stlx", "stx")):
        return "쓰기"
    return None


def pick_field(t, cls_query, field_query):
    classes = t.dump.need_classes(cls_query)
    if len(classes) > 1:
        die(f"같은 이름의 클래스가 여러 개입니다. 네임스페이스까지 지정해 주세요: {', '.join(classes[:10])}")
    cls = classes[0]
    fields = t.dump.fields.get(cls, [])
    for name in (field_query, f"<{field_query}>k__BackingField"):
        for f in fields:
            if f.name == name:
                return f
    listed = ", ".join(f"{f.name}({f.offset:#x}{', static' if f.static else ''})" for f in fields[:40])
    die(f"{cls}에 필드 {field_query}가 없습니다." + (f"\n  필드: {listed}" if listed else ""))


def cmd_fields(a):
    need_capstone()
    with open_target(a.binary, a.dump, a.script_json, a.arch) as t:
        if a.offset:
            classes = t.dump.need_classes(a.cls)
            try:
                off_val = int(a.offset, 16)
            except ValueError:
                die(f"--offset 형식이 잘못됐습니다: {a.offset} (16진수, 예: 0x18)")
            if off_val < 0:
                die(f"--offset 값이 음수일 수 없습니다: {a.offset}")
            field = Field(classes[0], f"+{a.offset}", "?", off_val, False)
        else:
            if not a.field:
                die("--field 또는 --offset 을 지정해 주세요.")
            field = pick_field(t, a.cls, a.field)
        if field.static:
            die(f"{field.cls}.{field.name}은 정적(static) 필드입니다. 정적 필드는 클래스 정보 포인터를 거쳐 "
                f"접근해 이 도구로는 찾지 못합니다. 대신 이 필드를 쓰는 프로퍼티나 메서드를 callers로 찾아 주세요.")
        if field.offset < 0x10:
            note(f"오프셋 {field.offset:#x}는 객체 헤더와 겹쳐 엉뚱한 접근이 많이 섞일 수 있습니다.")
        if a.all:
            scope = list(t.dump.methods)
            note(f"게임 전체 메서드 {len(scope)}개를 훑습니다. 큰 게임은 몇 분 걸릴 수 있습니다.")
        else:
            classes = {field.cls}
            for c in a.scan_class:
                classes.update(t.dump.need_classes(c))
            scope = [m for m in t.dump.methods if m.cls in classes]
        md = disassembler(t.arch)
        access = x64_field_access if t.arch == "x64" else arm_field_access
        seen, rows, counts = set(), {}, {}
        for index, m in enumerate(scope):
            if m.rva in seen:
                continue
            seen.add(m.rva)
            if a.all and index and index % 20000 == 0:
                note(f"  {index}/{len(scope)} …")
            end = t.dump.end_of(m.rva, MAX_FUNC)
            for addr, _, mn, ops in md.disasm_lite(t.code(m.rva, end), m.rva):
                kind = access(mn, ops, field.offset)
                if kind:
                    shared = t.dump.shared_count(m.rva) - 1
                    label = m.label + (f" (+{shared}개 같은 주소)" if shared > 0 else "")
                    rows.setdefault(label, []).append((addr, kind, f"{mn} {ops}"))
                    counts[kind] = counts.get(kind, 0) + 1

    title = f"{field.cls}.{field.name} ({field.type}, 오프셋 {field.offset:#x})"
    lines = [f"; il2cpp_scan fields {VERSION} — {os.path.abspath(a.binary)} ({t.fmt}, {t.arch})",
             f"; 필드: {title}",
             f"; 훑은 메서드: {len(seen)}개" + (" (게임 전체)" if a.all else " (" + ", ".join(sorted({m.cls for m in scope})) + ")"),
             "; 결과: " + (", ".join(f"{k} {v}곳" for k, v in sorted(counts.items())) or "없음"), ""]
    for label in sorted(rows):
        lines.append(label)
        for addr, kind, text in rows[label]:
            lines.append(f"  {addr:#010x}  {kind:<3}  {text}")
    lines += ["", "; 타입을 추적하지 않으므로 같은 오프셋을 쓰는 다른 객체 접근도 섞일 수 있습니다(후보 목록)."]
    if not a.all:
        lines.append("; 다른 클래스에서의 접근도 보려면 --scan-class 를 더하거나 --all 을 쓰세요.")
    write_report(lines, a.out, [f"  {title}: " + (", ".join(f"{k} {v}곳" for k, v in sorted(counts.items())) or "접근 없음")]
                 + [f"  {lb} ({len(v)}곳)" for lb, v in sorted(rows.items())[:30]])


# ───────────────────────── diff ─────────────────────────

def body_hash(t, md, start, end):
    """주소가 바뀌어도 같게 나오도록 분기 대상 · 데이터 참조를 이름으로 바꾼 뒤의 해시"""
    def resolve(addr):
        if start <= addr < end:
            return f"L{addr - start:+#x}"
        name = t.name_at(addr)
        return name if name else "?"

    h = hashlib.blake2b(digest_size=16)
    pages = {}
    for addr, size, mn, ops in md.disasm_lite(t.code(start, end), start):
        if mn in PADDING:
            continue   # 함수가 옮겨지면 정렬용 채움 길이가 달라지므로 비교에서 뺌
        if t.arch == "x64":
            if (mn == "call" or mn.startswith("j") or mn.startswith("loop")) and ops.startswith("0x"):
                ops = resolve(int(ops, 16))
            elif "rip" in ops:
                ops = RIP_RE.sub(lambda m: "[" + resolve(addr + size + (int(m.group(2), 0) * (1 if m.group(1) == "+" else -1))) + "]", ops)
        else:
            parts = [p.strip() for p in OP_SPLIT_RE.split(ops)] if ops else []
            if (mn in ARM_BRANCHES or mn.startswith("b.")) and parts and parts[-1].startswith("#0x"):
                parts[-1] = resolve(int(parts[-1][1:], 16))
            elif mn == "adrp" and len(parts) == 2:
                pages[parts[0]] = (int(parts[1].lstrip("#"), 16), ADRP_WINDOW)
                parts[1] = "PAGE"
            elif mn == "add" and len(parts) == 3 and parts[1] in pages and parts[2].startswith("#"):
                v = pages[parts[1]][0] + int(parts[2][1:], 0)
                parts[2] = resolve(v)
                pages[parts[0]] = (v, ADRP_WINDOW)
            elif mn.startswith(("ldr", "str")) and len(parts) >= 2:
                m = ARM_MEM_RE.match(parts[-1]) or re.match(r"\[(\w+)\]", parts[-1])
                if m and m.group(1) in pages:
                    v = pages[m.group(1)][0] + (int(m.group(2), 0) if m.lastindex and m.lastindex > 1 else 0)
                    parts[-1] = "[" + resolve(v) + "]"
            if pages:
                pages = {k: (v, left - 1) for k, (v, left) in pages.items() if left > 1}
            ops = ", ".join(parts)
        h.update(f"{mn} {ops}\n".encode())
    return h.hexdigest()


def cmd_diff(a):
    with open_target(a.old_binary, a.old_dump, a.old_script_json, a.arch) if a.old_binary else contextlib.nullcontext() as old_t, \
         open_target(a.new_binary, a.new_dump, a.new_script_json, a.arch) if a.new_binary else contextlib.nullcontext() as new_t:
        old_dump = old_t.dump if old_t else Dump(a.old_dump)
        new_dump = new_t.dump if new_t else Dump(a.new_dump)
        if old_t and new_t and old_t.arch != new_t.arch:
            die(f"두 바이너리의 아키텍처가 다릅니다: {old_t.arch} / {new_t.arch}")

        def index(dump):
            out = {}
            for m in dump.methods:
                out.setdefault(m.key, m)
            return out

        def in_scope(dump):
            if not a.cls:
                return None
            classes = set()
            for q in a.cls:
                classes.update(dump.match_classes(q))
            return classes

        old_idx, new_idx = index(old_dump), index(new_dump)
        old_scope, new_scope = in_scope(old_dump), in_scope(new_dump)
        if a.cls and not (old_scope or new_scope):
            die("지정한 클래스를 두 dump.cs 어디에서도 찾지 못했습니다: " + ", ".join(a.cls))
        if old_scope is not None:
            old_idx = {k: m for k, m in old_idx.items() if m.cls in old_scope}
            new_idx = {k: m for k, m in new_idx.items() if m.cls in new_scope}
        old_classes = {c for c in old_dump.classes if old_scope is None or c in old_scope}
        new_classes = {c for c in new_dump.classes if new_scope is None or c in new_scope}

        added = sorted(k for k in new_idx if k not in old_idx)
        removed = sorted(k for k in old_idx if k not in new_idx)
        common = sorted(k for k in old_idx if k in new_idx)
        changed, moved, same = [], 0, 0
        compared = bool(old_t and new_t)
        if compared:
            need_capstone()
            md_old, md_new = disassembler(old_t.arch), disassembler(new_t.arch)
            cache_old, cache_new = {}, {}
            note(f"공통 메서드 {len(common)}개의 내용을 비교합니다 …")
            for i, k in enumerate(common):
                if i and i % 20000 == 0:
                    note(f"  {i}/{len(common)} …")
                o, n = old_idx[k], new_idx[k]
                if o.rva not in cache_old:
                    cache_old[o.rva] = body_hash(old_t, md_old, o.rva, old_dump.end_of(o.rva, MAX_DIFF_FUNC))
                if n.rva not in cache_new:
                    cache_new[n.rva] = body_hash(new_t, md_new, n.rva, new_dump.end_of(n.rva, MAX_DIFF_FUNC))
                if cache_old[o.rva] != cache_new[n.rva]:
                    changed.append(k)
                elif o.rva != n.rva:
                    moved += 1
                else:
                    same += 1

    lines = [f"; il2cpp_scan diff {VERSION}",
             f"; 이전: {os.path.abspath(a.old_dump)}", f"; 이후: {os.path.abspath(a.new_dump)}"]
    if a.cls:
        lines.append("; 범위: " + ", ".join(a.cls))
    summary = [f"  클래스: 추가 {len(new_classes - old_classes)}, 삭제 {len(old_classes - new_classes)}",
               f"  메서드: 추가 {len(added)}, 삭제 {len(removed)}, 공통 {len(common)}"]
    if compared:
        summary.append(f"  공통 메서드 중 내용 바뀜 {len(changed)}, 위치만 바뀜 {moved}, 그대로 {same}")
    else:
        summary.append("  (바이너리를 주지 않아 내용 비교는 하지 않았습니다)")
    lines += [";" + s for s in summary] + [""]

    def section(title, items):
        lines.append(f"## {title} ({len(items)})")
        lines.extend(f"  {x}" for x in items)
        lines.append("")

    section("추가된 클래스", sorted(new_classes - old_classes))
    section("삭제된 클래스", sorted(old_classes - new_classes))
    if compared:
        section("내용이 바뀐 메서드", [f"{k}    ({old_idx[k].rva:#x} → {new_idx[k].rva:#x})" for k in changed])
    section("추가된 메서드", [f"{k}    ({new_idx[k].rva:#x})" for k in added])
    section("삭제된 메서드", [f"{k}    ({old_idx[k].rva:#x})" for k in removed])
    if compared:
        lines.append("; '내용이 바뀐' 판정은 분기 대상과 데이터 참조를 이름으로 바꾼 명령열을 비교합니다. "
                     "script.json을 주지 않으면 문자열 · TypeInfo 참조 변화는 '?'로 가려져 보이지 않습니다.")
    preview = [f"  바뀐 메서드: {k}" for k in changed[:20]]
    write_report(lines, a.out, summary + preview)


# ───────────────────────── main ─────────────────────────

def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass
    ap = argparse.ArgumentParser(description="IL2CPP 코드 검색: 호출자 · 필드 접근 · 버전 비교 (ARM64 · x64, ELF · Mach-O · PE)")
    ap.add_argument("--version", action="store_true", help="버전과 capstone 설치 여부 출력")
    sub = ap.add_subparsers(dest="command")

    def common(p):
        p.add_argument("--binary", required=True, help="GameAssembly.dll · libil2cpp.so · UnityFramework")
        p.add_argument("--dump", required=True, help="Il2CppDumper dump.cs")
        p.add_argument("--script-json", help="Il2CppDumper script.json (선택: 문자열 · TypeInfo 이름)")
        p.add_argument("--arch", choices=["arm64", "x64"], default="arm64", help="유니버설 Mach-O에서 고를 아키텍처")
        p.add_argument("--out", help="결과 파일 (없으면 화면에 출력)")

    p = sub.add_parser("callers", help="누가 이 메서드를 부르나")
    common(p)
    p.add_argument("--method", action="append", default=[], help="Class::Method (오버로드는 모두 포함, 반복 가능)")
    p.add_argument("--rva", action="append", default=[], help="대상 RVA (16진수, 반복 가능)")

    p = sub.add_parser("fields", help="누가 이 필드를 읽고 쓰나")
    common(p)
    p.add_argument("--class", dest="cls", required=True, help="필드가 있는 클래스")
    p.add_argument("--field", help="필드 이름 (자동 프로퍼티는 프로퍼티 이름도 가능)")
    p.add_argument("--offset", help="필드 이름 대신 오프셋 (16진수)")
    p.add_argument("--scan-class", action="append", default=[], help="함께 훑을 클래스 (반복 가능)")
    p.add_argument("--all", action="store_true", help="게임 전체 메서드를 훑기 (느림)")

    p = sub.add_parser("diff", help="두 게임 버전 비교")
    for side in ("old", "new"):
        p.add_argument(f"--{side}-dump", required=True, help=f"{side} 버전 dump.cs")
        p.add_argument(f"--{side}-binary", help=f"{side} 버전 바이너리 (주면 메서드 내용까지 비교)")
        p.add_argument(f"--{side}-script-json", help=f"{side} 버전 script.json (선택)")
    p.add_argument("--class", dest="cls", action="append", default=[], help="이 클래스만 비교 (반복 가능)")
    p.add_argument("--arch", choices=["arm64", "x64"], default="arm64", help="유니버설 Mach-O에서 고를 아키텍처")
    p.add_argument("--out", help="결과 파일 (없으면 화면에 출력)")

    a = ap.parse_args()
    if a.version:
        try:
            import capstone
            cap = f"capstone {capstone.__version__}"
        except ImportError:
            cap = "capstone 없음 — pip install capstone 필요"
        print(f"il2cpp_scan {VERSION} (Python {sys.version.split()[0]}, {cap})")
        return
    if a.command == "callers":
        cmd_callers(a)
    elif a.command == "fields":
        cmd_fields(a)
    elif a.command == "diff":
        if bool(a.old_binary) != bool(a.new_binary):
            die("내용 비교에는 --old-binary 와 --new-binary 가 둘 다 필요합니다.")
        cmd_diff(a)
    else:
        ap.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()

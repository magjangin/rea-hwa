#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
aob_scan — PE · ELF · Mach-O (x64 / ARM64) AOB(바이트 패턴) 자동 생성 · 스캔 · 버전 간 검증기.

게임 업데이트로 RVA가 바뀌어도 함수나 패치 위치를 안정적으로 재탐색할 수 있도록,
상대 분기(call/jmp/bl)와 RIP/PC 상대 오프셋을 자동 와일드카드(??) 처리한 IDA 스타일 AOB 패턴을 만들고
바이너리 전체에서 유일하게 매칭되는지 검증합니다.

  make    특정 RVA 또는 IL2CPP 메서드에서 유일 매칭 AOB 패턴을 자동 생성합니다.
  scan    AOB 패턴(예: "48 89 5C 24 ?? E8 ?? ?? ?? ??")을 바이너리에서 고속 검색합니다.
  verify  구버전 바이너리에서 AOB를 생성하고 신버전 바이너리에서 새 RVA 매칭을 검증합니다.

사용 예:
  aob_scan make   --binary GameAssembly.dll --script-json script.json --method "ScoreManager::AddScore"
  aob_scan scan   --binary GameAssembly.dll --pattern "48 89 5C 24 08 E8 ?? ?? ?? ??"
  aob_scan verify --old-binary old\\GameAssembly.dll --old-script-json old\\script.json \\
                  --method "ScoreManager::AddScore" --new-binary new\\GameAssembly.dll
"""

import argparse
import bisect
import contextlib
import json
import mmap
import os
import struct
import sys

VERSION = "1.0"
CPU_ARM64, CPU_X86_64 = 0x0100000C, 0x01000007


def die(msg, code=1):
    print(f"[aob_scan] 오류: {msg}", file=sys.stderr)
    sys.exit(code)


def need_capstone():
    try:
        import capstone  # noqa: F401
        return capstone
    except ImportError:
        die("AOB 자동 생성(make/verify)에는 capstone이 필요합니다: pip install capstone")


# ───────────────────────── 바이너리 파서 (PE / ELF / Mach-O) ─────────────────────────

@contextlib.contextmanager
def open_binary_mmap(path):
    if not os.path.isfile(path):
        die(f"바이너리 파일이 없습니다: {path}")
    if os.path.getsize(path) < 4:
        die(f"지원하지 않는 바이너리입니다: {path}")
    with open(path, "rb") as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            yield mm


class BinaryImage:
    """PE · ELF · Mach-O의 아키텍처, 베이스 주소, 섹션 매핑(RVA <-> 파일 오프셋) 제공."""

    def __init__(self, mm, want_arch=None):
        self.mm = mm
        self.size = len(mm)
        self.fmt = None
        self.arch = None
        self.base = 0
        self.slice_off = 0
        # sections: list of (name, rva, vsize, foff, fsize, is_exec)
        self.sections = []
        self._parse(want_arch)

    def _parse(self, want_arch):
        mm = self.mm
        if mm[:2] == b"MZ":
            self._parse_pe()
        elif mm[:4] == b"\x7fELF":
            self._parse_elf()
        else:
            self._parse_macho(want_arch)

    def _parse_pe(self):
        mm = self.mm
        if self.size < 0x40:
            die("PE 헤더가 잘렸습니다.")
        pe = struct.unpack_from("<I", mm, 0x3C)[0]
        if pe + 24 > self.size or mm[pe:pe + 4] != b"PE\0\0":
            die("유효한 PE 시그니처가 아닙니다.")
        machine, nsec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", mm, pe + 4)
        self.arch = {0x8664: "x64", 0xAA64: "arm64"}.get(machine)
        if not self.arch:
            die(f"지원하지 않는 PE 아키텍처입니다: 0x{machine:x}")
        self.fmt = "PE"
        opt = pe + 24
        if opt + opt_sz > self.size or opt_sz < 2:
            die("PE Optional Header가 잘렸습니다.")
        magic = struct.unpack_from("<H", mm, opt)[0]
        if magic == 0x20B and opt_sz >= 32:
            self.base = struct.unpack_from("<Q", mm, opt + 24)[0]
        elif magic == 0x10B and opt_sz >= 32:
            self.base = struct.unpack_from("<I", mm, opt + 28)[0]
        else:
            die("PE Optional Header가 손상되었거나 지원하지 않는 형식입니다.")
        sec_off = opt + opt_sz
        for i in range(nsec):
            off = sec_off + i * 40
            if off + 40 > self.size:
                break
            name_b, vsz, va, rsz, rptr, _, _, _, _, chars = struct.unpack_from("<8sIIIIIIHHI", mm, off)
            name = name_b.rstrip(b"\x00").decode("ascii", errors="replace")
            is_exec = bool(chars & 0x20000000)
            if rsz > 0 and rptr < self.size:
                self.sections.append((name, va, vsz or rsz, rptr, min(rsz, self.size - rptr), is_exec))

    def _parse_elf(self):
        mm = self.mm
        if self.size < 64 or mm[4] != 2 or mm[5] != 1:
            die("64비트 리틀엔디안 ELF만 지원합니다.")
        machine = struct.unpack_from("<H", mm, 0x12)[0]
        self.arch = {62: "x64", 183: "arm64"}.get(machine)
        if not self.arch:
            die(f"지원하지 않는 ELF 아키텍처입니다: {machine}")
        self.fmt = "ELF"
        self.base = 0
        e_phoff = struct.unpack_from("<Q", mm, 0x20)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", mm, 0x36)
        # PT_LOAD 세그먼트를 섹션처럼 매핑
        if e_phentsize >= 56:
            for i in range(e_phnum):
                off = e_phoff + i * e_phentsize
                if off + 56 > self.size:
                    break
                p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", mm, off)
                if p_type == 1 and p_filesz > 0 and p_offset < self.size:
                    is_exec = bool(p_flags & 1)
                    self.sections.append((f"LOAD_{i}", p_vaddr, p_memsz, p_offset, min(p_filesz, self.size - p_offset), is_exec))
        # 프로그램 헤더가 없는 미니 테스트 ELF 폴백
        if not self.sections:
            self.sections.append(("RAW", 0, self.size, 0, self.size, True))

    def _parse_macho(self, want_arch):
        mm = self.mm
        if self.size < 32:
            die("PE · ELF · Mach-O가 아닙니다.")
        magic_be = struct.unpack_from(">I", mm, 0)[0]
        slice_off = 0
        if magic_be in (0xCAFEBABE, 0xCAFEBABF):
            n = struct.unpack_from(">I", mm, 4)[0]
            esz = 20 if magic_be == 0xCAFEBABE else 32
            if n == 0 or n > 32 or 8 + n * esz > self.size:
                die("Fat Mach-O 헤더가 손상되었습니다.")
            chosen = None
            for i in range(n):
                pos = 8 + i * esz
                if magic_be == 0xCAFEBABE:
                    cpu, _, off, sz, _ = struct.unpack_from(">iiIII", mm, pos)
                else:
                    cpu, _, off, sz, _, _ = struct.unpack_from(">iiQQII", mm, pos)
                cpu &= 0xFFFFFFFF
                a = {CPU_ARM64: "arm64", CPU_X86_64: "x64"}.get(cpu)
                if a and (want_arch is None or a == want_arch):
                    chosen = (a, off)
                    if a == "arm64" and want_arch is None:
                        break
            if not chosen:
                die("Fat Mach-O에서 지원하는 아키텍처를 찾지 못했습니다.")
            self.arch, slice_off = chosen
        else:
            magic_le = struct.unpack_from("<I", mm, 0)[0]
            if magic_le != 0xFEEDFACF:
                die("지원하지 않는 바이너리 형식입니다 (PE · ELF · 64비트 Mach-O 지원).")
            cpu = struct.unpack_from("<I", mm, 4)[0]
            self.arch = {CPU_ARM64: "arm64", CPU_X86_64: "x64"}.get(cpu)
            if not self.arch:
                die(f"지원하지 않는 Mach-O 아키텍처입니다: 0x{cpu:x}")

        self.fmt = "Mach-O"
        self.slice_off = slice_off
        ncmds = struct.unpack_from("<I", mm, slice_off + 16)[0]
        pos = slice_off + 32
        for _ in range(ncmds):
            if pos + 8 > self.size:
                break
            cmd, cmdsize = struct.unpack_from("<II", mm, pos)
            if cmdsize < 8 or pos + cmdsize > self.size:
                break
            if cmd == 0x19 and cmdsize >= 72:  # LC_SEGMENT_64
                segname, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _ = struct.unpack_from(
                    "<16sQQQQIIII", mm, pos + 8
                )
                sname = segname.rstrip(b"\x00").decode("ascii", errors="replace")
                if sname == "__TEXT":
                    self.base = vmaddr
                sec_foff = slice_off + fileoff
                if filesize > 0 and sec_foff < self.size:
                    is_exec = bool(initprot & 4)
                    self.sections.append((sname, vmaddr - self.base, vmsize, sec_foff, min(filesize, self.size - sec_foff), is_exec))
            pos += cmdsize
        if not self.sections:
            self.sections.append(("RAW", 0, self.size - slice_off, slice_off, self.size - slice_off, True))

    def rva_to_offset(self, rva):
        for _, sva, svsz, foff, fsz, _ in self.sections:
            if sva <= rva < sva + fsz:
                return foff + (rva - sva)
        # 매칭 실패 시 ELF 단순 매핑 폴백
        if self.fmt == "ELF" and 0 <= rva < self.size:
            return rva
        return None

    def offset_to_rva(self, foff):
        for _, sva, _, sfoff, fsz, _ in self.sections:
            if sfoff <= foff < sfoff + fsz:
                return sva + (foff - sfoff)
        return None

    def exec_ranges(self):
        ranges = [(foff, foff + fsz, sva) for _, sva, _, foff, fsz, is_exec in self.sections if is_exec and fsz > 0]
        if not ranges:
            ranges = [(foff, foff + fsz, sva) for _, sva, _, foff, fsz, _ in self.sections if fsz > 0]
        return ranges

    def all_ranges(self):
        return [(foff, foff + fsz, sva) for _, sva, _, foff, fsz, _ in self.sections if fsz > 0]


# ───────────────────────── script.json 보조 ─────────────────────────

def load_script_methods(path):
    """script.json에서 (rva_list, rva->name, name->rva) 로드."""
    if not os.path.isfile(path):
        die(f"script.json 파일이 없습니다: {path}")
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        data = json.load(f)
    by_rva = {}
    by_name = {}
    for item in data.get("ScriptMethod", []):
        addr = item.get("Address")
        name = item.get("Name")
        if addr is None or not name:
            continue
        by_rva.setdefault(addr, []).append(name)
        by_name[name] = addr
        # Class::Method 편의 별칭도 등록
        if "$$" in name:
            by_name[name.replace("$$", "::", 1)] = addr
    sorted_rvas = sorted(by_rva.keys())
    return sorted_rvas, by_rva, by_name


def lookup_method_owner(rva, sorted_rvas, by_rva):
    if not sorted_rvas:
        return None
    i = bisect.bisect_right(sorted_rvas, rva) - 1
    if i < 0:
        return None
    base_rva = sorted_rvas[i]
    delta = rva - base_rva
    names = by_rva[base_rva]
    label = names[0] if len(names) == 1 else f"{names[0]} (+{len(names) - 1})"
    return f"{label}+0x{delta:x}" if delta else label


def resolve_target_rva(rva_arg, script_json_path, method_arg):
    if rva_arg is not None:
        try:
            rva = int(rva_arg, 0)
        except ValueError:
            die(f"RVA 형식이 잘못되었습니다: {rva_arg} (예: 0x104000)")
        if rva < 0:
            die(f"RVA 값은 음수일 수 없습니다: {rva_arg}")
        return rva, None
    if not script_json_path or not method_arg:
        die("--rva 또는 (--script-json + --method)를 지정하세요.")
    _, _, by_name = load_script_methods(script_json_path)
    q = method_arg.strip()
    if q in by_name:
        return by_name[q], q
    q_alt = q.replace("::", "$$", 1)
    if q_alt in by_name:
        return by_name[q_alt], q_alt
    # 부분 매칭 시도
    cands = [k for k in by_name if q.lower() in k.lower() and "::" not in k][:10]
    hint = f" 후보: {', '.join(cands)}" if cands else ""
    die(f"script.json에서 메서드를 찾을 수 없습니다: {q}.{hint}")


# ───────────────────────── 패턴 파싱 · 고속 스캔 ─────────────────────────

def parse_pattern(pat_str):
    """'48 89 ?? E8 ? ? ? ?' -> list[int | None]"""
    tokens = pat_str.strip().split()
    if not tokens:
        die("AOB 패턴이 비어 있습니다.")
    out = []
    for tok in tokens:
        if tok in ("?", "??", "**", "*"):
            out.append(None)
        else:
            if len(tok) != 2:
                die(f"잘못된 패턴 토큰입니다 (2자리 16진수 또는 ??): '{tok}'")
            try:
                out.append(int(tok, 16))
            except ValueError:
                die(f"잘못된 16진수 바이트입니다: '{tok}'")
    if all(b is None for b in out):
        die("패턴에 고정 바이트가 최소 1개 이상 있어야 합니다.")
    return out


def format_pattern(pat):
    return " ".join("??" if b is None else f"{b:02X}" for b in pat)


def find_longest_anchor(pat):
    """패턴에서 가장 긴 연속 고정 바이트 (start_idx, bytes_obj) 반환."""
    best_s, best_len = 0, 0
    cur_s, cur_len = 0, 0
    for i, b in enumerate(pat):
        if b is not None:
            if cur_len == 0:
                cur_s = i
            cur_len += 1
            if cur_len > best_len:
                best_s, best_len = cur_s, cur_len
        else:
            cur_len = 0
    anchor = bytes(pat[best_s:best_s + best_len])
    return best_s, anchor


def scan_pattern_in_ranges(mm, pat, ranges, max_hits=100):
    """앵커 점프 기반 초고속 와일드카드 스캔. [(foff, rva), ...] 반환."""
    plen = len(pat)
    anchor_off, anchor = find_longest_anchor(pat)
    # 검증할 (idx, byte) 쌍 — 앵커 외 바이트만
    checks = [
        (i, b) for i, b in enumerate(pat)
        if b is not None and not (anchor_off <= i < anchor_off + len(anchor))
    ]
    hits = []
    alen = len(anchor)
    for start, end, sec_rva in ranges:
        pos = start + anchor_off
        limit = end - (plen - anchor_off) + 1
        find_end = end - (plen - anchor_off - alen)
        while pos < limit:
            found = mm.find(anchor, pos, find_end)
            if found == -1:
                break
            cand = found - anchor_off
            if cand >= start and cand + plen <= end:
                ok = True
                for idx, val in checks:
                    if mm[cand + idx] != val:
                        ok = False
                        break
                if ok:
                    hits.append((cand, sec_rva + (cand - start)))
                    if max_hits and len(hits) >= max_hits:
                        return hits
            pos = found + 1
    return hits


# ───────────────────────── 명령어 기반 자동 와일드카드 생성 ─────────────────────────

def mask_instruction_x64(insn, mask_all_disp=False):
    """x64 명령어 1개의 바이트 중 상대 주소/분기 오프셋을 None(??)으로 마스킹."""
    raw = list(insn.bytes)
    n = len(raw)
    mnem = insn.mnemonic

    # 1. 상대 분기/호출 (call rel32, jmp rel8/32, jcc rel8/32)
    is_rel_branch = (
        mnem in ("call", "jmp", "loop", "loope", "loopne", "jrcxz", "jecxz")
        or mnem.startswith("j")
    )
    if is_rel_branch:
        # 레지스터/메모리 간접 분기가 아닌 경우 (imm 오퍼랜드)
        if hasattr(insn, "imm_offset") and insn.imm_offset and insn.imm_size:
            for i in range(insn.imm_offset, min(n, insn.imm_offset + insn.imm_size)):
                raw[i] = None
            return raw
        # capstone detail fallback: E8/E9 (rel32), 0F 8x (jcc rel32)
        if n == 5 and raw[0] in (0xE8, 0xE9):
            return [raw[0], None, None, None, None]
        if n == 6 and raw[0] == 0x0F and 0x80 <= raw[1] <= 0x8F:
            return [raw[0], raw[1], None, None, None, None]
        if n == 2 and (raw[0] == 0xEB or 0x70 <= raw[0] <= 0x7F):
            return [raw[0], None]

    # 2. RIP-relative 메모리 접근 ([rip + disp32]) 또는 --mask-disp 시 모든 disp
    disp_off = getattr(insn, "disp_offset", 0)
    disp_sz = getattr(insn, "disp_size", 0)
    if disp_off and disp_sz:
        uses_rip = "rip" in insn.op_str
        if uses_rip or mask_all_disp or disp_sz >= 4:
            for i in range(disp_off, min(n, disp_off + disp_sz)):
                raw[i] = None

    # 3. 64비트 절대 주소 mov reg, imm64
    imm_off = getattr(insn, "imm_offset", 0)
    imm_sz = getattr(insn, "imm_size", 0)
    if imm_off and imm_sz == 8:
        for i in range(imm_off, min(n, imm_off + imm_sz)):
            raw[i] = None

    return raw


def mask_instruction_arm64(insn):
    """ARM64 명령어(4바이트 고정) 중 PC 상대 오프셋/분기 바이트를 마스킹."""
    raw = list(insn.bytes)
    if len(raw) != 4:
        return raw
    mnem = insn.mnemonic
    # b / bl: 하위 26비트가 오프셋 -> 바이트 0, 1, 2 마스킹 (상위 바이트의 opcode 비트는 유지)
    if mnem in ("b", "bl"):
        return [None, None, None, raw[3]]
    # adrp / adr: 페이지/PC 오프셋이 여러 비트에 분산 -> 전체 마스킹
    if mnem in ("adrp", "adr"):
        return [None, None, None, None]
    # 조건 분기 / cbz / cbnz / tbz / tbnz: 오프셋이 바이트 0~2에 걸침
    if mnem.startswith("b.") or mnem in ("cbz", "cbnz", "tbz", "tbnz"):
        return [None, None, None, raw[3]]
    # PC-relative literal ldr: ldr x0, #0x... (op_str에 '[' 없이 '#0x'만)
    if mnem in ("ldr", "ldrsw") and "[" not in insn.op_str and "#" in insn.op_str:
        return [None, None, None, raw[3]]
    return raw


def generate_unique_aob(img, rva, min_bytes=16, max_bytes=64, mask_all_disp=False, scan_all=False):
    if min_bytes <= 0 or max_bytes < min_bytes:
        die(f"--min-bytes({min_bytes})는 1 이상이고 --max-bytes({max_bytes}) 이하 여야 합니다.")
    cs = need_capstone()
    foff = img.rva_to_offset(rva)
    if foff is None:
        die(f"RVA 0x{rva:x}에 해당하는 파일 오프셋을 찾을 수 없습니다.")

    read_len = min(max_bytes + 16, img.size - foff)
    if read_len < 4:
        die(f"RVA 0x{rva:x} 위치의 코드가 너무 짧습니다.")

    code = img.mm[foff:foff + read_len]
    if img.arch == "x64":
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    else:
        md = cs.Cs(cs.CS_ARCH_ARM64, cs.CS_MODE_ARM)
    md.detail = True

    insns = list(md.disasm(code, img.base + rva))
    if not insns:
        die(f"RVA 0x{rva:x} 위치에서 명령어를 디스어셈블할 수 없습니다.")

    ranges = img.all_ranges() if scan_all else img.exec_ranges()
    pat = []
    used_insns = []
    last_hits = []

    for insn in insns:
        masked = mask_instruction_x64(insn, mask_all_disp) if img.arch == "x64" else mask_instruction_arm64(insn)
        if len(pat) + len(masked) > max_bytes and len(pat) >= min_bytes:
            break
        pat.extend(masked)
        used_insns.append(f"0x{insn.address:x}: {insn.mnemonic} {insn.op_str}".rstrip())

        if len(pat) >= min_bytes and any(b is not None for b in pat):
            last_hits = scan_pattern_in_ranges(img.mm, pat, ranges, max_hits=5)
            if len(last_hits) == 1:
                return pat, last_hits, used_insns

    # max_bytes 도달 후 최종 검증
    if any(b is not None for b in pat):
        last_hits = scan_pattern_in_ranges(img.mm, pat, ranges, max_hits=10)
    return pat, last_hits, used_insns


# ───────────────────────── 서브커맨드 ─────────────────────────

def cmd_make(args):
    rva, method_label = resolve_target_rva(args.rva, args.script_json, args.method)
    with open_binary_mmap(args.binary) as mm:
        img = BinaryImage(mm, args.arch)
        pat, hits, insns = generate_unique_aob(
            img, rva,
            min_bytes=args.min_bytes,
            max_bytes=args.max_bytes,
            mask_all_disp=args.mask_disp,
            scan_all=args.all_sections,
        )
        pat_str = format_pattern(pat)
        unique = len(hits) == 1
        fixed_cnt = sum(1 for b in pat if b is not None)

        if args.json:
            return json.dumps({
                "binary": os.path.abspath(args.binary),
                "format": img.fmt,
                "arch": img.arch,
                "method": method_label,
                "rva": f"0x{rva:x}",
                "va": f"0x{img.base + rva:x}",
                "pattern": pat_str,
                "length": len(pat),
                "fixed_bytes": fixed_cnt,
                "unique": unique,
                "match_count": len(hits),
                "instructions": insns,
            }, ensure_ascii=False, indent=2)

        status = "유일 매칭 (1건)" if unique else f"비유일 매칭 ({len(hits)}건 이상 — --max-bytes 증가 권장)"
        lines = [
            f"=== AOB 패턴 생성 ({img.fmt} / {img.arch}) ===",
            f"대상: {method_label + ' ' if method_label else ''}RVA=0x{rva:x} (VA=0x{img.base + rva:x})",
            f"패턴 ({len(pat)}B, 고정 {fixed_cnt}B): {pat_str}",
            f"검증: {status}",
            "포함 명령어:",
        ]
        for line in insns:
            lines.append(f"  {line}")
        return "\n".join(lines)


def cmd_scan(args):
    pat = parse_pattern(args.pattern)
    sorted_rvas, by_rva = ([], {})
    if args.script_json:
        sorted_rvas, by_rva, _ = load_script_methods(args.script_json)

    with open_binary_mmap(args.binary) as mm:
        img = BinaryImage(mm, args.arch)
        ranges = img.all_ranges() if args.all_sections else img.exec_ranges()
        hits = scan_pattern_in_ranges(img.mm, pat, ranges, max_hits=args.limit)

        items = []
        for foff, rva in hits:
            owner = lookup_method_owner(rva, sorted_rvas, by_rva) if sorted_rvas else None
            items.append({
                "offset": f"0x{foff:x}",
                "rva": f"0x{rva:x}",
                "va": f"0x{img.base + rva:x}",
                "method": owner,
            })

        if args.json:
            return json.dumps({
                "binary": os.path.abspath(args.binary),
                "format": img.fmt,
                "arch": img.arch,
                "pattern": format_pattern(pat),
                "match_count": len(items),
                "truncated": bool(args.limit and len(items) >= args.limit),
                "matches": items,
            }, ensure_ascii=False, indent=2)

        lines = [
            f"=== AOB 스캔 결과 ({img.fmt} / {img.arch}) — {len(items)}건 ===",
            f"패턴: {format_pattern(pat)}",
        ]
        for it in items:
            m_part = f"  [{it['method']}]" if it["method"] else ""
            lines.append(f"  RVA={it['rva']}  VA={it['va']}  Offset={it['offset']}{m_part}")
        if not items:
            lines.append("  (매칭 없음)")
        return "\n".join(lines)


def cmd_verify(args):
    old_rva, method_label = resolve_target_rva(args.old_rva, args.old_script_json, args.method)

    with open_binary_mmap(args.old_binary) as old_mm:
        old_img = BinaryImage(old_mm, args.arch)
        pat, old_hits, insns = generate_unique_aob(
            old_img, old_rva,
            min_bytes=args.min_bytes,
            max_bytes=args.max_bytes,
            mask_all_disp=args.mask_disp,
            scan_all=args.all_sections,
        )

    new_sorted, new_by_rva = ([], {})
    if args.new_script_json:
        new_sorted, new_by_rva, _ = load_script_methods(args.new_script_json)

    with open_binary_mmap(args.new_binary) as new_mm:
        new_img = BinaryImage(new_mm, args.arch)
        ranges = new_img.all_ranges() if args.all_sections else new_img.exec_ranges()
        new_hits = scan_pattern_in_ranges(new_img.mm, pat, ranges, max_hits=10)
        new_base = new_img.base

    pat_str = format_pattern(pat)
    new_matches = []
    for foff, rva in new_hits:
        owner = lookup_method_owner(rva, new_sorted, new_by_rva) if new_sorted else None
        new_matches.append({
            "offset": f"0x{foff:x}",
            "rva": f"0x{rva:x}",
            "va": f"0x{new_base + rva:x}",
            "delta": rva - old_rva,
            "method": owner,
        })

    if len(new_matches) == 1:
        verdict = "matched_unique"
    elif len(new_matches) > 1:
        verdict = "matched_ambiguous"
    else:
        verdict = "not_found"

    if args.json:
        return json.dumps({
            "verdict": verdict,
            "method": method_label,
            "old_rva": f"0x{old_rva:x}",
            "old_unique": len(old_hits) == 1,
            "pattern": pat_str,
            "new_match_count": len(new_matches),
            "new_matches": new_matches,
        }, ensure_ascii=False, indent=2)

    verdict_ko = {
        "matched_unique": "성공 — 신버전에서 유일하게 매칭됨",
        "matched_ambiguous": f"주의 — 신버전에서 {len(new_matches)}건 중복 매칭됨",
        "not_found": "실패 — 신버전에서 매칭되지 않음 (함수 본문 변경 가능성)",
    }[verdict]

    lines = [
        f"=== AOB 버전 간 검증: {verdict_ko} ===",
        f"구버전: {method_label + ' ' if method_label else ''}RVA=0x{old_rva:x} (구버전 매칭 {len(old_hits)}건)",
        f"패턴 ({len(pat)}B): {pat_str}",
        "신버전 매칭:",
    ]
    if new_matches:
        for m in new_matches:
            sign = "+" if m["delta"] >= 0 else "-"
            m_part = f"  [{m['method']}]" if m["method"] else ""
            lines.append(f"  RVA={m['rva']} (이동 {sign}0x{abs(m['delta']):x})  VA={m['va']}{m_part}")
    else:
        lines.append("  (매칭 없음)")
    return "\n".join(lines)


# ───────────────────────── CLI ─────────────────────────

def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    ap = argparse.ArgumentParser(
        prog="aob_scan",
        description="PE · ELF · Mach-O (x64/ARM64) AOB 패턴 자동 생성 · 스캔 · 버전 간 검증기",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_common(p):
        p.add_argument("--arch", choices=("x64", "arm64"), help="Fat Mach-O 아키텍처 선택")
        p.add_argument("--all-sections", action="store_true", help="실행 섹션 외 모든 섹션도 스캔")
        p.add_argument("--json", action="store_true", help="JSON 형식으로 출력")
        p.add_argument("--out", help="결과 저장 파일 경로 (생략 시 stdout)")

    p_make = sub.add_parser("make", help="RVA 또는 IL2CPP 메서드에서 유일 매칭 AOB 자동 생성")
    add_common(p_make)
    p_make.add_argument("--binary", required=True, help="대상 바이너리 경로")
    p_make.add_argument("--rva", help="시작 RVA (예: 0x104000)")
    p_make.add_argument("--script-json", help="Il2CppDumper script.json (--method 사용 시)")
    p_make.add_argument("--method", help="메서드 이름 (예: ScoreManager::AddScore)")
    p_make.add_argument("--min-bytes", type=int, default=16, help="최소 패턴 바이트 수 (기본: 16)")
    p_make.add_argument("--max-bytes", type=int, default=64, help="최대 패턴 바이트 수 (기본: 64)")
    p_make.add_argument("--mask-disp", action="store_true", help="x64 모든 메모리 displacement도 ?? 마스킹")
    p_make.set_defaults(func=cmd_make)

    p_scan = sub.add_parser("scan", help="AOB 패턴으로 바이너리 고속 검색")
    add_common(p_scan)
    p_scan.add_argument("--binary", required=True, help="대상 바이너리 경로")
    p_scan.add_argument("--pattern", required=True, help='IDA 스타일 패턴 (예: "48 89 5C ?? E8 ?? ?? ?? ??")')
    p_scan.add_argument("--script-json", help="매칭 RVA에 IL2CPP 메서드 이름을 붙일 script.json (선택)")
    p_scan.add_argument("--limit", type=int, default=100, help="최대 결과 건수 (0=무제한, 기본: 100)")
    p_scan.set_defaults(func=cmd_scan)

    p_ver = sub.add_parser("verify", help="구버전 AOB 생성 후 신버전 바이너리에서 자동 매칭 검증")
    add_common(p_ver)
    p_ver.add_argument("--old-binary", required=True, help="구버전 바이너리 경로")
    p_ver.add_argument("--new-binary", required=True, help="신버전 바이너리 경로")
    p_ver.add_argument("--old-rva", help="구버전 대상 RVA")
    p_ver.add_argument("--old-script-json", help="구버전 script.json")
    p_ver.add_argument("--new-script-json", help="신버전 script.json (선택, 매칭 메서드명 표시용)")
    p_ver.add_argument("--method", help="대상 메서드 이름 (예: ScoreManager::AddScore)")
    p_ver.add_argument("--min-bytes", type=int, default=16, help="최소 패턴 바이트 수 (기본: 16)")
    p_ver.add_argument("--max-bytes", type=int, default=64, help="최대 패턴 바이트 수 (기본: 64)")
    p_ver.add_argument("--mask-disp", action="store_true", help="x64 모든 메모리 displacement도 ?? 마스킹")
    p_ver.set_defaults(func=cmd_verify)

    args = ap.parse_args()
    output = args.func(args)

    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(output + "\n")
        print(f"[aob_scan] 저장 완료: {args.out}", file=sys.stderr)
    else:
        print(output)


if __name__ == "__main__":
    main()

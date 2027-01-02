#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
native_scan — 비-Unity(C++ · Unreal 등) 대용량 PE · ELF · Mach-O 고속 스캐너.

script.json이나 dump.cs가 없는 대용량 네이티브 바이너리를 Ghidra에 통째로 열기 전에,
관심 있는 함수의 RVA(.pdata 기준)를 몇 초 안에 찾아 pe_slice.py에 넘길 수 있게 해줍니다.
외부 패키지 없이 Python 표준 라이브러리만으로 동작합니다.

  strings-xref  ASCII / UTF-16LE 문자열을 찾고, 코드 섹션에서 그 문자열을 참조하는 위치·함수를 추적합니다.
  imports       PE Import Table(IAT)을 조회하고, 지정 API를 call/jmp [rip+disp32]로 호출하는 위치·함수를 찾습니다.
  rtti          MSVC x64 RTTI(.?AVClass@@)에서 CompleteObjectLocator와 vtable · 가상 함수 RVA를 역추적합니다.

사용 예:
  native_scan strings-xref --binary Game.exe --pattern "SteamAPI|DLC|License" -i
  native_scan imports      --binary Game.exe --filter "CreateFile|WinHttp|Steam" -i --xrefs
  native_scan rtti         --binary Game.exe --pattern "Inventory|PlayerController" -i
"""

import argparse
import bisect
import contextlib
import json
import mmap
import os
import re
import struct
import sys

VERSION = "1.0"
CPU_ARM64, CPU_X86_64 = 0x0100000C, 0x01000007


def die(msg, code=1):
    print(f"[native_scan] 오류: {msg}", file=sys.stderr)
    sys.exit(code)


def note(msg):
    print(f"[native_scan] {msg}", file=sys.stderr)


@contextlib.contextmanager
def open_binary_mmap(path):
    if not os.path.isfile(path):
        die(f"바이너리 파일이 없습니다: {path}")
    if os.path.getsize(path) < 4:
        die(f"지원하지 않는 바이너리입니다: {path}")
    with open(path, "rb") as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            yield mm


# ───────────────────────── 바이너리 파서 ─────────────────────────

class NativeBinary:
    def __init__(self, mm, want_arch=None):
        self.mm = mm
        self.size = len(mm)
        self.fmt = None
        self.arch = None
        self.base = 0
        self.slice_off = 0
        # (name, rva, vsize, foff, fsize, is_exec)
        self.sections = []
        # PE 전용
        self.pdata_starts = []
        self.pdata_ends = []
        self.import_dir = (0, 0)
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
        if opt + opt_sz > self.size or opt_sz < 112:
            die("PE Optional Header가 잘렸습니다.")
        magic = struct.unpack_from("<H", mm, opt)[0]
        if magic != 0x20B:
            die("PE32+(64비트)만 지원합니다.")
        self.base = struct.unpack_from("<Q", mm, opt + 24)[0]
        num_dd = struct.unpack_from("<I", mm, opt + 108)[0]
        dd_base = opt + 112
        dd_end = min(self.size, opt + opt_sz)
        if num_dd > 1 and dd_base + 16 <= dd_end:
            self.import_dir = struct.unpack_from("<II", mm, dd_base + 8)
        pdata_dir = (0, 0)
        if num_dd > 3 and dd_base + 32 <= dd_end:
            pdata_dir = struct.unpack_from("<II", mm, dd_base + 24)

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

        if pdata_dir[0] and pdata_dir[1]:
            self._load_pdata(pdata_dir[0], pdata_dir[1])

    def _load_pdata(self, rva, size):
        foff = self.rva_to_offset(rva)
        if foff is None:
            return
        end = min(self.size, foff + size)
        pairs = []
        for pos in range(foff, end - 11, 12):
            b, e, _ = struct.unpack_from("<III", self.mm, pos)
            if b and e > b:
                pairs.append((b, e))
        pairs.sort()
        self.pdata_starts = [p[0] for p in pairs]
        self.pdata_ends = [p[1] for p in pairs]

    def _parse_elf(self):
        mm = self.mm
        if self.size < 64 or mm[4] != 2 or mm[5] != 1:
            die("64비트 리틀엔디안 ELF만 지원합니다.")
        machine = struct.unpack_from("<H", mm, 0x12)[0]
        self.arch = {62: "x64", 183: "arm64"}.get(machine)
        if not self.arch:
            die(f"지원하지 않는 ELF 아키텍처입니다: {machine}")
        self.fmt = "ELF"
        e_phoff = struct.unpack_from("<Q", mm, 0x20)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", mm, 0x36)
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            if off + 56 > self.size:
                break
            p_type, p_flags, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", mm, off)
            if p_type == 1 and p_filesz > 0 and p_offset < self.size:
                self.sections.append((f"LOAD_{i}", p_vaddr, p_memsz, p_offset, min(p_filesz, self.size - p_offset), bool(p_flags & 1)))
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
                a = {CPU_ARM64: "arm64", CPU_X86_64: "x64"}.get(cpu & 0xFFFFFFFF)
                if a and (want_arch is None or a == want_arch):
                    chosen = (a, off)
                    if a == "arm64" and want_arch is None:
                        break
            if not chosen:
                die("Fat Mach-O에서 지원하는 아키텍처를 찾지 못했습니다.")
            self.arch, slice_off = chosen
        else:
            if struct.unpack_from("<I", mm, 0)[0] != 0xFEEDFACF:
                die("지원하지 않는 바이너리 형식입니다.")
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
            if cmd == 0x19:
                segname, vmaddr, vmsize, fileoff, filesize, _, initprot, _, _ = struct.unpack_from("<16sQQQQIIII", mm, pos + 8)
                sname = segname.rstrip(b"\x00").decode("ascii", errors="replace")
                if sname == "__TEXT":
                    self.base = vmaddr
                sec_foff = slice_off + fileoff
                if filesize > 0 and sec_foff < self.size:
                    self.sections.append((sname, vmaddr - self.base, vmsize, sec_foff, min(filesize, self.size - sec_foff), bool(initprot & 4)))
            pos += cmdsize
        if not self.sections:
            self.sections.append(("RAW", 0, self.size - slice_off, slice_off, self.size - slice_off, True))

    def rva_to_offset(self, rva):
        for _, sva, _, foff, fsz, _ in self.sections:
            if sva <= rva < sva + fsz:
                return foff + (rva - sva)
        return None

    def is_exec_rva(self, rva):
        for _, sva, svsz, _, _, is_exec in self.sections:
            if is_exec and sva <= rva < sva + svsz:
                return True
        return False

    def containing_func(self, rva):
        """PE .pdata 기준 소속 함수 (start_rva, end_rva) 반환, 없으면 None."""
        if not self.pdata_starts:
            return None
        i = bisect.bisect_right(self.pdata_starts, rva) - 1
        if i >= 0 and rva < self.pdata_ends[i]:
            return self.pdata_starts[i], self.pdata_ends[i]
        return None

    def read_cstr(self, foff, max_len=256):
        end = self.mm.find(b"\x00", foff, min(self.size, foff + max_len))
        if end == -1:
            end = min(self.size, foff + max_len)
        return self.mm[foff:end].decode("ascii", errors="replace")

    def exec_sections(self):
        res = [s for s in self.sections if s[5] and s[4] > 0]
        return res if res else [s for s in self.sections if s[4] > 0]

    def data_sections(self):
        res = [s for s in self.sections if not s[5] and s[4] > 0]
        return res if res else [s for s in self.sections if s[4] > 0]


# ───────────────────────── Xref 스캐너 (x64 / ARM64) ─────────────────────────

def scan_x64_rip_xrefs(bin_img, target_rvas, opcodes_only=None, max_hits=500):
    """
    x64 실행 섹션에서 target_rvas를 RIP-relative로 참조하는 명령어 탐색.
    opcodes_only가 None이면 lea/mov 등 일반 RIP-relative(ModRM mod=00, rm=101) 스캔,
    b"\\xFF\\x15" / b"\\xFF\\x25" 목록이면 call/jmp [rip+disp32]만 고속 스캔.
    반환: list[(insn_rva, target_rva, kind)]
    """
    if not target_rvas:
        return []
    mm = bin_img.mm
    target_set = set(target_rvas)
    min_t, max_t = min(target_set), max(target_set)
    hits = []

    if opcodes_only is not None:
        # FF 15 (call [rip+disp32]) / FF 25 (jmp [rip+disp32]) 등 2바이트 프리픽스 고속 검색
        for _, sva, _, foff, fsz, _ in bin_img.exec_sections():
            end = foff + fsz
            for prefix, kind in opcodes_only:
                plen = len(prefix)
                limit = end - plen - 4
                pos = foff
                while pos <= limit:
                    idx = mm.find(prefix, pos, end - 4)
                    if idx == -1 or idx > limit:
                        break
                    disp = struct.unpack_from("<i", mm, idx + plen)[0]
                    insn_rva = sva + (idx - foff)
                    next_rva = insn_rva + plen + 4
                    tgt = next_rva + disp
                    if tgt in target_set:
                        hits.append((insn_rva, tgt, kind))
                        if max_hits and len(hits) >= max_hits:
                            return hits
                    pos = idx + 1
        return hits

    # 일반 x64 RIP-relative lea/mov 스캔:
    # 대표 패턴: [48|4C] 8D <modrm_rip> <disp32> (lea reg, [rip+disp32])
    #            [48|4C] 8B <modrm_rip> <disp32> (mov reg, [rip+disp32])
    #            8D <modrm_rip> <disp32>         (32-bit lea)
    lea_mov_re = re.compile(rb"[\x48\x4c]?[\x8d\x8b][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
    for _, sva, _, foff, fsz, _ in bin_img.exec_sections():
        end = foff + fsz
        for m in lea_mov_re.finditer(mm, foff, end):
            e = m.end()
            if e + 4 > end:
                continue
            disp = struct.unpack_from("<i", mm, e)[0]
            insn_rva = sva + (m.start() - foff)
            next_rva = sva + (e - foff) + 4
            tgt = next_rva + disp
            if min_t <= tgt <= max_t and tgt in target_set:
                op = mm[e - 2]
                kind = "lea" if op == 0x8D else "mov"
                hits.append((insn_rva, tgt, kind))
                if max_hits and len(hits) >= max_hits:
                    return hits
    return hits


def scan_arm64_adrp_xrefs(bin_img, target_rvas, max_hits=500):
    """ARM64 실행 섹션에서 ADRP + ADD/LDR 쌍으로 target_rvas를 참조하는 위치 스캔."""
    if not target_rvas:
        return []
    mm = bin_img.mm
    target_set = set(target_rvas)
    target_pages = {r & ~0xFFF for r in target_set}
    hits = []

    for _, sva, _, foff, fsz, _ in bin_img.exec_sections():
        n_insns = fsz // 4
        with memoryview(mm) as mv, mv[foff:foff + n_insns * 4] as sub, sub.cast("I") as words:
            for i in range(n_insns):
                w = words[i]
                # ADRP: bit31=1, bits[28:24]=10000 -> (w & 0x9F000000) == 0x90000000
                if (w & 0x9F000000) != 0x90000000:
                    continue
                immlo = (w >> 29) & 0x3
                immhi = (w >> 5) & 0x7FFFF
                imm = (immhi << 2) | immlo
                if imm & (1 << 20):
                    imm -= (1 << 21)
                pc = sva + i * 4
                page = (pc & ~0xFFF) + (imm << 12)
                if page not in target_pages:
                    continue
                rd = w & 0x1F
                # 뒤 최대 8개 명령어에서 ADD X?, Xrd, #imm12 확인
                for j in range(i + 1, min(n_insns, i + 9)):
                    w2 = words[j]
                    # ADD (immediate, 64-bit): (w2 & 0xFFC00000) == 0x91000000
                    if (w2 & 0xFFC00000) == 0x91000000:
                        rn = (w2 >> 5) & 0x1F
                        if rn == rd:
                            imm12 = (w2 >> 10) & 0xFFF
                            tgt = page + imm12
                            if tgt in target_set:
                                hits.append((pc, tgt, "adrp+add"))
                                if max_hits and len(hits) >= max_hits:
                                    return hits
                                break
    return hits


# ───────────────────────── 서브커맨드 1: strings-xref ─────────────────────────

def find_strings_in_data(bin_img, pattern, ignore_case=False, include_utf16=True, max_strings=200):
    """데이터 섹션에서 패턴에 일치하는 null-terminated ASCII / UTF-16LE 문자열과 시작 RVA 반환."""
    flags = re.IGNORECASE if ignore_case else 0
    try:
        rx = re.compile(pattern, flags)
    except re.error as e:
        die(f"정규식 오류: {e}")

    ascii_re = re.compile(rb"[\x20-\x7e]{4,256}\x00")
    utf16_re = re.compile(rb"(?:[\x20-\x7e]\x00){4,128}\x00\x00")

    found = {}  # rva -> (encoding, text)
    mm = bin_img.mm
    for _, sva, _, foff, fsz, _ in bin_img.data_sections():
        end = foff + fsz
        for m in ascii_re.finditer(mm, foff, end):
            s = m.group()[:-1].decode("ascii", errors="ignore")
            if rx.search(s):
                rva = sva + (m.start() - foff)
                found[rva] = ("ascii", s)
                if max_strings and len(found) >= max_strings:
                    return found
        if include_utf16:
            for m in utf16_re.finditer(mm, foff, end):
                s = m.group()[:-2].decode("utf-16le", errors="ignore")
                if rx.search(s):
                    rva = sva + (m.start() - foff)
                    if rva not in found:
                        found[rva] = ("utf16le", s)
                        if max_strings and len(found) >= max_strings:
                            return found
    return found


def cmd_strings_xref(args):
    with open_binary_mmap(args.binary) as mm:
        img = NativeBinary(mm, args.arch)
        strings_map = find_strings_in_data(
            img, args.pattern,
            ignore_case=args.ignore_case,
            include_utf16=not args.ascii_only,
            max_strings=args.max_strings,
        )
        if not strings_map:
            if args.json:
                return json.dumps({"matches": [], "xref_count": 0}, ensure_ascii=False, indent=2)
            return f"=== 문자열 Xref ({img.fmt} / {img.arch}) ===\n  패턴 '{args.pattern}'과 일치하는 문자열이 없습니다."

        target_rvas = list(strings_map.keys())
        if img.arch == "x64":
            xrefs = scan_x64_rip_xrefs(img, target_rvas, max_hits=args.limit)
        else:
            xrefs = scan_arm64_adrp_xrefs(img, target_rvas, max_hits=args.limit)

        by_str = {rva: [] for rva in strings_map}
        for insn_rva, tgt_rva, kind in xrefs:
            fn = img.containing_func(insn_rva)
            by_str[tgt_rva].append({
                "insn_rva": f"0x{insn_rva:x}",
                "insn_va": f"0x{img.base + insn_rva:x}",
                "kind": kind,
                "func_rva": f"0x{fn[0]:x}" if fn else None,
            })

        if args.json:
            payload = {
                "binary": os.path.abspath(args.binary),
                "format": img.fmt,
                "arch": img.arch,
                "string_count": len(strings_map),
                "xref_count": len(xrefs),
                "matches": [
                    {
                        "rva": f"0x{rva:x}",
                        "encoding": enc,
                        "value": val,
                        "xrefs": by_str[rva],
                    }
                    for rva, (enc, val) in sorted(strings_map.items())
                ],
            }
            return json.dumps(payload, ensure_ascii=False, indent=2)

        lines = [
            f"=== 문자열 Xref ({img.fmt} / {img.arch}) — 문자열 {len(strings_map)}건, 참조 {len(xrefs)}건 ==="
        ]
        for rva, (enc, val) in sorted(strings_map.items()):
            refs = by_str[rva]
            lines.append(f'  [0x{rva:x}] ({enc}) "{val[:100]}" — 참조 {len(refs)}건')
            for r in refs[:20]:
                fn_part = f"  func=0x{int(r['func_rva'], 16):x}" if r["func_rva"] else ""
                lines.append(f"      <- {r['kind']} @ {r['insn_rva']}{fn_part}")
        return "\n".join(lines)


# ───────────────────────── 서브커맨드 2: imports ─────────────────────────

def parse_pe_imports(img):
    """PE64 Import Directory 파싱 -> list[{dll, name, iat_rva}]"""
    if img.fmt != "PE":
        die("imports 서브커맨드는 현재 PE(Windows) 바이너리만 지원합니다.")
    imp_rva, imp_sz = img.import_dir
    if not imp_rva:
        return []
    foff = img.rva_to_offset(imp_rva)
    if foff is None:
        return []

    results = []
    pos = foff
    while pos + 20 <= img.size:
        orig_ft, _, _, name_rva, ft_rva = struct.unpack_from("<IIIII", img.mm, pos)
        pos += 20
        if orig_ft == 0 and name_rva == 0 and ft_rva == 0:
            break
        dll_off = img.rva_to_offset(name_rva)
        dll_name = img.read_cstr(dll_off) if dll_off is not None else "<unknown>"

        lookup_rva = orig_ft if orig_ft else ft_rva
        lookup_off = img.rva_to_offset(lookup_rva)
        if lookup_off is None:
            continue

        idx = 0
        while lookup_off + idx * 8 + 8 <= img.size:
            entry = struct.unpack_from("<Q", img.mm, lookup_off + idx * 8)[0]
            if entry == 0:
                break
            iat_rva = ft_rva + idx * 8
            if entry & (1 << 63):
                fn_name = f"Ordinal#{entry & 0xFFFF}"
            else:
                hint_off = img.rva_to_offset(entry & 0x7FFFFFFF)
                fn_name = (
                    img.read_cstr(hint_off + 2)
                    if hint_off is not None and hint_off + 2 < img.size
                    else f"RVA_0x{entry:x}"
                )
            results.append({"dll": dll_name, "name": fn_name, "iat_rva": iat_rva})
            idx += 1
    return results


def cmd_imports(args):
    rx = None
    if args.filter:
        flags = re.IGNORECASE if args.ignore_case else 0
        try:
            rx = re.compile(args.filter, flags)
        except re.error as e:
            die(f"정규식 오류: {e}")

    with open_binary_mmap(args.binary) as mm:
        img = NativeBinary(mm, args.arch)
        imports = parse_pe_imports(img)
        if rx:
            imports = [it for it in imports if rx.search(it["name"]) or rx.search(it["dll"])]

        xref_map = {it["iat_rva"]: [] for it in imports}
        if args.xrefs and imports and img.arch == "x64":
            iat_rvas = [it["iat_rva"] for it in imports]
            hits = scan_x64_rip_xrefs(
                img, iat_rvas,
                opcodes_only=[(b"\xFF\x15", "call_iat"), (b"\xFF\x25", "jmp_iat")],
                max_hits=args.limit,
            )
            for insn_rva, tgt_rva, kind in hits:
                fn = img.containing_func(insn_rva)
                xref_map[tgt_rva].append({
                    "insn_rva": f"0x{insn_rva:x}",
                    "kind": kind,
                    "func_rva": f"0x{fn[0]:x}" if fn else None,
                })

        if args.json:
            payload = {
                "binary": os.path.abspath(args.binary),
                "count": len(imports),
                "imports": [
                    {
                        "dll": it["dll"],
                        "name": it["name"],
                        "iat_rva": f"0x{it['iat_rva']:x}",
                        "xrefs": xref_map[it["iat_rva"]] if args.xrefs else None,
                    }
                    for it in imports
                ],
            }
            return json.dumps(payload, ensure_ascii=False, indent=2)

        lines = [f"=== PE Import 분석 ({len(imports)}건) ==="]
        for it in imports:
            refs = xref_map[it["iat_rva"]]
            ref_tag = f" — 호출 {len(refs)}건" if args.xrefs else ""
            lines.append(f"  {it['dll']}!{it['name']}  (IAT=0x{it['iat_rva']:x}){ref_tag}")
            if args.xrefs:
                for r in refs[:20]:
                    fn_part = f"  func=0x{int(r['func_rva'], 16):x}" if r["func_rva"] else ""
                    lines.append(f"      <- {r['kind']} @ {r['insn_rva']}{fn_part}")
        return "\n".join(lines)


# ───────────────────────── 서브커맨드 3: rtti ─────────────────────────

def demangle_msvc_simple(raw):
    """'.?AVFoo@Bar@@' -> 'Bar::Foo' 간이 디맹글링."""
    if not raw.startswith(".?A"):
        return raw
    body = raw[4:]  # skip .?AV / .?AU / .?AW
    if body.endswith("@@"):
        body = body[:-2]
    parts = [p for p in body.split("@") if p]
    return "::".join(reversed(parts)) if parts else raw


def cmd_rtti(args):
    rx = None
    if args.pattern:
        flags = re.IGNORECASE if args.ignore_case else 0
        try:
            rx = re.compile(args.pattern, flags)
        except re.error as e:
            die(f"정규식 오류: {e}")

    with open_binary_mmap(args.binary) as mm:
        img = NativeBinary(mm, args.arch)
        if img.fmt != "PE" or img.arch != "x64":
            die("rtti 서브커맨드는 MSVC x64 PE 바이너리를 대상으로 합니다.")

        # 1단계: .?AV / .?AU TypeDescriptor 이름 검색 (TypeDescriptor 시작 = 이름 RVA - 0x10)
        rtti_re = re.compile(rb"\.\?A[VU][^\x00]{1,160}@@\x00")
        td_map = {}  # td_rva -> (raw_name, clean_name)

        for _, sva, _, foff, fsz, _ in img.data_sections():
            end = foff + fsz
            for m in rtti_re.finditer(mm, foff, end):
                raw_name = m.group()[:-1].decode("ascii", errors="ignore")
                clean = demangle_msvc_simple(raw_name)
                if rx and not (rx.search(clean) or rx.search(raw_name)):
                    continue
                name_rva = sva + (m.start() - foff)
                if name_rva >= 0x10:
                    td_rva = name_rva - 0x10
                    td_map[td_rva] = (raw_name, clean)
                    if args.limit and len(td_map) >= args.limit:
                        break
            if args.limit and len(td_map) >= args.limit:
                break

        # 2단계: CompleteObjectLocator (x64: signature=1, offset, cdOffset, pTypeDescriptor(RVA), pClassDescriptor(RVA), pSelf(RVA))
        col_va_to_td = {}
        if td_map:
            td_set = set(td_map)
            for _, sva, _, foff, fsz, _ in img.data_sections():
                end = foff + fsz
                if len(td_map) <= 4 or (foff & 3) != 0:
                    for td_rva in td_set:
                        needle = struct.pack("<I", td_rva)
                        pos = foff
                        while True:
                            idx = mm.find(needle, pos, end)
                            if idx == -1:
                                break
                            pos = idx + 1
                            col_abs = idx - 12
                            if col_abs < foff or col_abs + 24 > end:
                                continue
                            sig, _, _, p_td, _, p_self = struct.unpack_from("<IIIIII", mm, col_abs)
                            col_rva = sva + (col_abs - foff)
                            if sig == 1 and p_td == td_rva and p_self == col_rva:
                                col_va_to_td[img.base + col_rva] = (td_rva, col_rva)
                else:
                    n_u32 = fsz // 4
                    with memoryview(mm) as mv, mv[foff:foff + n_u32 * 4] as sub, sub.cast("I") as arr:
                        for j in range(3, n_u32 - 2):
                            val = arr[j]
                            if val not in td_set:
                                continue
                            if arr[j - 3] != 1:
                                continue
                            col_off = (j - 3) * 4
                            col_rva = sva + col_off
                            if arr[j + 2] == col_rva:
                                col_va_to_td[img.base + col_rva] = (val, col_rva)

        # 3단계: vtable[-1] == COL VA 검색 -> vtable 시작 RVA 및 가상 함수 목록 추출
        vtables_by_td = {td: [] for td in td_map}
        if col_va_to_td:
            for _, sva, _, foff, fsz, _ in img.data_sections():
                end = foff + fsz
                hits = []
                if len(col_va_to_td) <= 4 or (foff & 7) != 0:
                    for col_va, info in col_va_to_td.items():
                        needle = struct.pack("<Q", col_va)
                        pos = foff
                        while True:
                            idx = mm.find(needle, pos, end)
                            if idx == -1:
                                break
                            pos = idx + 8
                            hits.append((idx, info))
                else:
                    n_u64 = fsz // 8
                    with memoryview(mm) as mv, mv[foff:foff + n_u64 * 8] as sub, sub.cast("Q") as arr:
                        for j in range(n_u64):
                            info = col_va_to_td.get(arr[j])
                            if info is not None:
                                hits.append((foff + j * 8, info))
                for idx, (td_rva, col_rva) in hits:
                    vt_abs = idx + 8
                    vt_rva = sva + (vt_abs - foff)
                    # vtable 엔트리(실행 섹션 포인터) 최대 16개 읽기
                    funcs = []
                    for k in range(16):
                        if vt_abs + (k + 1) * 8 > end:
                            break
                        ptr = struct.unpack_from("<Q", mm, vt_abs + k * 8)[0]
                        if ptr < img.base:
                            break
                        fn_rva = ptr - img.base
                        if not img.is_exec_rva(fn_rva):
                            break
                        funcs.append(f"0x{fn_rva:x}")
                    if funcs:
                        vtables_by_td[td_rva].append({
                            "vtable_rva": f"0x{vt_rva:x}",
                            "col_rva": f"0x{col_rva:x}",
                            "methods": funcs,
                        })

        items = []
        for td_rva, (raw_name, clean) in sorted(td_map.items(), key=lambda kv: kv[1][1]):
            items.append({
                "class": clean,
                "raw_name": raw_name,
                "type_descriptor_rva": f"0x{td_rva:x}",
                "vtables": vtables_by_td[td_rva],
            })

        if args.json:
            return json.dumps({
                "binary": os.path.abspath(args.binary),
                "count": len(items),
                "classes": items,
            }, ensure_ascii=False, indent=2)

        lines = [f"=== MSVC x64 RTTI / VTable 탐색 ({len(items)}개 클래스) ==="]
        for it in items:
            vts = it["vtables"]
            lines.append(f"  {it['class']}  (TD={it['type_descriptor_rva']}, vtable {len(vts)}개)")
            for vt in vts:
                preview = ", ".join(vt["methods"][:8])
                more = f" (+{len(vt['methods']) - 8})" if len(vt["methods"]) > 8 else ""
                lines.append(f"      vtable={vt['vtable_rva']} -> [{preview}{more}]")
        if not items:
            lines.append("  (일치하는 RTTI 클래스가 없습니다)")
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
        prog="native_scan",
        description="비-Unity(C++ · Unreal 등) 대용량 PE · ELF · Mach-O 문자열 Xref · Import · RTTI/vtable 스캐너",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_common(p):
        p.add_argument("--binary", required=True, help="대상 바이너리 경로")
        p.add_argument("--arch", choices=("x64", "arm64"), help="Fat Mach-O 아키텍처 선택")
        p.add_argument("--json", action="store_true", help="JSON 형식으로 출력")
        p.add_argument("--out", help="결과 저장 파일 경로 (생략 시 stdout)")

    p_str = sub.add_parser("strings-xref", help="문자열 검색 및 코드 섹션 참조(Xref) 추적")
    add_common(p_str)
    p_str.add_argument("--pattern", "-p", required=True, help="검색할 문자열 정규식")
    p_str.add_argument("--ignore-case", "-i", action="store_true", help="대소문자 무시")
    p_str.add_argument("--ascii-only", action="store_true", help="UTF-16LE 생략하고 ASCII만 검색")
    p_str.add_argument("--max-strings", type=int, default=200, help="최대 문자열 후보 수 (기본: 200)")
    p_str.add_argument("--limit", type=int, default=500, help="최대 Xref 수 (기본: 500)")
    p_str.set_defaults(func=cmd_strings_xref)

    p_imp = sub.add_parser("imports", help="PE Import(IAT) 조회 및 호출처(Xref) 추적")
    add_common(p_imp)
    p_imp.add_argument("--filter", "-f", help="DLL 또는 API 이름 정규식 필터")
    p_imp.add_argument("--ignore-case", "-i", action="store_true", help="대소문자 무시")
    p_imp.add_argument("--xrefs", action="store_true", help="해당 IAT 슬롯을 호출하는 코드 위치까지 스캔")
    p_imp.add_argument("--limit", type=int, default=500, help="최대 Xref 수 (기본: 500)")
    p_imp.set_defaults(func=cmd_imports)

    p_rtti = sub.add_parser("rtti", help="MSVC x64 RTTI 클래스 및 vtable · 가상 함수 RVA 탐색")
    add_common(p_rtti)
    p_rtti.add_argument("--pattern", "-p", help="클래스 이름 정규식 필터")
    p_rtti.add_argument("--ignore-case", "-i", action="store_true", help="대소문자 무시")
    p_rtti.add_argument("--limit", type=int, default=100, help="최대 클래스 수 (기본: 100)")
    p_rtti.set_defaults(func=cmd_rtti)

    args = ap.parse_args()
    output = args.func(args)

    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(output + "\n")
        note(f"저장 완료: {args.out}")
    else:
        print(output)


if __name__ == "__main__":
    main()

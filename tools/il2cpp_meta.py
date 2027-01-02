#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
il2cpp_meta — Unity IL2CPP global-metadata.dat 빠른 진단 · 문자열 리터럴 · 심볼 이름 검색기.

Il2CppDumper 실행 전에도 메타데이터 버전, 헤더 무결성, 암호화/난독화 여부(엔트로피·단일 XOR 키·오프셋 시프트)를
즉시 진단하고, 게임 내 문자열 리터럴(URL·DLC ID·키·메시지)과 심볼 풀(클래스·메서드·SDK 이름)을
초고속으로 검색·덤프합니다. 외부 패키지 없이 Python 표준 라이브러리만으로 동작합니다.

  info     헤더 매직(0xFAB11BAF), 버전, 엔트로피, 암호화/변조 의심 여부, 섹션 무결성 진단
  strings  C# 문자열 리터럴(stringLiteral) 검색 또는 전체 덤프
  symbols  메타데이터 식별자 풀(타입·메서드·네임스페이스·어셈블리 이름) 검색 또는 덤프

사용 예:
  il2cpp_meta info    --meta global-metadata.dat
  il2cpp_meta strings --meta global-metadata.dat --pattern "https?://|dlc" -i
  il2cpp_meta symbols --meta global-metadata.dat --pattern "SteamAPI|DLCVerify"
"""

import argparse
import collections
import contextlib
import json
import math
import mmap
import os
import re
import struct
import sys

VERSION = "1.0"
METADATA_SANITY = 0xFAB11BAF
SANITY_BYTES = struct.pack("<I", METADATA_SANITY)

# 메타데이터 버전별 대략적 Unity 버전 매핑
UNITY_VERSION_HINTS = {
    21: "Unity 5.3 ~ 5.4",
    22: "Unity 5.5",
    23: "Unity 5.6",
    24: "Unity 2017.1 ~ 2020.1",
    27: "Unity 2020.2 ~ 2021.1",
    29: "Unity 2021.2 ~ 2022.3",
    31: "Unity 6000 (Unity 6+)",
}


def die(msg, code=1):
    print(f"[il2cpp_meta] 오류: {msg}", file=sys.stderr)
    sys.exit(code)


def note(msg):
    print(f"[il2cpp_meta] {msg}", file=sys.stderr)


@contextlib.contextmanager
def open_mmap(path):
    if not os.path.isfile(path):
        die(f"파일이 없습니다: {path}")
    size = os.path.getsize(path)
    if size < 0x20:
        die(f"파일이 너무 작습니다 ({size} bytes): {path}")
    with open(path, "rb") as f:
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            yield mm, size


def shannon_entropy(data):
    if not data:
        return 0.0
    counts = collections.Counter(data)
    total = len(data)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return ent


def sample_entropy(mm, size, max_sample=1024 * 1024):
    """대용량 파일도 빠르게 전체 엔트로피 추정 (최대 1MB 샘플)."""
    if size <= max_sample:
        return shannon_entropy(mm[:size])
    step = size // 16
    chunk = max_sample // 16
    buf = bytearray()
    for i in range(16):
        off = i * step
        buf.extend(mm[off:min(size, off + chunk)])
    return shannon_entropy(buf)


def probe_obfuscation(mm, size):
    """매직이 0xFAB11BAF가 아닐 때 단일 바이트 XOR 키 또는 오프셋 시프트를 탐색."""
    findings = {}
    head4 = mm[:4]

    # 1. 단일 바이트 XOR 키 체크
    for key in range(1, 256):
        xored = bytes(b ^ key for b in head4)
        if xored == SANITY_BYTES:
            ver_bytes = bytes(b ^ key for b in mm[4:8])
            ver = struct.unpack("<I", ver_bytes)[0]
            findings["single_byte_xor"] = {
                "key": f"0x{key:02x}",
                "decoded_version": ver,
            }
            break

    # 2. 앞부분(최대 1MB) 내 정상 매직 검색 (커스텀 프리픽스 헤더)
    scan_len = min(size, 1024 * 1024)
    pos = mm.find(SANITY_BYTES, 1, scan_len)
    if pos != -1:
        ver = struct.unpack_from("<I", mm, pos + 4)[0] if pos + 8 <= size else None
        findings["shifted_magic"] = {
            "offset": f"0x{pos:x}",
            "version": ver,
        }

    return findings


def parse_header(mm, size):
    sanity, ver = struct.unpack_from("<II", mm, 0)
    sl_off, sl_size, sld_off, sld_size, str_off, str_size = struct.unpack_from("<IIIIII", mm, 8)
    return {
        "sanity": sanity,
        "sanity_ok": sanity == METADATA_SANITY,
        "version": ver,
        "unity_hint": UNITY_VERSION_HINTS.get(ver, "알 수 없음 / 커스텀"),
        "string_literal_offset": sl_off,
        "string_literal_size": sl_size,
        "string_literal_data_offset": sld_off,
        "string_literal_data_size": sld_size,
        "string_offset": str_off,
        "string_size": str_size,
        "file_size": size,
    }


def check_range(off, length, file_size):
    return length >= 0 and off <= file_size and (off + length) <= file_size


def detect_literal_layout(mm, hdr):
    """(length, dataIndex) vs (dataIndex, length) 레이아웃 자동 판별."""
    sl_off = hdr["string_literal_offset"]
    sl_size = hdr["string_literal_size"]
    sld_size = hdr["string_literal_data_size"]
    count = sl_size // 8
    sample = min(count, 64)
    if sample == 0:
        return "len_first"

    score_len_first = 0
    score_idx_first = 0
    for i in range(sample):
        a, b = struct.unpack_from("<II", mm, sl_off + i * 8)
        if a <= 0x100000 and b <= sld_size and (b + a) <= sld_size:
            score_len_first += 1
        if b <= 0x100000 and a <= sld_size and (a + b) <= sld_size:
            score_idx_first += 1

    return "len_first" if score_len_first >= score_idx_first else "idx_first"


def iter_string_literals(mm, hdr):
    """(index, text) 생성기."""
    sl_off = hdr["string_literal_offset"]
    sl_size = hdr["string_literal_size"]
    sld_off = hdr["string_literal_data_offset"]
    sld_size = hdr["string_literal_data_size"]
    fsize = hdr["file_size"]

    if not check_range(sl_off, sl_size, fsize) or not check_range(sld_off, sld_size, fsize):
        die("stringLiteral 섹션 오프셋/크기가 파일 범위를 벗어납니다 (암호화 또는 변조된 헤더일 수 있음).")

    layout = detect_literal_layout(mm, hdr)
    count = sl_size // 8
    for idx in range(count):
        a, b = struct.unpack_from("<II", mm, sl_off + idx * 8)
        length, data_idx = (a, b) if layout == "len_first" else (b, a)
        if data_idx + length > sld_size:
            continue
        raw = mm[sld_off + data_idx:sld_off + data_idx + length]
        text = raw.decode("utf-8", errors="replace")
        yield idx, text


def iter_symbols(mm, hdr):
    """(offset_in_pool, name) 생성기 — null-terminated UTF-8 문자열 풀."""
    str_off = hdr["string_offset"]
    str_size = hdr["string_size"]
    fsize = hdr["file_size"]

    if not check_range(str_off, str_size, fsize):
        die("string 섹션 오프셋/크기가 파일 범위를 벗어납니다 (암호화 또는 변조된 헤더일 수 있음).")

    end = str_off + str_size
    pos = str_off
    while pos < end:
        nul = mm.find(b"\x00", pos, end)
        if nul == -1:
            nul = end
        if nul > pos:
            text = mm[pos:nul].decode("utf-8", errors="replace")
            yield pos - str_off, text
        pos = nul + 1


# ───────────────────────── 서브커맨드: info ─────────────────────────

def cmd_info(args):
    with open_mmap(args.meta) as (mm, size):
        hdr = parse_header(mm, size)
        head_ent = shannon_entropy(mm[:min(size, 4096)])
        overall_ent = sample_entropy(mm, size)

        sl_ok = check_range(hdr["string_literal_offset"], hdr["string_literal_size"], size)
        sld_ok = check_range(hdr["string_literal_data_offset"], hdr["string_literal_data_size"], size)
        str_ok = check_range(hdr["string_offset"], hdr["string_size"], size)
        sections_ok = hdr["sanity_ok"] and sl_ok and sld_ok and str_ok

        obf = {} if hdr["sanity_ok"] else probe_obfuscation(mm, size)

        # 상태 판정
        if hdr["sanity_ok"] and sections_ok and 16 <= hdr["version"] <= 40:
            status = "normal"
            diagnosis = "정상적인 비암호화 global-metadata.dat 헤더입니다."
        elif not hdr["sanity_ok"] and overall_ent >= 7.5:
            status = "likely_encrypted"
            diagnosis = "매직 불일치 + 고엔트로피(>=7.5): 암호화 또는 압축되었을 가능성이 높습니다."
        elif not hdr["sanity_ok"]:
            status = "modified_or_obfuscated"
            diagnosis = "매직(0xFAB11BAF)이 일치하지 않습니다: 커스텀 헤더, XOR 난독화, 또는 비-메타데이터 파일입니다."
        else:
            status = "suspicious_header"
            diagnosis = "매직은 일치하나 버전 또는 섹션 오프셋이 비정상입니다 (헤더 셔플/변조 의심)."

        literal_count = (hdr["string_literal_size"] // 8) if sections_ok else None
        sample_literals = []
        if sections_ok:
            for idx, txt in iter_string_literals(mm, hdr):
                if txt.strip():
                    sample_literals.append(txt[:80])
                if len(sample_literals) >= 5:
                    break

        report = {
            "path": os.path.abspath(args.meta),
            "file_size": size,
            "status": status,
            "diagnosis": diagnosis,
            "sanity": f"0x{hdr['sanity']:08x}",
            "sanity_ok": hdr["sanity_ok"],
            "version": hdr["version"] if hdr["sanity_ok"] else None,
            "unity_hint": hdr["unity_hint"] if hdr["sanity_ok"] else None,
            "entropy_header_4kb": round(head_ent, 3),
            "entropy_overall": round(overall_ent, 3),
            "sections_valid": sections_ok,
            "string_literals": {
                "offset": f"0x{hdr['string_literal_offset']:x}",
                "table_size": hdr["string_literal_size"],
                "count": literal_count,
                "data_offset": f"0x{hdr['string_literal_data_offset']:x}",
                "data_size": hdr["string_literal_data_size"],
            } if hdr["sanity_ok"] else None,
            "symbols_pool": {
                "offset": f"0x{hdr['string_offset']:x}",
                "size": hdr["string_size"],
            } if hdr["sanity_ok"] else None,
            "obfuscation_probes": obf or None,
            "sample_literals": sample_literals,
        }

        if args.json:
            return json.dumps(report, ensure_ascii=False, indent=2)

        lines = [
            f"=== global-metadata.dat 진단: {os.path.basename(args.meta)} ===",
            f"파일 크기: {size:,} bytes ({size / (1024 * 1024):.2f} MB)",
            f"상태: [{status}] {diagnosis}",
            f"매직: 0x{hdr['sanity']:08x} ({'OK' if hdr['sanity_ok'] else '불일치, 기대값 0xFAB11BAF'})",
            f"엔트로피: 헤더(4KB)={head_ent:.3f} / 전체={overall_ent:.3f} (8.0에 가까울수록 암호화·압축)",
        ]
        if hdr["sanity_ok"]:
            lines.extend([
                f"메타데이터 버전: v{hdr['version']} (추정: {hdr['unity_hint']})",
                f"섹션 무결성: {'OK' if sections_ok else '범위 초과 감지'}",
                f"문자열 리터럴: {literal_count:,}개 (테이블 0x{hdr['string_literal_offset']:x}+{hdr['string_literal_size']:,}, "
                f"데이터 0x{hdr['string_literal_data_offset']:x}+{hdr['string_literal_data_size']:,})"
                if literal_count is not None else "문자열 리터럴: 파싱 불가",
                f"심볼 문자열 풀: 0x{hdr['string_offset']:x} ({hdr['string_size']:,} bytes)",
            ])
            if sample_literals:
                lines.append("리터럴 샘플: " + " | ".join(repr(s) for s in sample_literals))
        if obf:
            lines.append("난독화 탐지 단서:")
            if "single_byte_xor" in obf:
                x = obf["single_byte_xor"]
                lines.append(f"  - 단일 바이트 XOR 키 발견: {x['key']} (복호화 버전 v{x['decoded_version']})")
            if "shifted_magic" in obf:
                s = obf["shifted_magic"]
                lines.append(f"  - 오프셋 시프트 매직 발견: {s['offset']} (버전 v{s['version']})")
        return "\n".join(lines)


# ───────────────────────── 서브커맨드: strings / symbols ─────────────────────────

def compile_filter(pattern, ignore_case, regex):
    if not pattern:
        return None
    flags = re.IGNORECASE if ignore_case else 0
    if regex:
        try:
            return re.compile(pattern, flags)
        except re.error as e:
            die(f"정규식 오류: {e}")
    return re.compile(re.escape(pattern), flags)


def cmd_strings(args):
    rx = compile_filter(args.pattern, args.ignore_case, not args.literal)
    matches = []
    total_scanned = 0

    with open_mmap(args.meta) as (mm, size):
        hdr = parse_header(mm, size)
        if not hdr["sanity_ok"]:
            die(f"정상 global-metadata.dat가 아닙니다 (매직 0x{hdr['sanity']:08x}). 먼저 'info'로 진단하세요.")

        for idx, text in iter_string_literals(mm, hdr):
            total_scanned += 1
            if len(text) < args.min_len:
                continue
            if rx and not rx.search(text):
                continue
            matches.append({"index": idx, "value": text})
            if args.limit and len(matches) >= args.limit:
                break

    if args.json:
        return json.dumps({
            "scanned": total_scanned,
            "matched": len(matches),
            "truncated": bool(args.limit and len(matches) >= args.limit),
            "items": matches,
        }, ensure_ascii=False, indent=2)

    lines = [f"=== 문자열 리터럴 검색 결과 ({len(matches)}건 / 스캔 {total_scanned:,}건) ==="]
    for item in matches:
        clean = item["value"].replace("\r", "\\r").replace("\n", "\\n")
        lines.append(f"  [{item['index']}] {clean}")
    if args.limit and len(matches) >= args.limit:
        lines.append(f"  ... (--limit {args.limit} 도달, 더 보려면 --limit 0 지정)")
    return "\n".join(lines)


def cmd_symbols(args):
    rx = compile_filter(args.pattern, args.ignore_case, not args.literal)
    matches = []
    total_scanned = 0

    with open_mmap(args.meta) as (mm, size):
        hdr = parse_header(mm, size)
        if not hdr["sanity_ok"]:
            die(f"정상 global-metadata.dat가 아닙니다 (매직 0x{hdr['sanity']:08x}). 먼저 'info'로 진단하세요.")

        for off, text in iter_symbols(mm, hdr):
            total_scanned += 1
            if len(text) < args.min_len:
                continue
            if rx and not rx.search(text):
                continue
            matches.append({"pool_offset": f"0x{off:x}", "name": text})
            if args.limit and len(matches) >= args.limit:
                break

    if args.json:
        return json.dumps({
            "scanned": total_scanned,
            "matched": len(matches),
            "truncated": bool(args.limit and len(matches) >= args.limit),
            "items": matches,
        }, ensure_ascii=False, indent=2)

    lines = [f"=== 심볼 풀 검색 결과 ({len(matches)}건 / 스캔 {total_scanned:,}건) ==="]
    for item in matches:
        lines.append(f"  [{item['pool_offset']}] {item['name']}")
    if args.limit and len(matches) >= args.limit:
        lines.append(f"  ... (--limit {args.limit} 도달, 더 보려면 --limit 0 지정)")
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
        prog="il2cpp_meta",
        description="Unity IL2CPP global-metadata.dat 진단 · 문자열 리터럴 · 심볼 이름 검색기",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_common(p):
        p.add_argument("--meta", required=True, help="global-metadata.dat 경로")
        p.add_argument("--json", action="store_true", help="JSON 형식으로 출력")
        p.add_argument("--out", help="결과 저장 파일 경로 (생략 시 stdout)")

    p_info = sub.add_parser("info", help="헤더·버전·엔트로피·암호화 여부 진단")
    add_common(p_info)
    p_info.set_defaults(func=cmd_info)

    for name, help_text, fn in (
        ("strings", "C# 문자열 리터럴(stringLiteral) 검색/덤프", cmd_strings),
        ("symbols", "식별자 풀(클래스·메서드·네임스페이스) 검색/덤프", cmd_symbols),
    ):
        p = sub.add_parser(name, help=help_text)
        add_common(p)
        p.add_argument("--pattern", "-p", help="검색 패턴 (기본: 정규식)")
        p.add_argument("--literal", action="store_true", help="정규식이 아닌 일반 부분문자열로 검색")
        p.add_argument("--ignore-case", "-i", action="store_true", help="대소문자 무시")
        p.add_argument("--min-len", type=int, default=1, help="최소 길이 (기본: 1)")
        p.add_argument("--limit", type=int, default=200, help="최대 출력 건수 (0=무제한, 기본: 200)")
        p.set_defaults(func=fn)

    args = ap.parse_args()
    if args.cmd in ("strings", "symbols"):
        if args.min_len < 0:
            die("--min-len은 0 이상이어야 합니다.")
        if args.limit < 0:
            die("--limit은 0 이상이어야 합니다 (0=무제한).")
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

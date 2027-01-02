#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
tool_batch — tools/ 파이썬 분석 도구들을 병렬로 실행하되 작업별 타임라인(제한 시간)을 강제하는 러너.

각 작업을 독립 프로세스(python -I)로 병렬 실행하며, 에이전트가 지정한 타임라인(기본 120초 = 2분,
또는 작업별 개별 timeout)을 초과한 작업만 깔끔하게 종료(timeout) 처리하고 나머지 병렬 작업은
영향 없이 끝까지 완료합니다.

작업 지정 방식:
  1) --cmd 반복 지정 (각 문자열은 "<도구.py> <인자...>" 형식)
  2) --jobs <jobs.json> 파일 지정:
     [
       {"id": "callers", "tool": "il2cpp_scan.py", "args": ["callers", ...], "timeout": 120},
       {"id": "meta",    "tool": "il2cpp_meta.py", "args": ["info", ...],    "timeout": 30}
     ]

사용 예:
  tool_batch --timeout 120 --workers 4 \\
    --cmd "il2cpp_vtable.py overrides --dump dump.cs --method Entity::TakeDamage" \\
    --cmd "il2cpp_meta.py strings --meta global-metadata.dat --pattern dlc -i"
  tool_batch --jobs plan.json --workers 4 --timeout 120 --json
"""

import argparse
import concurrent.futures
import json
import math
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path

VERSION = "1.0"
TOOLS_DIR = Path(__file__).resolve().parent
DEFAULT_TIMEOUT_SEC = 120.0

ALLOWED_TOOLS = {
    "pe_slice.py",
    "il2cpp_asm.py",
    "il2cpp_scan.py",
    "il2cpp_vtable.py",
    "il2cpp_meta.py",
    "aob_scan.py",
    "native_scan.py",
}


def die(msg, code=1):
    print(f"[tool_batch] 오류: {msg}", file=sys.stderr)
    sys.exit(code)


def note(msg):
    print(f"[tool_batch] {msg}", file=sys.stderr)


def resolve_tool_path(tool_name):
    """tools/ 디렉토리 내 허용된 파이썬 도구만 실행 가능하도록 검증."""
    name = os.path.basename(tool_name.strip())
    if not name.endswith(".py"):
        name += ".py"
    if name not in ALLOWED_TOOLS:
        allowed = ", ".join(sorted(ALLOWED_TOOLS))
        die(f"허용되지 않은 도구입니다: '{tool_name}'. 사용 가능: {allowed}")
    path = TOOLS_DIR / name
    if not path.is_file():
        die(f"도구 파일이 없습니다: {path}")
    return name, str(path)


def parse_jobs(args):
    jobs = []

    if args.jobs:
        if not os.path.isfile(args.jobs):
            die(f"작업 파일이 없습니다: {args.jobs}")
        try:
            raw = json.loads(Path(args.jobs).read_text(encoding="utf-8"))
        except Exception as e:
            die(f"작업 JSON 파싱 실패: {e}")
        if not isinstance(raw, list):
            die("작업 JSON의 최상위는 배열([])이어야 합니다.")
        for i, item in enumerate(raw):
            if not isinstance(item, dict) or "tool" not in item:
                die(f"작업 #{i}에 'tool' 필드가 없습니다.")
            tname, tpath = resolve_tool_path(item["tool"])
            raw_args = item.get("args", [])
            if not isinstance(raw_args, list):
                die(f"작업 #{i}의 'args'는 배열([])이어야 합니다.")
            targs = [str(a) for a in raw_args]
            raw_timeout = item.get("timeout", args.timeout)
            if isinstance(raw_timeout, bool):
                die(f"작업 #{i}의 timeout은 0보다 큰 유한수여야 합니다: {raw_timeout}")
            try:
                timeout = float(raw_timeout)
            except (TypeError, ValueError):
                die(f"작업 #{i}의 timeout은 0보다 큰 유한수여야 합니다: {raw_timeout}")
            if not math.isfinite(timeout) or timeout <= 0:
                die(f"작업 #{i}의 timeout은 0보다 큰 유한수여야 합니다: {timeout}")
            jobs.append({
                "id": str(item.get("id", f"job-{len(jobs) + 1}")),
                "tool": tname,
                "path": tpath,
                "args": targs,
                "timeout": timeout,
            })

    for cmd_str in args.cmd or []:
        tokens = shlex.split(cmd_str, posix=(os.name != "nt"))
        # Windows shlex.split(posix=False)에서 따옴표 껍질 제거
        if os.name == "nt":
            cleaned = []
            for tok in tokens:
                if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in ('"', "'"):
                    cleaned.append(tok[1:-1])
                else:
                    cleaned.append(tok)
            tokens = cleaned
        if not tokens:
            continue
        tname, tpath = resolve_tool_path(tokens[0])
        jobs.append({
            "id": f"job-{len(jobs) + 1}",
            "tool": tname,
            "path": tpath,
            "args": tokens[1:],
            "timeout": float(args.timeout),
        })

    if not jobs:
        die("--cmd 또는 --jobs로 실행할 작업을 1개 이상 지정하세요.")
    return jobs


def _terminate_process_tree(proc):
    if proc.poll() is not None:
        return
    if os.name == "nt":
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except Exception:
            pass
    try:
        if proc.poll() is None:
            proc.kill()
    except OSError:
        pass


def _close_pipes(proc):
    for stream in (proc.stdout, proc.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def run_one_job(job):
    """단일 작업을 독립 파이썬 프로세스로 실행하고 timeout 초과 시 즉시 종료."""
    cmd = [sys.executable, "-I", job["path"], *job["args"]]
    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
    )
    try:
        stdout, stderr = proc.communicate(timeout=job["timeout"])
        elapsed = round(time.monotonic() - t0, 3)
        status = "ok" if proc.returncode == 0 else "error"
        return {
            "id": job["id"],
            "tool": job["tool"],
            "args": job["args"],
            "timeout_sec": job["timeout"],
            "elapsed_sec": elapsed,
            "status": status,
            "returncode": proc.returncode,
            "stdout": stdout,
            "stderr": stderr,
        }
    except subprocess.TimeoutExpired:
        _terminate_process_tree(proc)
        try:
            stdout, stderr = proc.communicate(timeout=5)
        except Exception:
            _close_pipes(proc)
            stdout, stderr = "", ""
        elapsed = round(time.monotonic() - t0, 3)
        return {
            "id": job["id"],
            "tool": job["tool"],
            "args": job["args"],
            "timeout_sec": job["timeout"],
            "elapsed_sec": elapsed,
            "status": "timeout",
            "returncode": None,
            "stdout": stdout,
            "stderr": (stderr + f"\n[tool_batch] 타임라인({job['timeout']}s) 초과로 종료됨").strip(),
        }
    except BaseException:
        _terminate_process_tree(proc)
        try:
            proc.communicate(timeout=5)
        except Exception:
            _close_pipes(proc)
        raise


def main():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    ap = argparse.ArgumentParser(
        prog="tool_batch",
        description="tools/ 파이썬 도구 병렬 실행기 (작업별 에이전트 타임라인 강제)",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    ap.add_argument("--cmd", action="append", help='실행할 도구 명령 (반복 가능, 예: "il2cpp_meta.py info --meta ...")')
    ap.add_argument("--jobs", help="작업 목록 JSON 파일 경로 (작업별 개별 timeout 지정 가능)")
    ap.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SEC,
        help=f"기본 작업당 제한 시간(초, 기본: {int(DEFAULT_TIMEOUT_SEC)}초 = 2분)",
    )
    ap.add_argument(
        "--workers",
        type=int,
        default=min(4, os.cpu_count() or 2),
        help="최대 병렬 워커 수 (기본: CPU 코어 수 기준 최대 4)",
    )
    ap.add_argument("--json", action="store_true", help="JSON 형식으로 출력")
    ap.add_argument("--out", help="결과 저장 파일 경로 (생략 시 stdout)")

    args = ap.parse_args()
    if not math.isfinite(args.timeout) or args.timeout <= 0:
        die("--timeout은 0보다 큰 유한수여야 합니다.")
    if args.workers <= 0:
        die("--workers는 1 이상이어야 합니다.")

    jobs = parse_jobs(args)
    t_total = time.monotonic()

    results = [None] * len(jobs)
    max_workers = min(args.workers, len(jobs))
    with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_map = {pool.submit(run_one_job, job): idx for idx, job in enumerate(jobs)}
        for fut in concurrent.futures.as_completed(future_map):
            idx = future_map[fut]
            results[idx] = fut.result()

    total_elapsed = round(time.monotonic() - t_total, 3)
    ok_cnt = sum(1 for r in results if r["status"] == "ok")
    to_cnt = sum(1 for r in results if r["status"] == "timeout")
    err_cnt = sum(1 for r in results if r["status"] == "error")

    summary = {
        "total": len(results),
        "ok": ok_cnt,
        "timeout": to_cnt,
        "error": err_cnt,
        "workers": max_workers,
        "default_timeout_sec": args.timeout,
        "total_elapsed_sec": total_elapsed,
        "results": results,
    }

    if args.json:
        output = json.dumps(summary, ensure_ascii=False, indent=2)
    else:
        lines = [
            f"=== 병렬 실행 결과: 총 {len(results)}건 (성공 {ok_cnt} / 타임아웃 {to_cnt} / 오류 {err_cnt}, "
            f"워커 {max_workers}, 총 {total_elapsed:.2f}s) ==="
        ]
        for r in results:
            tag = {"ok": "OK     ", "timeout": "TIMEOUT", "error": "ERROR  "}[r["status"]]
            lines.append(
                f"  [{tag}] {r['id']} ({r['tool']}) — {r['elapsed_sec']:.2f}s / 제한 {r['timeout_sec']}s"
            )
            if r["stdout"].strip():
                preview = r["stdout"].strip().splitlines()
                for ln in preview[:8]:
                    lines.append(f"      | {ln}")
                if len(preview) > 8:
                    lines.append(f"      | ... (+{len(preview) - 8} lines)")
            if r["status"] != "ok" and r["stderr"].strip():
                for ln in r["stderr"].strip().splitlines()[:4]:
                    lines.append(f"      ! {ln}")
        output = "\n".join(lines)

    if args.out:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as f:
            f.write(output + "\n")
        note(f"저장 완료: {args.out}")
    else:
        print(output)

    # 모든 작업이 성공하지 않았으면 0이 아닌 종료 코드 반환 (단, 타임아웃은 124)
    if err_cnt > 0:
        sys.exit(1)
    if to_cnt > 0:
        sys.exit(124)


if __name__ == "__main__":
    main()

#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
il2cpp_vtable — Il2CppDumper의 dump.cs에서 상속 계층·인터페이스 구현체·오버라이드·vtable 슬롯을 추적합니다.

il2cpp_scan callers가 잡지 못하는 virtual / interface / abstract 호출의 실제 실행 후보(RVA)를
한눈에 찾아냅니다. 게임 바이너리 없이 dump.cs만으로 동작하며, 스트리밍 파싱으로 100MB+ dump.cs도 빠르게 처리합니다.

  tree       지정 타입의 조상 체인, 인터페이스, 직·간접 하위 클래스/구현체 트리를 출력합니다.
  impls      인터페이스 또는 베이스 클래스를 구현·상속하는 모든 타입(및 특정 메서드의 RVA)을 나열합니다.
  overrides  특정 메서드(Class::Method)의 베이스 선언부터 모든 하위 오버라이드(RVA · Slot)를 추적합니다.
  slots      특정 클래스의 가상 메서드 슬롯(vtable) 테이블을 상속 포함 Slot 순으로 출력합니다.

사용 예:
  il2cpp_vtable tree      --dump dump.cs --type IDamageable
  il2cpp_vtable impls     --dump dump.cs --type IDamageable --method TakeDamage
  il2cpp_vtable overrides --dump dump.cs --method "Entity::TakeDamage"
  il2cpp_vtable slots     --dump dump.cs --type Boss
"""

import argparse
import json
import os
import re
import sys
from collections import defaultdict, deque

VERSION = "1.0"

NAMESPACE_RE = re.compile(r"^// Namespace: ?(.*)$")
WHERE_SPLIT_RE = re.compile(r"\s+where\s+")
TYPE_DECL_RE = re.compile(
    r"^(?:\[[^\]]*\]\s*)*(?:[a-z]+\s+)*(class|struct|interface|enum)\s+([^\s:{/]+)"
    r"(?:\s*:\s*([^/{]+?))?\s*(?://\s*TypeDefIndex:\s*(\d+))?\s*$"
)
RVA_SLOT_RE = re.compile(
    r"//\s*RVA:\s*(-?0x[0-9A-Fa-f]+|-1)\s+Offset:\s*(-?0x[0-9A-Fa-f]+|-1)"
    r"(?:\s+VA:\s*(0x[0-9A-Fa-f]+))?(?:\s+Slot:\s*(\d+))?"
)
METHOD_SIG_RE = re.compile(r"^\s*(?:\[[^\]]*\]\s*)*(.+?)\s+([^\s(]+)\s*\(([^)]*)\)")

METHOD_MODS = {
    "public", "private", "protected", "internal", "static", "virtual",
    "override", "abstract", "sealed", "extern", "new", "unsafe", "async",
}


def die(msg, code=1):
    print(f"[il2cpp_vtable] 오류: {msg}", file=sys.stderr)
    sys.exit(code)


def note(msg):
    print(f"[il2cpp_vtable] {msg}", file=sys.stderr)


def split_top_level(text, sep=","):
    """<> () [] 중첩을 무시하고 최상위 구분자로만 분리."""
    parts, cur, depth = [], [], 0
    for ch in text:
        if ch in "<([":
            depth += 1
            cur.append(ch)
        elif ch in ">)]":
            depth = max(0, depth - 1)
            cur.append(ch)
        elif ch == sep and depth == 0:
            item = "".join(cur).strip()
            if item:
                parts.append(item)
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def strip_generic(name):
    """Foo<T, U> -> Foo, Foo`2 -> Foo (단순 매칭용 기본 이름)."""
    i = name.find("<")
    if i != -1:
        name = name[:i]
    j = name.find("`")
    if j != -1:
        name = name[:j]
    return name.strip()


def parse_rva_val(s):
    if not s or s == "-1":
        return -1
    return int(s, 16)


class MethodInfo:
    __slots__ = ("name", "sig", "rva", "offset", "slot", "mods", "owner_key", "owner_full")

    def __init__(self, name, sig, rva, offset, slot, mods, owner_key, owner_full):
        self.name = name
        self.sig = sig
        self.rva = rva
        self.offset = offset
        self.slot = slot
        self.mods = mods
        self.owner_key = owner_key
        self.owner_full = owner_full

    def to_dict(self):
        return {
            "owner": self.owner_full,
            "name": self.name,
            "signature": self.sig,
            "rva": f"0x{self.rva:x}" if self.rva >= 0 else None,
            "offset": f"0x{self.offset:x}" if self.offset >= 0 else None,
            "slot": self.slot,
            "modifiers": sorted(self.mods),
        }


class TypeInfo:
    __slots__ = ("key", "namespace", "name", "full_name", "kind", "typedef_index",
                 "raw_bases", "base_keys", "methods")

    def __init__(self, key, namespace, name, kind, typedef_index, raw_bases):
        self.key = key
        self.namespace = namespace
        self.name = name
        self.full_name = f"{namespace}.{name}" if namespace else name
        self.kind = kind
        self.typedef_index = typedef_index
        self.raw_bases = raw_bases
        self.base_keys = []
        self.methods = []


class DumpIndex:
    def __init__(self):
        self.types = {}                      # key -> TypeInfo
        self.by_full = defaultdict(list)     # full_name -> [key]
        self.by_short = defaultdict(list)    # short_name -> [key]
        self.by_stripped = defaultdict(list) # strip_generic(short_name) -> [key]
        self.children = defaultdict(list)    # parent_key -> [child_key]

    def parse(self, path):
        if not os.path.isfile(path):
            die(f"dump.cs 파일이 없습니다: {path}")

        cur_ns = ""
        cur_type = None
        pending_rva = None
        type_seq = 0

        with open(path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.rstrip("\r\n")
                if not s:
                    continue

                if s.startswith("// Namespace:"):
                    m = NAMESPACE_RE.match(s)
                    if m:
                        cur_ns = m.group(1).strip()
                    continue

                if s == "}":
                    cur_type = None
                    pending_rva = None
                    continue

                if not s[0].isspace():
                    m = TYPE_DECL_RE.match(s)
                    if m:
                        kind, tname, bases_str, td_idx = m.groups()
                        raw_bases = []
                        if bases_str:
                            for b in split_top_level(bases_str, ","):
                                # 'where T : ...' 절 제거
                                b_clean = WHERE_SPLIT_RE.split(b, maxsplit=1)[0].strip()
                                if b_clean:
                                    raw_bases.append(b_clean)
                        key = f"{cur_ns}.{tname}#{type_seq}" if cur_ns else f"{tname}#{type_seq}"
                        type_seq += 1
                        ti = TypeInfo(
                            key=key,
                            namespace=cur_ns,
                            name=tname,
                            kind=kind,
                            typedef_index=int(td_idx) if td_idx else None,
                            raw_bases=raw_bases,
                        )
                        self.types[key] = ti
                        self.by_full[ti.full_name].append(key)
                        self.by_short[ti.name].append(key)
                        self.by_stripped[strip_generic(ti.name)].append(key)
                        cur_type = ti
                        pending_rva = None
                    continue

                if cur_type is None:
                    continue

                stripped = s.lstrip()
                if stripped.startswith("// RVA:"):
                    # 속성 뒤에 붙은 주석이 아닌 순수 RVA 라인만 채택
                    m = RVA_SLOT_RE.match(stripped)
                    if m:
                        rva = parse_rva_val(m.group(1))
                        off = parse_rva_val(m.group(2))
                        slot = int(m.group(4)) if m.group(4) is not None else None
                        pending_rva = (rva, off, slot)
                    continue

                if pending_rva is not None:
                    if stripped.startswith("[") or stripped.startswith("//"):
                        continue
                    m = METHOD_SIG_RE.match(s)
                    if m:
                        prefix, mname, params = m.groups()
                        tokens = prefix.split()
                        mods = {tok for tok in tokens if tok in METHOD_MODS}
                        rva, off, slot = pending_rva
                        sig = f"{mname}({params.strip()})"
                        cur_type.methods.append(
                            MethodInfo(mname, sig, rva, off, slot, mods, cur_type.key, cur_type.full_name)
                        )
                    pending_rva = None

        self._link_hierarchy()

    def _resolve_base_name(self, raw_base, current_ns):
        """raw_base 문자열을 DumpIndex의 TypeInfo key로 해석."""
        # 1. 정확히 일치 (네임스페이스 포함)
        if raw_base in self.by_full:
            return self.by_full[raw_base][0]
        # 2. 같은 네임스페이스 우선
        if current_ns:
            cand = f"{current_ns}.{raw_base}"
            if cand in self.by_full:
                return self.by_full[cand][0]
        # 3. 짧은 이름 정확 일치
        if raw_base in self.by_short:
            return self.by_short[raw_base][0]
        # 4. 제네릭 인자 제거 후 매칭 (예: IList<int> -> IList)
        stripped = strip_generic(raw_base)
        if "." in stripped:
            if stripped in self.by_full:
                return self.by_full[stripped][0]
            short_part = stripped.rsplit(".", 1)[-1]
            if short_part in self.by_stripped:
                return self.by_stripped[short_part][0]
        if stripped in self.by_stripped:
            # 같은 네임스페이스 우선
            if current_ns:
                for k in self.by_stripped[stripped]:
                    if self.types[k].namespace == current_ns:
                        return k
            return self.by_stripped[stripped][0]
        return None

    def _link_hierarchy(self):
        for key, ti in self.types.items():
            seen = set()
            for raw in ti.raw_bases:
                bkey = self._resolve_base_name(raw, ti.namespace)
                if bkey and bkey != key and bkey not in seen:
                    seen.add(bkey)
                    ti.base_keys.append(bkey)
                    self.children[bkey].append(key)

    def find_types(self, query):
        """사용자 쿼리(Namespace.Type, Type, 제네릭 제거 이름)로 타입 키 목록 반환."""
        q = query.strip()
        if q in self.by_full:
            return list(self.by_full[q])
        if q in self.by_short:
            return list(self.by_short[q])
        qs = strip_generic(q)
        if qs in self.by_full:
            return list(self.by_full[qs])
        if qs in self.by_stripped:
            return list(self.by_stripped[qs])
        # 대소문자 무시 부분 매칭은 제안용으로만 쓰고 여기서는 빈 리스트
        return []

    def suggest_types(self, query, limit=10):
        ql = query.lower()
        hits = [ti.full_name for ti in self.types.values() if ql in ti.full_name.lower()]
        return sorted(set(hits))[:limit]

    def ancestors_chain(self, key):
        """직접 베이스 클래스 체인(클래스 상속 우선)과 인터페이스 목록을 반환."""
        chain = []
        visited = {key}
        cur = key
        while True:
            ti = self.types[cur]
            # 첫 번째 non-interface 베이스를 부모 클래스로 간주 (C# 단일 상속)
            parent_cls = None
            for bk in ti.base_keys:
                if self.types[bk].kind != "interface" and bk not in visited:
                    parent_cls = bk
                    break
            if not parent_cls:
                break
            visited.add(parent_cls)
            chain.append(parent_cls)
            cur = parent_cls
        return chain

    def all_ancestors(self, key):
        """BFS로 모든 조상(클래스 + 인터페이스) 반환."""
        visited = set()
        order = []
        queue = deque(self.types[key].base_keys)
        while queue:
            k = queue.popleft()
            if k in visited or k == key:
                continue
            visited.add(k)
            order.append(k)
            queue.extend(self.types[k].base_keys)
        return order

    def all_descendants(self, key):
        """BFS로 모든 직·간접 하위 클래스/구현체 반환."""
        visited = set()
        order = []
        queue = deque(self.children.get(key, ()))
        while queue:
            k = queue.popleft()
            if k in visited or k == key:
                continue
            visited.add(k)
            order.append(k)
            queue.extend(self.children.get(k, ()))
        return order


def resolve_single_type(idx, query):
    keys = idx.find_types(query)
    if not keys:
        sug = idx.suggest_types(query)
        hint = f" 비슷한 타입: {', '.join(sug)}" if sug else ""
        die(f"타입을 찾을 수 없습니다: {query}.{hint}")
    if len(keys) > 1:
        names = ", ".join(idx.types[k].full_name for k in keys[:8])
        note(f"여러 타입이 일치해 첫 번째({idx.types[keys[0]].full_name})를 사용합니다. 후보: {names}")
    return keys[0]


def fmt_rva(rva):
    return f"0x{rva:x}" if rva >= 0 else "abstract/none"


def fmt_slot(slot):
    return f"Slot:{slot}" if slot is not None else "Slot:-"


def fmt_mods(mods):
    wanted = [m for m in ("abstract", "virtual", "override", "sealed", "new", "static") if m in mods]
    return " ".join(wanted)


# ───────────────────────── 서브커맨드: tree ─────────────────────────

def cmd_tree(args):
    idx = DumpIndex()
    idx.parse(args.dump)
    root_key = resolve_single_type(idx, args.type)
    root = idx.types[root_key]

    ancestors = idx.ancestors_chain(root_key)
    interfaces = [k for k in idx.all_ancestors(root_key) if idx.types[k].kind == "interface"]

    def build_subtree(k, depth, visited):
        ti = idx.types[k]
        node = {
            "type": ti.full_name,
            "kind": ti.kind,
            "typedef_index": ti.typedef_index,
            "children": [],
        }
        if args.max_depth is not None and depth >= args.max_depth:
            return node
        for ck in sorted(idx.children.get(k, ()), key=lambda x: idx.types[x].full_name):
            if ck in visited:
                continue
            node["children"].append(build_subtree(ck, depth + 1, visited | {ck}))
        return node

    tree_obj = build_subtree(root_key, 0, {root_key})

    if args.json:
        payload = {
            "target": root.full_name,
            "kind": root.kind,
            "raw_bases": root.raw_bases,
            "base_chain": [idx.types[k].full_name for k in ancestors],
            "interfaces": [idx.types[k].full_name for k in interfaces],
            "descendant_count": len(idx.all_descendants(root_key)),
            "tree": tree_obj,
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    lines = [
        f"=== 타입 상속 트리: {root.full_name} ({root.kind}) ===",
        f"원본 선언 베이스: {', '.join(root.raw_bases) if root.raw_bases else '(없음)'}",
    ]
    if ancestors:
        chain_str = " -> ".join([root.full_name] + [idx.types[k].full_name for k in ancestors])
        lines.append(f"상속 체인: {chain_str}")
    if interfaces:
        lines.append(f"구현 인터페이스 ({len(interfaces)}): {', '.join(idx.types[k].full_name for k in interfaces)}")

    desc = idx.all_descendants(root_key)
    lines.append(f"하위 타입/구현체 ({len(desc)}):")

    def render(node, prefix="", is_last=True, is_root=True):
        if is_root:
            lines.append(f"  {node['type']} [{node['kind']}]")
        else:
            branch = "└─ " if is_last else "├─ "
            lines.append(f"  {prefix}{branch}{node['type']} [{node['kind']}]")
        next_prefix = prefix + ("   " if is_last else "│  ") if not is_root else ""
        ch = node["children"]
        for i, c in enumerate(ch):
            render(c, next_prefix, i == len(ch) - 1, False)

    render(tree_obj)
    return "\n".join(lines)


# ───────────────────────── 서브커맨드: impls ─────────────────────────

def cmd_impls(args):
    idx = DumpIndex()
    idx.parse(args.dump)
    root_key = resolve_single_type(idx, args.type)
    root = idx.types[root_key]

    desc_keys = idx.all_descendants(root_key)
    desc_keys.sort(key=lambda k: idx.types[k].full_name)

    method_filter = args.method.strip() if args.method else None
    results = []

    for dk in desc_keys:
        ti = idx.types[dk]
        if args.concrete_only and ti.kind == "interface":
            continue
        matched_methods = []
        if method_filter:
            for m in ti.methods:
                if m.name == method_filter or m.sig == method_filter:
                    if args.concrete_only and m.rva < 0:
                        continue
                    matched_methods.append(m)
            if not matched_methods and args.concrete_only:
                continue
        results.append((ti, matched_methods))

    if args.json:
        payload = {
            "target": root.full_name,
            "kind": root.kind,
            "method_filter": method_filter,
            "count": len(results),
            "implementations": [
                {
                    "type": ti.full_name,
                    "kind": ti.kind,
                    "methods": [m.to_dict() for m in ms],
                }
                for ti, ms in results
            ],
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    header = f"=== 구현체/하위 타입: {root.full_name} ({root.kind}) — 총 {len(results)}개 ==="
    if method_filter:
        header += f" [메서드: {method_filter}]"
    lines = [header]

    for ti, ms in results:
        if method_filter:
            if ms:
                for m in ms:
                    mods = fmt_mods(m.mods)
                    mod_part = f" [{mods}]" if mods else ""
                    lines.append(
                        f"  {ti.full_name}::{m.sig}  RVA={fmt_rva(m.rva)}  {fmt_slot(m.slot)}{mod_part}"
                    )
            else:
                lines.append(f"  {ti.full_name} ({ti.kind}) — (직접 오버라이드 없음, 부모 구현 상속)")
        else:
            lines.append(f"  {ti.full_name} ({ti.kind})")
    return "\n".join(lines)


# ───────────────────────── 서브커맨드: overrides ─────────────────────────

def split_method_spec(args):
    if args.method and "::" in args.method:
        cls_part, meth_part = args.method.split("::", 1)
        return cls_part.strip(), meth_part.strip()
    if args.type and args.method:
        return args.type.strip(), args.method.strip()
    die("--method 'Class::Method' 또는 --type Class --method Method 형식으로 지정하세요.")


def cmd_overrides(args):
    idx = DumpIndex()
    idx.parse(args.dump)
    cls_query, meth_name = split_method_spec(args)
    target_key = resolve_single_type(idx, cls_query)
    target_ti = idx.types[target_key]

    # 대상 타입과 조상에서 해당 메서드(및 슬롯)를 찾음
    ancestors = idx.all_ancestors(target_key)
    ancestor_set = set(ancestors)
    descendants = idx.all_descendants(target_key)

    # 기준 슬롯 수집 (대상 또는 조상에서 동일 이름 메서드의 Slot)
    target_slots = set()
    for k in [target_key] + ancestors:
        for m in idx.types[k].methods:
            if m.name == meth_name or m.sig == meth_name:
                if m.slot is not None:
                    target_slots.add(m.slot)

    # 순서: 조상(최상위부터) -> 대상 -> 하위 타입(이름순)
    ordered_keys = list(reversed(ancestors)) + [target_key] + sorted(
        descendants, key=lambda k: idx.types[k].full_name
    )

    entries = []
    seen_keys = set()
    for k in ordered_keys:
        if k in seen_keys:
            continue
        seen_keys.add(k)
        ti = idx.types[k]
        role = "target" if k == target_key else ("ancestor" if k in ancestor_set else "descendant")
        for m in ti.methods:
            name_match = (m.name == meth_name or m.sig == meth_name)
            slot_match = (m.slot is not None and m.slot in target_slots and m.name == meth_name)
            if name_match or slot_match:
                entries.append((role, ti, m))

    if not entries:
        avail = sorted({m.name for m in target_ti.methods})[:15]
        hint = f" ({target_ti.full_name} 메서드 예: {', '.join(avail)})" if avail else ""
        die(f"{target_ti.full_name} 및 상속 계층에서 메서드 '{meth_name}'를 찾을 수 없습니다.{hint}")

    if args.json:
        payload = {
            "target": f"{target_ti.full_name}::{meth_name}",
            "slots": sorted(target_slots),
            "count": len(entries),
            "entries": [{"role": role, **m.to_dict()} for role, _, m in entries],
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    slot_str = ", ".join(str(s) for s in sorted(target_slots)) if target_slots else "미상"
    lines = [
        f"=== 오버라이드 체인: {target_ti.full_name}::{meth_name} (Slot: {slot_str}, 총 {len(entries)}개) ==="
    ]
    role_tag = {"ancestor": "BASE", "target": "SELF", "descendant": "SUB "}
    for role, ti, m in entries:
        mods = fmt_mods(m.mods)
        mod_part = f" [{mods}]" if mods else ""
        lines.append(
            f"  [{role_tag[role]}] {ti.full_name}::{m.sig}  RVA={fmt_rva(m.rva)}  {fmt_slot(m.slot)}{mod_part}"
        )
    return "\n".join(lines)


# ───────────────────────── 서브커맨드: slots ─────────────────────────

def cmd_slots(args):
    idx = DumpIndex()
    idx.parse(args.dump)
    target_key = resolve_single_type(idx, args.type)
    target_ti = idx.types[target_key]

    # 베이스 클래스 체인을 최상위 -> 자식으로 내려오며 슬롯 덮어쓰기 시뮬레이션
    chain = list(reversed(idx.ancestors_chain(target_key))) + [target_key]
    slot_table = {}  # slot_num -> (defining_ti, method, overridden_list)

    for k in chain:
        ti = idx.types[k]
        for m in ti.methods:
            if m.slot is None:
                continue
            if m.slot in slot_table:
                prev_ti, prev_m, history = slot_table[m.slot]
                history.append(prev_ti.full_name)
                slot_table[m.slot] = (ti, m, history)
            else:
                slot_table[m.slot] = (ti, m, [])

    sorted_slots = sorted(slot_table.items(), key=lambda kv: kv[0])

    if args.json:
        payload = {
            "target": target_ti.full_name,
            "chain": [idx.types[k].full_name for k in chain],
            "slot_count": len(sorted_slots),
            "slots": [
                {
                    "slot": slot_num,
                    "implemented_by": ti.full_name,
                    "is_own": ti.key == target_key,
                    "overrides": history,
                    **m.to_dict(),
                }
                for slot_num, (ti, m, history) in sorted_slots
            ],
        }
        return json.dumps(payload, ensure_ascii=False, indent=2)

    lines = [
        f"=== VTable 슬롯: {target_ti.full_name} (총 {len(sorted_slots)}개 슬롯) ===",
        f"상속 경로: {' -> '.join(idx.types[k].full_name for k in chain)}",
    ]
    for slot_num, (ti, m, history) in sorted_slots:
        own = "OWN " if ti.key == target_key else "INH "
        ov = f" (overrides {', '.join(history)})" if history else ""
        lines.append(
            f"  Slot {slot_num:3d} [{own}] {ti.full_name}::{m.sig}  RVA={fmt_rva(m.rva)}{ov}"
        )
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
        prog="il2cpp_vtable",
        description="Il2CppDumper dump.cs 기반 상속 트리 · 인터페이스 구현체 · 오버라이드 · vtable 슬롯 추적기",
    )
    ap.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add_common(p):
        p.add_argument("--dump", required=True, help="Il2CppDumper dump.cs 경로")
        p.add_argument("--json", action="store_true", help="JSON 형식으로 출력")
        p.add_argument("--out", help="결과를 저장할 파일 경로 (생략 시 stdout)")

    p_tree = sub.add_parser("tree", help="타입의 조상·인터페이스·하위 클래스 트리 출력")
    add_common(p_tree)
    p_tree.add_argument("--type", required=True, help="대상 타입 이름 (예: IDamageable, Game.Entity)")
    p_tree.add_argument("--max-depth", type=int, default=None, help="하위 트리 최대 깊이")
    p_tree.set_defaults(func=cmd_tree)

    p_impls = sub.add_parser("impls", help="인터페이스/베이스 클래스의 모든 구현체 및 메서드 RVA 조회")
    add_common(p_impls)
    p_impls.add_argument("--type", required=True, help="인터페이스 또는 베이스 클래스 이름")
    p_impls.add_argument("--method", help="특정 메서드 이름으로 필터링")
    p_impls.add_argument("--concrete-only", action="store_true", help="인터페이스 및 abstract 메서드 제외")
    p_impls.set_defaults(func=cmd_impls)

    p_ov = sub.add_parser("overrides", help="특정 메서드의 베이스~하위 오버라이드 체인 및 RVA 추적")
    add_common(p_ov)
    p_ov.add_argument("--type", help="대상 클래스/인터페이스 (--method에 ::가 없을 때)")
    p_ov.add_argument("--method", required=True, help="메서드 지정 (예: Entity::TakeDamage 또는 TakeDamage)")
    p_ov.set_defaults(func=cmd_overrides)

    p_slots = sub.add_parser("slots", help="클래스의 vtable 슬롯 테이블(상속 포함) 출력")
    add_common(p_slots)
    p_slots.add_argument("--type", required=True, help="대상 클래스 이름")
    p_slots.set_defaults(func=cmd_slots)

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

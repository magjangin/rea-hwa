"""Regression tests for il2cpp_vtable.py, il2cpp_meta.py, aob_scan.py, native_scan.py and their Node wrappers.

Run: python -I -m unittest discover -s tools -p "test_*.py" -v
"""

import json
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent

try:
    import capstone  # noqa: F401
    HAVE_CAPSTONE = True
except ImportError:
    HAVE_CAPSTONE = False

NODE = shutil.which("node")


def run(script, *args):
    return subprocess.run(
        [sys.executable, "-I", str(TOOLS / script), *args],
        capture_output=True, text=True, encoding="utf-8",
    )


def run_node(wrapper, *args):
    return subprocess.run(
        [NODE, str(TOOLS / wrapper), *args],
        capture_output=True, text=True, encoding="utf-8",
    )


def build_rich_pe(text, rdata, pdata=(), import_dir=(0, 0), base=0x180000000):
    """3-section x64 PE: .text @0x1000 (file 0x200), .rdata @0x2000 (file 0x400), .pdata @0x3000 (file 0x800)."""
    text = text.ljust(0x200, b"\xcc")
    rdata = rdata.ljust(0x400, b"\x00")
    pd = bytearray(0x200)
    for i, (b, e) in enumerate(pdata):
        struct.pack_into("<III", pd, 12 * i, b, e, 0x3100)
    pd[0x100] = 0x01

    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x40)
    hdr[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", hdr, 0x44, 0x8664, 3, 0, 0, 0, 0xF0, 0x2022)
    opt = 0x58
    struct.pack_into("<H", hdr, opt, 0x20B)
    struct.pack_into("<Q", hdr, opt + 24, base)
    struct.pack_into("<I", hdr, opt + 108, 16)
    # Import Directory (index 1 -> offset +8)
    struct.pack_into("<II", hdr, opt + 112 + 8, import_dir[0], import_dir[1])
    # Exception Directory .pdata (index 3 -> offset +24)
    if pdata:
        struct.pack_into("<II", hdr, opt + 112 + 24, 0x3000, len(pdata) * 12)

    sec = opt + 0xF0
    struct.pack_into("<8sIIIIIIHHI", hdr, sec, b".text", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", hdr, sec + 40, b".rdata", 0x400, 0x2000, 0x400, 0x400, 0, 0, 0, 0, 0x40000040)
    struct.pack_into("<8sIIIIIIHHI", hdr, sec + 80, b".pdata", 0x200, 0x3000, 0x200, 0x800, 0, 0, 0, 0, 0x40000040)
    return bytes(hdr) + text + rdata + bytes(pd)


def build_global_metadata(literals, symbols, version=29):
    """Minimal valid global-metadata.dat with stringLiteral + string pools."""
    hdr_size = 0x40
    # stringLiteralData
    sld = bytearray()
    sl_table = bytearray()
    for s in literals:
        enc = s.encode("utf-8")
        struct.pack_into("<II", sl_table, len(sl_table), 0, 0) if False else None
        sl_table.extend(struct.pack("<II", len(enc), len(sld)))
        sld.extend(enc)
    # symbols pool (null-terminated)
    sym_pool = bytearray(b"\x00")
    for s in symbols:
        sym_pool.extend(s.encode("utf-8") + b"\x00")

    sl_off = hdr_size
    sld_off = sl_off + len(sl_table)
    str_off = sld_off + len(sld)

    hdr = bytearray(hdr_size)
    struct.pack_into("<II", hdr, 0, 0xFAB11BAF, version)
    struct.pack_into("<IIIIII", hdr, 8, sl_off, len(sl_table), sld_off, len(sld), str_off, len(sym_pool))
    return bytes(hdr) + bytes(sl_table) + bytes(sld) + bytes(sym_pool)


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="new-tools-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def write(self, name, data):
        p = self.tmp / name
        p.write_bytes(data) if isinstance(data, bytes) else p.write_text(data, encoding="utf-8")
        return str(p)


# ───────────────────────── il2cpp_vtable ─────────────────────────

SAMPLE_DUMP_CS = """\
// Namespace: Game.Combat
public interface IDamageable // TypeDefIndex: 10
{
	// RVA: -1 Offset: -1 Slot: 0
	public abstract void TakeDamage(int amount);
}

// Namespace: Game.Combat
public class Entity : Dictionary<int, string>, IDamageable // TypeDefIndex: 11
{
	// RVA: 0x104000 Offset: 0x103400 VA: 0x180104000 Slot: 4
	public virtual void TakeDamage(int amount) { }

	// RVA: 0x104100 Offset: 0x103500 VA: 0x180104100 Slot: 5
	public virtual void Die() { }
}

// Namespace: Game.Combat
public class Boss : Entity // TypeDefIndex: 12
{
	// RVA: 0x105000 Offset: 0x104400 VA: 0x180105000 Slot: 4
	public override void TakeDamage(int amount) { }
}
"""


class Il2cppVtableTests(TempDirCase):
    def test_tree_impls_overrides_slots(self):
        dump = self.write("dump.cs", SAMPLE_DUMP_CS)

        # tree
        r = run("il2cpp_vtable.py", "tree", "--dump", dump, "--type", "IDamageable", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        data = json.loads(r.stdout)
        self.assertEqual(data["descendant_count"], 2)

        # impls with method filter
        r = run("il2cpp_vtable.py", "impls", "--dump", dump, "--type", "IDamageable",
                "--method", "TakeDamage", "--concrete-only", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        impls = json.loads(r.stdout)
        owners = [x["type"] for x in impls["implementations"]]
        self.assertEqual(owners, ["Game.Combat.Boss", "Game.Combat.Entity"])

        # overrides
        r = run("il2cpp_vtable.py", "overrides", "--dump", dump, "--method", "Entity::TakeDamage", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        ov = json.loads(r.stdout)
        self.assertEqual(ov["count"], 3)
        rvas = {e["owner"]: e["rva"] for e in ov["entries"]}
        self.assertIsNone(rvas["Game.Combat.IDamageable"])
        self.assertEqual(rvas["Game.Combat.Entity"], "0x104000")
        self.assertEqual(rvas["Game.Combat.Boss"], "0x105000")

        # slots: Boss inherits Slot 5 (Die) and overrides Slot 4 (TakeDamage)
        r = run("il2cpp_vtable.py", "slots", "--dump", dump, "--type", "Boss", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        sl = json.loads(r.stdout)
        by_slot = {s["slot"]: s for s in sl["slots"]}
        self.assertEqual(by_slot[4]["implemented_by"], "Game.Combat.Boss")
        self.assertTrue(by_slot[4]["is_own"])
        self.assertEqual(by_slot[4]["overrides"], ["Game.Combat.Entity"])
        self.assertEqual(by_slot[5]["implemented_by"], "Game.Combat.Entity")
        self.assertFalse(by_slot[5]["is_own"])


# ───────────────────────── il2cpp_meta ─────────────────────────

class Il2cppMetaTests(TempDirCase):
    def test_info_strings_symbols_on_valid_metadata(self):
        meta = self.write("global-metadata.dat", build_global_metadata(
            literals=["https://api.example.com/dlc", "NormalText", "DLC_PACK_01"],
            symbols=["Assembly-CSharp.dll", "SteamAPI", "DLCVerify", "ScoreManager"],
            version=29,
        ))

        r = run("il2cpp_meta.py", "info", "--meta", meta, "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        info = json.loads(r.stdout)
        self.assertEqual(info["status"], "normal")
        self.assertEqual(info["version"], 29)
        self.assertEqual(info["string_literals"]["count"], 3)

        r = run("il2cpp_meta.py", "strings", "--meta", meta, "--pattern", "dlc", "-i", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        strs = json.loads(r.stdout)
        self.assertEqual([x["value"] for x in strs["items"]], ["https://api.example.com/dlc", "DLC_PACK_01"])

        r = run("il2cpp_meta.py", "symbols", "--meta", meta, "--pattern", "SteamAPI|DLCVerify", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        syms = json.loads(r.stdout)
        self.assertEqual([x["name"] for x in syms["items"]], ["SteamAPI", "DLCVerify"])

    def test_detects_single_byte_xor_and_shifted_magic(self):
        raw = build_global_metadata(["hello"], ["World"], version=29)
        xored = bytes(b ^ 0x5A for b in raw)
        meta_xor = self.write("xor.dat", xored)
        r = run("il2cpp_meta.py", "info", "--meta", meta_xor, "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        info = json.loads(r.stdout)
        self.assertFalse(info["sanity_ok"])
        self.assertEqual(info["obfuscation_probes"]["single_byte_xor"]["key"], "0x5a")
        self.assertEqual(info["obfuscation_probes"]["single_byte_xor"]["decoded_version"], 29)

        shifted = self.write("shifted.dat", b"CUSTOMHDR0123456" + raw)
        r = run("il2cpp_meta.py", "info", "--meta", shifted, "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        info2 = json.loads(r.stdout)
        self.assertEqual(info2["obfuscation_probes"]["shifted_magic"]["offset"], "0x10")

    def test_rejects_negative_limit_and_min_len(self):
        meta = self.write("m.dat", build_global_metadata(["hello"], ["World"], version=29))
        r = run("il2cpp_meta.py", "strings", "--meta", meta, "--limit", "-1")
        self.assertEqual(r.returncode, 1)
        self.assertIn("--limit", r.stderr)
        r2 = run("il2cpp_meta.py", "symbols", "--meta", meta, "--min-len", "-1")
        self.assertEqual(r2.returncode, 1)
        self.assertIn("--min-len", r2.stderr)


# ───────────────────────── aob_scan ─────────────────────────

class AobScanTests(TempDirCase):
    def _make_func_bytes(self, call_target_rva, fn_rva, lea_target_rva):
        # 48 89 5C 24 08       mov [rsp+8], rbx
        # 57                   push rdi
        # 48 83 EC 20          sub rsp, 0x20
        # 48 8D 0D <disp32>    lea rcx, [rip + disp32]
        # E8 <rel32>           call target
        # 48 83 C4 20 5F C3    add rsp, 0x20; pop rdi; ret
        buf = bytearray(b"\x48\x89\x5C\x24\x08\x57\x48\x83\xEC\x20")
        lea_next = fn_rva + len(buf) + 7
        buf.extend(b"\x48\x8D\x0D" + struct.pack("<i", lea_target_rva - lea_next))
        call_next = fn_rva + len(buf) + 5
        buf.extend(b"\xE8" + struct.pack("<i", call_target_rva - call_next))
        buf.extend(b"\x48\x83\xC4\x20\x5F\xC3")
        return bytes(buf)

    @unittest.skipUnless(HAVE_CAPSTONE, "capstone required")
    def test_make_scan_and_verify_across_versions(self):
        # Old binary: func at 0x1000 calling 0x1080 and referencing 0x2000
        old_text = bytearray(0x200)
        fn_old = self._make_func_bytes(0x1080, 0x1000, 0x2000)
        old_text[0:len(fn_old)] = fn_old
        old_text[0x80] = 0xC3
        old_pe = self.write("old.dll", build_rich_pe(bytes(old_text), b"\x00" * 0x400))

        # New binary: same func shifted to 0x1040 calling 0x10C0 and referencing 0x2100
        new_text = bytearray(0x200)
        fn_new = self._make_func_bytes(0x10C0, 0x1040, 0x2100)
        new_text[0x40:0x40 + len(fn_new)] = fn_new
        new_text[0xC0] = 0xC3
        new_pe = self.write("new.dll", build_rich_pe(bytes(new_text), b"\x00" * 0x400))

        sj_old = self.write("old.json", json.dumps({"ScriptMethod": [{"Address": 0x1000, "Name": "Mgr$$Tick"}]}))
        sj_new = self.write("new.json", json.dumps({"ScriptMethod": [{"Address": 0x1040, "Name": "Mgr$$Tick"}]}))

        # make
        r = run("aob_scan.py", "make", "--binary", old_pe, "--script-json", sj_old, "--method", "Mgr::Tick",
                "--min-bytes", "22", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        made = json.loads(r.stdout)
        self.assertTrue(made["unique"])
        self.assertIn("??", made["pattern"])

        # scan on new binary
        r = run("aob_scan.py", "scan", "--binary", new_pe, "--pattern", made["pattern"],
                "--script-json", sj_new, "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        scanned = json.loads(r.stdout)
        self.assertEqual(scanned["match_count"], 1)
        self.assertEqual(scanned["matches"][0]["rva"], "0x1040")
        self.assertEqual(scanned["matches"][0]["method"], "Mgr$$Tick")

        # verify end-to-end
        r = run("aob_scan.py", "verify", "--old-binary", old_pe, "--old-script-json", sj_old,
                "--method", "Mgr::Tick", "--new-binary", new_pe, "--new-script-json", sj_new,
                "--min-bytes", "22", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        ver = json.loads(r.stdout)
        self.assertEqual(ver["verdict"], "matched_unique")
        self.assertEqual(ver["new_matches"][0]["rva"], "0x1040")
        self.assertEqual(ver["new_matches"][0]["delta"], 0x40)

    def test_rejects_invalid_rva_and_byte_bounds(self):
        pe = self.write("t.dll", build_rich_pe(b"\xC3", b"\x00" * 0x100))
        r = run("aob_scan.py", "make", "--binary", pe, "--rva", "bad_rva")
        self.assertEqual(r.returncode, 1)
        self.assertIn("RVA 형식이 잘못되었습니다", r.stderr)
        if HAVE_CAPSTONE:
            r2 = run("aob_scan.py", "make", "--binary", pe, "--rva", "0x1000", "--min-bytes", "32", "--max-bytes", "16")
            self.assertEqual(r2.returncode, 1)
            self.assertIn("--min-bytes", r2.stderr)


# ───────────────────────── native_scan ─────────────────────────

class NativeScanTests(TempDirCase):
    def test_strings_xref_imports_and_rtti(self):
        base = 0x180000000
        rdata = bytearray(0x400)

        # 1) ASCII string @ 0x2010, UTF-16LE string @ 0x2040
        s_ascii = b"SteamAPI_Init_Check\x00"
        rdata[0x10:0x10 + len(s_ascii)] = s_ascii
        s_utf16 = "LicenseValid".encode("utf-16le") + b"\x00\x00"
        rdata[0x40:0x40 + len(s_utf16)] = s_utf16

        # 2) Import Directory @ 0x2100 (1 descriptor + null), DLL name @ 0x2140,
        #    Hint/Name @ 0x2160, OriginalFirstThunk @ 0x2180, IAT(FirstThunk) @ 0x21A0
        struct.pack_into("<IIIII", rdata, 0x100, 0x2180, 0, 0, 0x2140, 0x21A0)
        rdata[0x140:0x14D] = b"steam_api64\x00\x00"
        struct.pack_into("<H", rdata, 0x160, 0)
        rdata[0x162:0x170] = b"SteamAPI_Init\x00"
        struct.pack_into("<Q", rdata, 0x180, 0x2160)
        struct.pack_into("<Q", rdata, 0x1A0, 0x2160)

        # 3) MSVC x64 RTTI:
        #    TypeDescriptor @ 0x2200 -> name at 0x2210: ".?AVPlayerController@@\x00"
        rtti_name = b".?AVPlayerController@@\x00"
        rdata[0x210:0x210 + len(rtti_name)] = rtti_name
        #    CompleteObjectLocator @ 0x2240: sig=1, off=0, cd=0, pTD=0x2200, pCD=0, pSelf=0x2240
        struct.pack_into("<IIIIII", rdata, 0x240, 1, 0, 0, 0x2200, 0, 0x2240)
        #    vtable[-1] @ 0x2280 = base + 0x2240, vtable[0] @ 0x2288 = base + 0x1000, vtable[1] = base + 0x1040
        struct.pack_into("<QQQ", rdata, 0x280, base + 0x2240, base + 0x1000, base + 0x1040)

        # .text @ 0x1000:
        #   func 0x1000..0x1030:
        #     0x1000: lea rcx, [rip + (0x2010 - 0x1007)]  (48 8D 0D disp32)
        #     0x1007: lea rdx, [rip + (0x2040 - 0x100E)]  (48 8D 15 disp32)
        #     0x100E: call qword ptr [rip + (0x21A0 - 0x1014)] (FF 15 disp32)
        #     0x1014: ret
        #   func 0x1040..0x1045: ret
        text = bytearray(0x200)
        text[0x00:0x07] = b"\x48\x8D\x0D" + struct.pack("<i", 0x2010 - 0x1007)
        text[0x07:0x0E] = b"\x48\x8D\x15" + struct.pack("<i", 0x2040 - 0x100E)
        text[0x0E:0x14] = b"\xFF\x15" + struct.pack("<i", 0x21A0 - 0x1014)
        text[0x14] = 0xC3
        text[0x40] = 0xC3

        pe = self.write(
            "game.exe",
            build_rich_pe(bytes(text), bytes(rdata), pdata=[(0x1000, 0x1015), (0x1040, 0x1041)], import_dir=(0x2100, 40)),
        )

        # strings-xref
        r = run("native_scan.py", "strings-xref", "--binary", pe, "--pattern", "SteamAPI_Init_Check|LicenseValid", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        sx = json.loads(r.stdout)
        self.assertEqual(sx["string_count"], 2)
        self.assertEqual(sx["xref_count"], 2)
        for m in sx["matches"]:
            self.assertEqual(m["xrefs"][0]["func_rva"], "0x1000")

        # imports + xrefs
        r = run("native_scan.py", "imports", "--binary", pe, "--filter", "SteamAPI", "--xrefs", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        imp = json.loads(r.stdout)
        self.assertEqual(imp["count"], 1)
        self.assertEqual(imp["imports"][0]["name"], "SteamAPI_Init")
        self.assertEqual(imp["imports"][0]["xrefs"][0]["insn_rva"], "0x100e")
        self.assertEqual(imp["imports"][0]["xrefs"][0]["func_rva"], "0x1000")

        # rtti
        r = run("native_scan.py", "rtti", "--binary", pe, "--pattern", "PlayerController", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        rt = json.loads(r.stdout)
        self.assertEqual(rt["count"], 1)
        cls = rt["classes"][0]
        self.assertEqual(cls["class"], "PlayerController")
        self.assertEqual(cls["vtables"][0]["vtable_rva"], "0x2288")
        self.assertEqual(cls["vtables"][0]["methods"], ["0x1000", "0x1040"])

    def test_rtti_single_pass_handles_more_than_four_classes(self):
        base = 0x180000000
        rdata = bytearray(0x600)
        text = bytearray(0x200)
        text[0] = 0xC3
        for i in range(6):
            td_off = i * 0x40
            name = f".?AVClass{i}@@\x00".encode("ascii")
            rdata[td_off + 0x10:td_off + 0x10 + len(name)] = name
            col_off = 0x200 + i * 0x20
            col_rva = 0x2000 + col_off
            struct.pack_into("<IIIIII", rdata, col_off, 1, 0, 0, 0x2000 + td_off, 0, col_rva)
            vt_off = 0x300 + i * 0x10
            struct.pack_into("<QQ", rdata, vt_off, base + col_rva, base + 0x1000)

        pe = self.write("many_rtti.exe", build_rich_pe(bytes(text), bytes(rdata)))
        r = run("native_scan.py", "rtti", "--binary", pe, "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        rt = json.loads(r.stdout)
        self.assertEqual(rt["count"], 6)
        for cls in rt["classes"]:
            self.assertEqual(len(cls["vtables"]), 1)
            self.assertEqual(cls["vtables"][0]["methods"], ["0x1000"])

    def test_rejects_corrupt_fat_macho(self):
        bad = struct.pack(">II", 0xCAFEBABE, 0x00000037) + b"\x00" * 64
        p = self.write("bad.class", bad)
        r = run("native_scan.py", "strings-xref", "--binary", p, "--pattern", "test")
        self.assertEqual(r.returncode, 1)
        self.assertIn("Fat Mach-O", r.stderr)


# ───────────────────────── tool_batch ─────────────────────────

class ToolBatchTests(TempDirCase):
    def test_parallel_jobs_with_per_job_timeout(self):
        dump = self.write("dump.cs", SAMPLE_DUMP_CS)
        meta = self.write("meta.dat", build_global_metadata(["HelloDLC"], ["SteamAPI"], version=29))
        jobs_path = self.write("jobs.json", json.dumps([
            {"id": "vtable", "tool": "il2cpp_vtable.py", "args": ["tree", "--dump", dump, "--type", "IDamageable", "--json"], "timeout": 30},
            {"id": "meta", "tool": "il2cpp_meta.py", "args": ["info", "--meta", meta, "--json"], "timeout": 30},
        ]))

        r = run("tool_batch.py", "--jobs", jobs_path, "--workers", "2", "--timeout", "120", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        res = json.loads(r.stdout)
        self.assertEqual(res["total"], 2)
        self.assertEqual(res["ok"], 2)
        self.assertEqual(res["timeout"], 0)
        by_id = {x["id"]: x for x in res["results"]}
        self.assertEqual(json.loads(by_id["vtable"]["stdout"])["descendant_count"], 2)
        self.assertEqual(json.loads(by_id["meta"]["stdout"])["version"], 29)

    def test_rejects_disallowed_tool_name(self):
        r = run("tool_batch.py", "--cmd", "evil.py --help")
        self.assertEqual(r.returncode, 1)
        self.assertIn("허용되지 않은 도구", r.stderr)

    def test_rejects_non_numeric_job_timeout(self):
        jobs_path = self.write("bad_jobs.json", json.dumps([
            {"id": "bad", "tool": "il2cpp_meta.py", "args": ["--version"], "timeout": None},
        ]))
        r = run("tool_batch.py", "--jobs", jobs_path)
        self.assertEqual(r.returncode, 1)
        self.assertIn("timeout", r.stderr)

    def test_rejects_bool_timeout_and_non_list_args(self):
        jobs_bool = self.write("bool_jobs.json", json.dumps([
            {"id": "bad", "tool": "il2cpp_meta.py", "args": ["--version"], "timeout": True},
        ]))
        r = run("tool_batch.py", "--jobs", jobs_bool)
        self.assertEqual(r.returncode, 1)
        self.assertIn("timeout", r.stderr)

        jobs_str = self.write("str_args.json", json.dumps([
            {"id": "bad", "tool": "il2cpp_meta.py", "args": "--version"},
        ]))
        r2 = run("tool_batch.py", "--jobs", jobs_str)
        self.assertEqual(r2.returncode, 1)
        self.assertIn("args", r2.stderr)


# ───────────────────────── Node wrappers ─────────────────────────

@unittest.skipUnless(NODE, "node required")
class NewWrapperTests(unittest.TestCase):
    def test_wrappers_respond_to_version(self):
        for mjs in ("il2cpp-vtable.mjs", "il2cpp-meta.mjs", "aob-scan.mjs", "native-scan.mjs", "tool-batch.mjs"):
            r = run_node(mjs, "--version")
            self.assertEqual(r.returncode, 0, f"{mjs}: {r.stderr}")
            self.assertIn("1.0", r.stdout)

    def test_wrapper_clamps_huge_timeout_env(self):
        import os
        env = {**os.environ, "REA_TOOL_TIMEOUT_SEC": "1000000000"}
        r = subprocess.run(
            [NODE, str(TOOLS / "il2cpp-meta.mjs"), "--version"],
            capture_output=True, text=True, encoding="utf-8", env=env,
        )
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("1.0", r.stdout)


if __name__ == "__main__":
    unittest.main()

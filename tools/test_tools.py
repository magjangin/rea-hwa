"""Regression tests for pe_slice.py, il2cpp_asm.py, il2cpp_scan.py and their Node wrappers.

Run: python -I -m unittest discover -s tools -p "test_*.py"
Uses small synthetic PE/ELF fixtures built in memory; needs capstone for the
disassembly tests (they are skipped when it is missing).
"""

import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS = Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))

import pe_slice  # noqa: E402

try:
    import capstone  # noqa: F401
    HAVE_CAPSTONE = True
except ImportError:
    HAVE_CAPSTONE = False

NODE = shutil.which("node")


def run(script, *args):
    return subprocess.run([sys.executable, "-I", str(TOOLS / script), *args],
                          capture_output=True, text=True, encoding="utf-8")


# ───────────────────────── fixtures ─────────────────────────

def build_pe(text, pdata, base=0x180000000):
    """Minimal x64 PE: .text @0x1000, .pdata @0x2000 (unwind byte at 0x2100)."""
    text = text.ljust(0x200, b"\xcc")
    pd = bytearray(0x200)
    for i, (b, e) in enumerate(pdata):
        struct.pack_into("<III", pd, 12 * i, b, e, 0x2100)
    pd[0x100] = 0x01                                   # unwind info v1, no flags
    hdr = bytearray(0x200)
    hdr[0:2] = b"MZ"
    struct.pack_into("<I", hdr, 0x3C, 0x40)
    hdr[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", hdr, 0x44, 0x8664, 2, 0, 0, 0, 0xF0, 0x2022)
    opt = 0x58
    struct.pack_into("<H", hdr, opt, 0x20B)
    struct.pack_into("<Q", hdr, opt + 24, base)
    struct.pack_into("<I", hdr, opt + 108, 16)
    struct.pack_into("<II", hdr, opt + 112 + 24, 0x2000, len(pdata) * 12)
    sec = opt + 0xF0
    struct.pack_into("<8sIIIIIIHHI", hdr, sec, b".text", 0x200, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    struct.pack_into("<8sIIIIIIHHI", hdr, sec + 40, b".pdata", 0x200, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0x40000040)
    return bytes(hdr) + text + bytes(pd)


def build_elf(machine, code_at):
    """ELF header + code placed at the given file offsets."""
    size = max(off + len(c) for off, c in code_at.items())
    blob = bytearray(size)
    blob[0:4] = b"\x7fELF"
    struct.pack_into("<H", blob, 0x12, machine)
    for off, c in code_at.items():
        blob[off:off + len(c)] = c
    return bytes(blob)


def dump_cs(entries):
    return "\n".join(f"// RVA: {rva:#x} Offset: {off:#x} VA: {rva:#x}" for rva, off in entries)


class TempDirCase(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="tools-test-"))
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)

    def write(self, name, data):
        p = self.tmp / name
        p.write_bytes(data) if isinstance(data, bytes) else p.write_text(data, encoding="utf-8")
        return str(p)

    def script_json(self, methods, strings=()):
        return self.write("script.json", json.dumps({
            "ScriptMethod": [{"Address": a, "Name": n} for a, n in methods],
            "ScriptString": [{"Address": a, "Value": v} for a, v in strings],
        }))


# ───────────────────────── pe_slice ─────────────────────────

class PeSliceTests(TempDirCase):
    def make_dll(self):
        # 0x1000: call 0x1020 ; ret   |   0x1020: ret
        text = bytearray(0x200)
        text[0:5] = b"\xE8" + struct.pack("<i", 0x1020 - 0x1005)
        text[5] = 0xC3
        text[0x20] = 0xC3
        return self.write("g.dll", build_pe(bytes(text), [(0x1000, 0x1006), (0x1020, 0x1021)]))

    @unittest.skipUnless(HAVE_CAPSTONE, "capstone required")
    def test_slice_by_method_names_target_and_callee(self):
        dll = self.make_dll()
        sj = self.script_json([(0x1000, "Cls$$Run"), (0x1020, "Cls$$Helper")])
        out = str(self.tmp / "out" / "s.dll")
        r = run("pe_slice.py", "--dll", dll, "--script-json", sj, "--method", "Cls::Run", "--out", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        names = json.loads(Path(out + ".names.json").read_text(encoding="utf-8"))
        self.assertEqual(names["names"]["0x180001000"], "Cls$$Run")
        self.assertEqual(names["names"]["0x180001020"], "Cls$$Helper")
        sliced, src = pe_slice.Pe(out), pe_slice.Pe(dll)
        self.assertEqual(sliced.base, src.base)
        self.assertEqual(sliced.read(0x1000, 6), src.read(0x1000, 6))

    def test_slice_by_rva_without_script_json(self):
        dll = self.make_dll()
        out = str(self.tmp / "s.dll")
        r = run("pe_slice.py", "--dll", dll, "--rva", "0x1020", "--out", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(pe_slice.Pe(out).read(0x1020, 1), b"\xC3")

    def test_func_end_uses_pdata(self):
        with pe_slice.Pe(self.make_dll()) as pe:
            self.assertEqual(pe.func_end(0x1000, []), 0x1006)

    def test_rejects_truncated_pe(self):
        r = run("pe_slice.py", "--dll", self.write("tiny.dll", b"MZ\x00\x00"), "--rva", "0x1000", "--out", str(self.tmp / "x.dll"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("PE 파일이 아닙니다", r.stderr)

        hdr = bytearray(0x60)
        hdr[0:2] = b"MZ"
        struct.pack_into("<I", hdr, 0x3C, 0x40)
        hdr[0x40:0x44] = b"PE\0\0"
        struct.pack_into("<HHIIIHH", hdr, 0x44, 0x8664, 1, 0, 0, 0, 0xF0, 0x2022)
        r2 = run("pe_slice.py", "--dll", self.write("trunc.dll", bytes(hdr)), "--rva", "0x1000", "--out", str(self.tmp / "x.dll"))
        self.assertEqual(r2.returncode, 1)
        self.assertIn("손상되었거나 잘렸습니다", r2.stderr)

    def test_unknown_class_fails_with_message(self):
        dll = self.make_dll()
        sj = self.script_json([(0x1000, "Cls$$Run")])
        r = run("pe_slice.py", "--dll", dll, "--script-json", sj, "--class", "Nope", "--out", str(self.tmp / "x.dll"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("클래스를 찾지 못했습니다", r.stderr)

    def test_rejects_non_pe(self):
        r = run("pe_slice.py", "--dll", self.write("n.bin", b"not a pe"), "--rva", "0x1000", "--out", str(self.tmp / "x.dll"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("PE 파일이 아닙니다", r.stderr)

    def test_rejects_invalid_rva_range_and_max_functions(self):
        dll = self.make_dll()
        out = str(self.tmp / "x.dll")
        r = run("pe_slice.py", "--dll", dll, "--rva", "0x1020-0x1000", "--out", out)
        self.assertEqual(r.returncode, 1)
        self.assertIn("범위가 잘못됐습니다", r.stderr)
        r2 = run("pe_slice.py", "--dll", dll, "--rva", "0x1000", "--max-functions", "0", "--out", out)
        self.assertEqual(r2.returncode, 1)
        self.assertIn("--max-functions", r2.stderr)

    def test_page_clamps_truncated_section_raw_data(self):
        pe_bytes = bytearray(build_pe(b"\xC3", [(0x1000, 0x1001)]))
        opt = 0x58
        sec = opt + 0xF0
        struct.pack_into("<I", pe_bytes, sec + 16, 0x4000)
        p = self.write("short_sec.dll", bytes(pe_bytes))
        with pe_slice.Pe(p) as pe:
            pg = pe.page(0x1000)
            self.assertEqual(len(pg), pe_slice.PAGE)
            self.assertEqual(pg[0], 0xC3)


# ───────────────────────── il2cpp_asm ─────────────────────────

@unittest.skipUnless(HAVE_CAPSTONE, "capstone required")
class Il2cppAsmTests(TempDirCase):
    def test_x64_elf_annotates_call_target(self):
        # A @0x100: call B ; ret    B @0x200: ret
        a = b"\xE8" + struct.pack("<i", 0x200 - 0x105) + b"\xC3"
        elf = self.write("lib.so", build_elf(0x3E, {0x100: a, 0x200: b"\xC3"}))
        dc = self.write("dump.cs", dump_cs([(0x100, 0x100), (0x200, 0x200)]))
        sj = self.script_json([(0x100, "Cls$$A"), (0x200, "Cls$$B")])
        r = run("il2cpp_asm.py", "--binary", elf, "--dump", dc, "--script-json", sj, "--method", "Cls::A")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("→ Cls$$B", r.stdout)

    def test_arm64_elf_annotates_bl_and_string(self):
        words = [0x94000040,        # bl 0x200
                 0xB0000000,        # adrp x0, 0x1000
                 0x91004000,        # add x0, x0, #0x10
                 0xD65F03C0]        # ret
        a = b"".join(struct.pack("<I", w) for w in words)
        elf = self.write("lib.so", build_elf(0xB7, {0x100: a, 0x200: struct.pack("<I", 0xD65F03C0)}))
        dc = self.write("dump.cs", dump_cs([(0x100, 0x100), (0x200, 0x200)]))
        sj = self.script_json([(0x100, "Cls$$A"), (0x200, "Cls$$B")], strings=[(0x1010, "hi")])
        r = run("il2cpp_asm.py", "--binary", elf, "--dump", dc, "--script-json", sj, "--method", "Cls::A")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("→ Cls$$B", r.stdout)
        self.assertIn('&StringLiteral "hi"', r.stdout)

    def test_oversized_function_is_reported_as_truncated(self):
        cap = 0x4000
        elf = self.write("lib.so", build_elf(0x3E, {0x100: b"\x90" * (cap + 0x200)}))
        dc = self.write("dump.cs", dump_cs([(0x100, 0x100), (0x100 + cap + 0x100, 0x100 + cap + 0x100)]))
        sj = self.script_json([(0x100, "Cls$$Big"), (0x100 + cap + 0x100, "Cls$$Next")])
        r = run("il2cpp_asm.py", "--binary", elf, "--dump", dc, "--script-json", sj, "--method", "Cls::Big")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("잘렸습니다", r.stderr)
        self.assertIn("※ 잘림", r.stdout)

    def test_normal_function_has_no_truncation_warning(self):
        elf = self.write("lib.so", build_elf(0x3E, {0x100: b"\xC3", 0x200: b"\xC3"}))
        dc = self.write("dump.cs", dump_cs([(0x100, 0x100), (0x200, 0x200)]))
        sj = self.script_json([(0x100, "Cls$$A"), (0x200, "Cls$$B")])
        r = run("il2cpp_asm.py", "--binary", elf, "--dump", dc, "--script-json", sj, "--method", "Cls::A")
        self.assertNotIn("잘렸습니다", r.stderr)

    def test_check_encryption_flags_encrypted_macho(self):
        def macho(cryptid):
            hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 1, 24, 0, 0)
            return hdr + struct.pack("<IIIIII", 0x2C, 24, 0, 0, cryptid, 0)
        enc = run("il2cpp_asm.py", "--check-encryption", self.write("enc", macho(1)))
        self.assertEqual(enc.returncode, 2, enc.stdout)
        plain = run("il2cpp_asm.py", "--check-encryption", self.write("plain", macho(0)))
        self.assertEqual(plain.returncode, 0, plain.stdout)

    def test_rejects_unsupported_binary(self):
        r = run("il2cpp_asm.py", "--binary", self.write("x", b"junk" * 64),
                "--dump", self.write("d.cs", dump_cs([(1, 1)])), "--script-json", self.script_json([(1, "A$$B")]),
                "--method", "A::B")
        self.assertEqual(r.returncode, 1)
        self.assertIn("PE · ELF · Mach-O가 아닙니다", r.stderr)

    def test_rejects_truncated_binary(self):
        r = run("il2cpp_asm.py", "--binary", self.write("tiny.so", b"\x7fELF\x02\x01"),
                "--dump", self.write("d.cs", dump_cs([(1, 1)])), "--script-json", self.script_json([(1, "A$$B")]),
                "--method", "A::B")
        self.assertEqual(r.returncode, 1)
        self.assertIn("잘렸습니다", r.stderr)

    def test_skips_attribute_line_rva_comments(self):
        elf = self.write("lib.so", build_elf(0x3E, {0x100: b"\x90\x90\xC3", 0x200: b"\xC3"}))
        dc = self.write(
            "dump.cs",
            "\n".join([
                "// RVA: 0x100 Offset: 0x100 VA: 0x100",
                "\t[Attr] // RVA: 0x101 Offset: 0x101 VA: 0x101",
                "// RVA: 0x200 Offset: 0x200 VA: 0x200",
            ]),
        )
        sj = self.script_json([(0x100, "Cls$$A"), (0x200, "Cls$$B")])
        r = run("il2cpp_asm.py", "--binary", elf, "--dump", dc, "--script-json", sj, "--method", "Cls::A")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("0x100 바이트 추정", r.stdout)
        self.assertIn("ret", r.stdout)


# ───────────────────────── il2cpp_scan ─────────────────────────

def build_code(machine, code_at, fill=b"\xCC"):
    """ELF header + code at file offsets; gaps hold padding like a real linker."""
    size = max(off + len(c) for off, c in code_at.items())
    blob = bytearray(fill * size)
    blob[0:0x14] = bytes(0x14)
    blob[0:4] = b"\x7fELF"
    struct.pack_into("<H", blob, 0x12, machine)
    for off, c in code_at.items():
        blob[off:off + len(c)] = c
    return bytes(blob)


def scan_dump(methods, fields=(), cls="Cls", namespace="Game", extra=""):
    """dump.cs with one class: fields [(decl, offset)], methods [(rva, signature)] (offset == rva)."""
    lines = [f"// Namespace: {namespace}", f"public class {cls} // TypeDefIndex: 1", "{", "\t// Fields"]
    lines += [f"\t{decl}; // {off:#x}" for decl, off in fields]
    lines += ["", "\t// Methods", ""]
    for rva, sig in methods:
        lines += [f"\t// RVA: {rva:#x} Offset: {rva:#x} VA: {rva:#x}", f"\t{sig} {{ }}", ""]
    lines += ["}", extra]
    return "\n".join(lines)


def arm(*words):
    return b"".join(struct.pack("<I", w) for w in words)


X64_RET = b"\xC3"
ARM_RET = 0xD65F03C0


def x64_rel(op, site, dest):
    return bytes([op]) + struct.pack("<i", dest - (site + 5))


@unittest.skipUnless(HAVE_CAPSTONE, "capstone required")
class Il2cppScanTests(TempDirCase):
    def scan(self, *args):
        return run("il2cpp_scan.py", *args)

    def test_callers_x64_finds_call_and_tail_jump_and_drops_mid_instruction_bytes(self):
        # A: call C   B: jmp C   C: ret   D: movabs rax, <bytes that look like call C>
        decoy_site = 0x402
        decoy = b"\x48\xB8" + x64_rel(0xE8, decoy_site, 0x300) + b"\x00\x00\x00" + X64_RET
        elf = self.write("lib.so", build_code(0x3E, {
            0x100: x64_rel(0xE8, 0x100, 0x300) + X64_RET,
            0x200: x64_rel(0xE9, 0x200, 0x300),
            0x300: X64_RET,
            0x400: decoy,
        }))
        dump = self.write("dump.cs", scan_dump([(0x100, "public void A()"), (0x200, "public void B()"),
                                                (0x300, "public void C()"), (0x400, "public void D()")]))
        r = self.scan("callers", "--binary", elf, "--dump", dump, "--method", "Cls::C")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("직접 호출 2곳", r.stdout)
        self.assertIn("Game.Cls::A\n  0x00000100  call", r.stdout)
        self.assertIn("Game.Cls::B\n  0x00000200  jmp", r.stdout)
        self.assertNotIn("Game.Cls::D\n", r.stdout)
        self.assertIn("1개는 버렸습니다", r.stdout)

    def test_callers_arm64_and_shared_address_warning(self):
        elf = self.write("lib.so", build_code(0xB7, {
            0x100: arm(0x94000040, ARM_RET),          # bl 0x200
            0x180: arm(0x14000020),                   # b 0x200 (tail call)
            0x200: arm(ARM_RET),
        }, fill=b"\x00"))
        dump = self.write("dump.cs", scan_dump([(0x100, "public void A()"), (0x180, "public void B()"),
                                                (0x200, "public void C()"), (0x200, "public void Twin()")]))
        r = self.scan("callers", "--binary", elf, "--dump", dump, "--method", "Cls::C")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("0x00000100  bl", r.stdout)
        self.assertIn("0x00000180  b ", r.stdout)
        self.assertIn("메서드 2개가 같은 코드를 공유", r.stdout)

    def test_callers_unknown_method_lists_class_methods(self):
        elf = self.write("lib.so", build_code(0x3E, {0x100: X64_RET}))
        dump = self.write("dump.cs", scan_dump([(0x100, "public void A()")]))
        r = self.scan("callers", "--binary", elf, "--dump", dump, "--method", "Cls::Nope")
        self.assertEqual(r.returncode, 1)
        self.assertIn("메서드를 찾지 못했습니다", r.stderr)
        self.assertIn("A", r.stderr)

    def test_fields_x64_classifies_write_read_modify_by_property_name(self):
        elf = self.write("lib.so", build_code(0x3E, {
            0x100: b"\x89\x51\x18" + X64_RET,          # mov [rcx+0x18], edx
            0x200: b"\x8B\x41\x18" + X64_RET,          # mov eax, [rcx+0x18]
            0x300: b"\xFF\x41\x18" + X64_RET,          # inc dword [rcx+0x18]
            0x400: b"\x8B\x41\x20" + X64_RET,          # other field: mov eax, [rcx+0x20]
        }))
        dump = self.write("dump.cs", scan_dump(
            [(0x100, "public void set_Count(int value)"), (0x200, "public int get_Count()"),
             (0x300, "public void Add()"), (0x400, "public int get_Other()")],
            fields=[("private int <Count>k__BackingField", 0x18), ("private int other", 0x20)]))
        r = self.scan("fields", "--binary", elf, "--dump", dump, "--class", "Cls", "--field", "Count")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("<Count>k__BackingField (int, 오프셋 0x18)", r.stdout)
        self.assertIn("결과: 수정 1곳, 쓰기 1곳, 읽기 1곳", r.stdout)
        self.assertNotIn("get_Other", r.stdout)

    def test_fields_arm64_load_and_store(self):
        elf = self.write("lib.so", build_code(0xB7, {
            0x100: arm(0xB9001801, ARM_RET),            # str w1, [x0, #0x18]
            0x200: arm(0xB9401800, ARM_RET),            # ldr w0, [x0, #0x18]
        }, fill=b"\x00"))
        dump = self.write("dump.cs", scan_dump([(0x100, "public void Set(int v)"), (0x200, "public int Get()")],
                                               fields=[("public int score", 0x18)]))
        r = self.scan("fields", "--binary", elf, "--dump", dump, "--class", "Cls", "--field", "score")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("결과: 쓰기 1곳, 읽기 1곳", r.stdout)

    def test_fields_refuses_static_field(self):
        elf = self.write("lib.so", build_code(0x3E, {0x100: X64_RET}))
        dump = self.write("dump.cs", scan_dump([(0x100, "public void A()")],
                                               fields=[("public static Cls Instance", 0x0)]))
        r = self.scan("fields", "--binary", elf, "--dump", dump, "--class", "Cls", "--field", "Instance")
        self.assertEqual(r.returncode, 1)
        self.assertIn("정적(static) 필드", r.stderr)

    def test_diff_separates_moved_changed_added_removed(self):
        def body_e(value):
            return b"\xB8" + struct.pack("<I", value) + X64_RET          # mov eax, value ; ret
        old = self.write("old.so", build_code(0x3E, {
            0x100: x64_rel(0xE8, 0x100, 0x200) + X64_RET,                # A: call B
            0x200: X64_RET,                                              # B
            0x300: X64_RET,                                              # D (removed later)
            0x400: body_e(1),                                            # E
        }))
        new = self.write("new.so", build_code(0x3E, {
            0x180: x64_rel(0xE8, 0x180, 0x300) + X64_RET,                # A moved, B moved further
            0x300: X64_RET,                                              # B
            0x380: X64_RET,                                              # C (added)
            0x480: body_e(2),                                            # E changed
        }))
        old_dump = self.write("old.cs", scan_dump([(0x100, "public void A()"), (0x200, "public void B()"),
                                                   (0x300, "public void D()"), (0x400, "public int E()")]))
        new_dump = self.write("new.cs", scan_dump([(0x180, "public void A()"), (0x300, "public void B()"),
                                                   (0x380, "public void C()"), (0x480, "public int E()")]))
        r = self.scan("diff", "--old-binary", old, "--old-dump", old_dump, "--new-binary", new, "--new-dump", new_dump)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("메서드: 추가 1, 삭제 1, 공통 3", r.stdout)
        self.assertIn("내용 바뀜 1, 위치만 바뀜 2, 그대로 0", r.stdout)
        self.assertIn("## 내용이 바뀐 메서드 (1)\n  Game.Cls::public int E()", r.stdout)

    def test_diff_without_binaries_compares_names_only(self):
        old_dump = self.write("old.cs", scan_dump([(0x100, "public void A()")]))
        new_dump = self.write("new.cs", scan_dump([(0x100, "public void A()"), (0x200, "public void A(int x)")]))
        r = self.scan("diff", "--old-dump", old_dump, "--new-dump", new_dump)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("메서드: 추가 1, 삭제 0, 공통 1", r.stdout)
        self.assertIn("내용 비교는 하지 않았습니다", r.stdout)

    def test_dump_parser_reads_generic_instances_and_ignores_attribute_rvas(self):
        import il2cpp_scan
        generic = "\n".join(["\t/* GenericInstMethod :", "\t|", "\t|-RVA: 0x500 Offset: 0x500 VA: 0x500",
                             "\t|-List<System.Int32>.Add", "\t*/"])
        text = scan_dump([(0x100, "public void A()")]).replace(
            "\t// Methods\n", "\t// Methods\n\t[Attr] // RVA: 0x999 Offset: 0x999 VA: 0x999\n") + "\n" + \
            scan_dump([(0x200, "public void Add(T item)")], cls="List<T>", namespace="", extra=generic)
        dump = il2cpp_scan.Dump(self.write("dump.cs", text))
        self.assertNotIn(0x999, dump.by_rva)
        self.assertEqual([(m.cls, m.name) for m in dump.by_rva[0x500]], [("List<System.Int32>", "Add")])
        self.assertEqual(dump.containing(0x510), 0x500)

    def test_invalid_rva_and_offset_exit_cleanly(self):
        elf = self.write("lib.so", build_code(0x3E, {0x100: X64_RET}))
        dump = self.write("dump.cs", scan_dump([(0x100, "public void A()")]))
        r = self.scan("callers", "--binary", elf, "--dump", dump, "--rva", "not_hex")
        self.assertEqual(r.returncode, 1)
        self.assertIn("잘못됐습니다", r.stderr)
        r2 = self.scan("fields", "--binary", elf, "--dump", dump, "--class", "Cls", "--offset", "xyz")
        self.assertEqual(r2.returncode, 1)
        self.assertIn("잘못됐습니다", r2.stderr)


# ───────────────────────── Node wrappers ─────────────────────────

@unittest.skipUnless(NODE, "node required")
class WrapperTests(TempDirCase):
    def node(self, script, *args):
        return subprocess.run([NODE, str(TOOLS / script), *args], capture_output=True, text=True, encoding="utf-8")

    def test_forwards_success(self):
        for wrapper, tag in (("il2cpp-asm.mjs", "il2cpp_asm"), ("pe-slice.mjs", "pe_slice"),
                             ("il2cpp-scan.mjs", "il2cpp_scan")):
            r = self.node(wrapper, "--version")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(tag, r.stdout)

    def test_forwards_failure_exit_code(self):
        r = self.node("pe-slice.mjs", "--dll", str(self.tmp / "missing.dll"), "--rva", "0x1", "--out", str(self.tmp / "o.dll"))
        self.assertNotEqual(r.returncode, 0)

    @unittest.skipIf(os.name == "nt", "POSIX signals only")
    def test_signal_killed_child_is_not_success(self):
        fake = self.tmp / "bin"
        fake.mkdir()
        py = fake / "python3"
        py.write_text("#!/bin/sh\nkill -9 $$\n")
        py.chmod(0o755)
        env = {**os.environ, "PATH": f"{fake}{os.pathsep}{os.environ['PATH']}"}
        r = subprocess.run([NODE, str(TOOLS / "il2cpp-asm.mjs"), "--version"], capture_output=True, text=True, env=env)
        self.assertEqual(r.returncode, 1)
        self.assertIn("terminated", r.stderr)


if __name__ == "__main__":
    unittest.main()

import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { collectEntriesWithCoverage } from "../../tests/fixtures/artifactEntries.js";
import { ArtifactResourceScope } from "../resources/index.js";
import { extractArtifact } from "./extraction/ArtifactExtraction.js";
import { CriwareCpkArtifactReader } from "./CriwareCpkArtifactReader.js";

const dirs: string[] = [];
const makeTempFile = (name: string, data: Uint8Array): string => {
  const dir = mkdtempSync(join(tmpdir(), "cpk-test-"));
  dirs.push(dir);
  const file = join(dir, name);
  writeFileSync(file, data);
  return file;
};

afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

type UtfCol =
  | { readonly name: string; readonly type: "u32"; readonly values: number[] }
  | {
      readonly name: string;
      readonly type: "string";
      readonly values: string[];
    };

const buildSimpleUtf = (
  tableName: string,
  rowCount: number,
  cols: readonly UtfCol[],
): Buffer => {
  const strings: Buffer[] = [Buffer.from(`${tableName}\0`, "utf8")];
  let strLen = strings[0]!.length;
  const colDefs = Buffer.alloc(cols.length * 5);
  for (let i = 0; i < cols.length; i++) {
    colDefs[i * 5] = 0x50 | (cols[i]!.type === "u32" ? 4 : 10);
    colDefs.writeUInt32BE(strLen, i * 5 + 1);
    const b = Buffer.from(`${cols[i]!.name}\0`, "utf8");
    strings.push(b);
    strLen += b.length;
  }
  const rowWidth = cols.length * 4;
  const rowsBuf = Buffer.alloc(rowCount * rowWidth);
  for (let r = 0; r < rowCount; r++) {
    for (let c = 0; c < cols.length; c++) {
      const col = cols[c]!;
      const off = r * rowWidth + c * 4;
      if (col.type === "u32") {
        rowsBuf.writeUInt32BE(col.values[r]!, off);
      } else {
        rowsBuf.writeUInt32BE(strLen, off);
        const b = Buffer.from(`${col.values[r]!}\0`, "utf8");
        strings.push(b);
        strLen += b.length;
      }
    }
  }
  const strBuf = Buffer.concat(strings);
  const rowsRel = 24 + colDefs.length;
  const stringsRel = rowsRel + rowsBuf.length;
  const dataRel = stringsRel + strBuf.length;
  const hdr = Buffer.alloc(32);
  hdr.write("@UTF", 0, "ascii");
  hdr.writeUInt32BE(dataRel, 4);
  hdr.writeUInt16BE(rowsRel, 10);
  hdr.writeUInt32BE(stringsRel, 12);
  hdr.writeUInt32BE(dataRel, 16);
  hdr.writeUInt32BE(0, 20);
  hdr.writeUInt16BE(cols.length, 24);
  hdr.writeUInt16BE(rowWidth, 26);
  hdr.writeUInt32BE(rowCount, 28);
  return Buffer.concat([hdr, colDefs, rowsBuf, strBuf]);
};

describe("CriwareCpkArtifactReader", () => {
  it("lists and extracts uncompressed members from a CPK with @UTF TOC", async () => {
    const filePayload = Buffer.from("AFS2_INSIDE_CPK");
    const tocOffset = 16 + 200; // placeholder offset adjusted below
    const cpkHeaderUtf = buildSimpleUtf("CpkHeader", 1, [
      { name: "TocOffset", type: "u32", values: [0] },
      { name: "ContentOffset", type: "u32", values: [0] },
    ]);
    const actualTocOffset = 16 + cpkHeaderUtf.length;
    void tocOffset;
    const headerUtf = buildSimpleUtf("CpkHeader", 1, [
      { name: "TocOffset", type: "u32", values: [actualTocOffset] },
      { name: "ContentOffset", type: "u32", values: [actualTocOffset] },
    ]);

    const tocUtfSample = buildSimpleUtf("CpkTocInfo", 1, [
      { name: "DirName", type: "string", values: ["sound"] },
      { name: "FileName", type: "string", values: ["bgm.awb"] },
      { name: "FileSize", type: "u32", values: [filePayload.length] },
      { name: "ExtractSize", type: "u32", values: [filePayload.length] },
      { name: "FileOffset", type: "u32", values: [0] },
    ]);
    const payloadRelOffset = 16 + tocUtfSample.length;
    const tocUtf = buildSimpleUtf("CpkTocInfo", 1, [
      { name: "DirName", type: "string", values: ["sound"] },
      { name: "FileName", type: "string", values: ["bgm.awb"] },
      { name: "FileSize", type: "u32", values: [filePayload.length] },
      { name: "ExtractSize", type: "u32", values: [filePayload.length] },
      { name: "FileOffset", type: "u32", values: [payloadRelOffset] },
    ]);

    const cpkHdr = Buffer.alloc(16);
    cpkHdr.write("CPK ", 0, "ascii");
    cpkHdr.writeBigUInt64LE(BigInt(headerUtf.length), 8);

    const tocHdr = Buffer.alloc(16);
    tocHdr.write("TOC ", 0, "ascii");
    tocHdr.writeBigUInt64LE(BigInt(tocUtf.length), 8);

    const cpkBytes = Buffer.concat([
      cpkHdr,
      headerUtf,
      tocHdr,
      tocUtf,
      filePayload,
    ]);
    const cpkPath = makeTempFile("data.cpk", cpkBytes);

    const { entries, coverage } = await collectEntriesWithCoverage(
      new CriwareCpkArtifactReader(cpkPath),
    );
    expect(coverage[0]?.status).toBe("complete");
    expect(entries.map((e) => e.path)).toEqual(["sound/bgm.awb"]);

    const outDir = join(mkdtempSync(join(tmpdir(), "cpk-out-")), "extracted");
    dirs.push(outDir);
    const resourceScope = new ArtifactResourceScope();
    try {
      const extracted = await extractArtifact({
        inputPath: cpkPath,
        inputFormat: "criware-cpk",
        outputRoot: outDir,
        environment: {},
        integrityPolicy: "fail",
        resourceScope,
      });
      expect(extracted.artifacts.map((a) => a.relative_path)).toEqual([
        "sound/bgm.awb",
      ]);
      const actual = readFileSync(join(outDir, "sound/bgm.awb"));
      expect(Buffer.compare(actual, filePayload)).toBe(0);
    } finally {
      await resourceScope.close();
    }
  });

  it("reports unknown coverage when CPK header @UTF is masked/encrypted", async () => {
    const cpkHdr = Buffer.alloc(16);
    cpkHdr.write("CPK ", 0, "ascii");
    cpkHdr.writeBigUInt64LE(32n, 8);
    const masked = Buffer.alloc(32, 0x1f);
    const cpkPath = makeTempFile("enc.cpk", Buffer.concat([cpkHdr, masked]));
    const { entries, coverage } = await collectEntriesWithCoverage(
      new CriwareCpkArtifactReader(cpkPath),
    );
    expect(coverage[0]?.status).toBe("unknown");
    expect(entries).toEqual([]);
  });
});

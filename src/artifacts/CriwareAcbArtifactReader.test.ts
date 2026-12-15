import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { collectEntriesWithCoverage } from "../../tests/fixtures/artifactEntries.js";
import { ArtifactResourceScope } from "../resources/index.js";
import { extractArtifact } from "./extraction/ArtifactExtraction.js";
import { CriwareAcbArtifactReader } from "./CriwareAcbArtifactReader.js";

const dirs: string[] = [];
const makeTempFile = (name: string, data: Uint8Array): string => {
  const dir = mkdtempSync(join(tmpdir(), "acb-test-"));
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
    }
  | {
      readonly name: string;
      readonly type: "bytes";
      readonly values: Buffer[];
    };

const buildUtfTable = (
  tableName: string,
  rowCount: number,
  cols: readonly UtfCol[],
): Buffer => {
  const strings: Buffer[] = [Buffer.from(`${tableName}\0`, "utf8")];
  let strLen = strings[0]!.length;
  const colNameOffsets: number[] = [];
  for (const col of cols) {
    colNameOffsets.push(strLen);
    const b = Buffer.from(`${col.name}\0`, "utf8");
    strings.push(b);
    strLen += b.length;
  }

  const dataChunks: Buffer[] = [];
  let dataLen = 0;
  const rowWidth = cols.reduce(
    (sum, c) => sum + (c.type === "bytes" ? 8 : 4),
    0,
  );
  const colDefs = Buffer.alloc(cols.length * 5);
  for (let i = 0; i < cols.length; i++) {
    const typeCode =
      cols[i]!.type === "u32" ? 4 : cols[i]!.type === "string" ? 10 : 11;
    colDefs[i * 5] = 0x50 | typeCode;
    colDefs.writeUInt32BE(colNameOffsets[i]!, i * 5 + 1);
  }

  const rowsBuf = Buffer.alloc(rowCount * rowWidth);
  for (let r = 0; r < rowCount; r++) {
    let off = r * rowWidth;
    for (const col of cols) {
      if (col.type === "u32") {
        rowsBuf.writeUInt32BE(col.values[r]!, off);
        off += 4;
      } else if (col.type === "string") {
        rowsBuf.writeUInt32BE(strLen, off);
        const b = Buffer.from(`${col.values[r]!}\0`, "utf8");
        strings.push(b);
        strLen += b.length;
        off += 4;
      } else {
        const blob = col.values[r]!;
        rowsBuf.writeUInt32BE(dataLen, off);
        rowsBuf.writeUInt32BE(blob.length, off + 4);
        dataChunks.push(blob);
        dataLen += blob.length;
        off += 8;
      }
    }
  }

  const strBuf = Buffer.concat(strings);
  const dataBuf = Buffer.concat(dataChunks);
  const rowsRel = 24 + colDefs.length;
  const stringsRel = rowsRel + rowsBuf.length;
  const dataRel = stringsRel + strBuf.length;
  const tableSize = dataRel + dataBuf.length;

  const hdr = Buffer.alloc(32);
  hdr.write("@UTF", 0, "ascii");
  hdr.writeUInt32BE(tableSize, 4);
  hdr.writeUInt16BE(rowsRel, 10);
  hdr.writeUInt32BE(stringsRel, 12);
  hdr.writeUInt32BE(dataRel, 16);
  hdr.writeUInt32BE(0, 20);
  hdr.writeUInt16BE(cols.length, 24);
  hdr.writeUInt16BE(rowWidth, 26);
  hdr.writeUInt32BE(rowCount, 28);

  return Buffer.concat([hdr, colDefs, rowsBuf, strBuf, dataBuf]);
};

describe("CriwareAcbArtifactReader", () => {
  it("parses ACB cue/waveform summary and extracts embedded memory.awb", async () => {
    const cueTable = buildUtfTable("Cue", 2, [
      { name: "CueId", type: "u32", values: [0, 1] },
    ]);
    const wfTable = buildUtfTable("Waveform", 2, [
      { name: "EncodeType", type: "u32", values: [2, 6] },
    ]);
    const embeddedAwb = Buffer.from("AFS2_EMBEDDED_DUMMY");
    const acbBytes = buildUtfTable("ACB_HEADER", 1, [
      { name: "Name", type: "string", values: ["bgm_pack"] },
      { name: "Version", type: "u32", values: [0x01340000] },
      { name: "CueTable", type: "bytes", values: [cueTable] },
      { name: "WaveformTable", type: "bytes", values: [wfTable] },
      { name: "AwbFile", type: "bytes", values: [embeddedAwb] },
    ]);

    const acbPath = makeTempFile("bgm.acb", acbBytes);
    const reader = new CriwareAcbArtifactReader(acbPath);
    const { entries, coverage } = await collectEntriesWithCoverage(reader);
    expect(coverage[0]?.status).toBe("complete");
    expect(entries.map((e) => e.path)).toEqual(["memory.awb"]);
    expect(reader.formatMetadata()).toMatchObject({
      kind: "criware-acb",
      table_name: "ACB_HEADER",
      asset_name: "bgm_pack",
      cue_count: 2,
      waveform_count: 2,
      encode_types: [2, 6],
      has_memory_awb: true,
    });

    const outDir = join(mkdtempSync(join(tmpdir(), "acb-out-")), "extracted");
    dirs.push(outDir);
    const resourceScope = new ArtifactResourceScope();
    try {
      const extracted = await extractArtifact({
        inputPath: acbPath,
        inputFormat: "criware-acb",
        outputRoot: outDir,
        environment: {},
        integrityPolicy: "fail",
        resourceScope,
      });
      expect(extracted.artifacts.map((a) => a.relative_path)).toEqual([
        "memory.awb",
      ]);
      const actual = readFileSync(join(outDir, "memory.awb"));
      expect(Buffer.compare(actual, embeddedAwb)).toBe(0);
    } finally {
      await resourceScope.close();
    }
  });
});

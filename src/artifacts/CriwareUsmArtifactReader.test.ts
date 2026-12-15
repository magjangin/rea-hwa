import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { collectEntriesWithCoverage } from "../../tests/fixtures/artifactEntries.js";
import { ArtifactResourceScope } from "../resources/index.js";
import { extractArtifact } from "./extraction/ArtifactExtraction.js";
import { CriwareUsmArtifactReader } from "./CriwareUsmArtifactReader.js";

const dirs: string[] = [];
const makeTempFile = (name: string, data: Uint8Array): string => {
  const dir = mkdtempSync(join(tmpdir(), "usm-test-"));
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

const buildSimpleUtf = (tableName: string, cols: readonly UtfCol[]): Buffer => {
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
  const rowsBuf = Buffer.alloc(rowWidth);
  for (let c = 0; c < cols.length; c++) {
    const col = cols[c]!;
    const off = c * 4;
    if (col.type === "u32") {
      rowsBuf.writeUInt32BE(col.values[0]!, off);
    } else {
      rowsBuf.writeUInt32BE(strLen, off);
      const b = Buffer.from(`${col.values[0]!}\0`, "utf8");
      strings.push(b);
      strLen += b.length;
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
  hdr.writeUInt32BE(1, 28);
  return Buffer.concat([hdr, colDefs, rowsBuf, strBuf]);
};

const buildUsmChunk = (
  id: string,
  payloadType: number,
  channelNumber: number,
  payload: Buffer,
): Buffer => {
  const hdr = Buffer.alloc(32);
  hdr.write(id, 0, "ascii");
  hdr.writeUInt32BE(24 + payload.length, 4);
  hdr[9] = 0x18; // dataOffset = 24
  hdr.writeUInt16BE(channelNumber, 12);
  hdr[15] = payloadType & 0x03;
  return Buffer.concat([hdr, payload]);
};

describe("CriwareUsmArtifactReader", () => {
  it("parses CRID/@SFV/@SFA metadata and extracts video/audio chunk payloads", async () => {
    const cridUtf = buildSimpleUtf("CRIUSF_DIR_INFO", [
      { name: "filename", type: "string", values: ["opening.usm"] },
    ]);
    const sfvUtf = buildSimpleUtf("VIDEO_HDRINFO", [
      { name: "width", type: "u32", values: [1920] },
      { name: "height", type: "u32", values: [1080] },
      { name: "mpeg_codec", type: "u32", values: [5] },
    ]);
    const sfaUtf = buildSimpleUtf("AUDIO_HDRINFO", [
      { name: "audio_codec", type: "u32", values: [4] },
      { name: "sampling_rate", type: "u32", values: [48000] },
      { name: "num_channels", type: "u32", values: [2] },
    ]);
    const videoFrame = Buffer.from("H264_NAL_FRAME_DATA");
    const audioFrame = Buffer.from("HCA_AUDIO_FRAME");

    const usmBytes = Buffer.concat([
      buildUsmChunk("CRID", 1, 0, cridUtf),
      buildUsmChunk("@SFV", 1, 0, sfvUtf),
      buildUsmChunk("@SFA", 1, 0, sfaUtf),
      buildUsmChunk("@SFV", 0, 0, videoFrame),
      buildUsmChunk("@SFA", 0, 0, audioFrame),
    ]);

    const usmPath = makeTempFile("opening.usm", usmBytes);
    const reader = new CriwareUsmArtifactReader(usmPath);
    const { entries, coverage } = await collectEntriesWithCoverage(reader);
    expect(coverage[0]?.status).toBe("complete");
    expect(entries.map((e) => e.path)).toEqual([
      "00000_CRID_ch0.utf",
      "00001_SFV_ch0.utf",
      "00002_SFA_ch0.utf",
      "00003_SFV_ch0.bin",
      "00004_SFA_ch0.bin",
    ]);
    expect(reader.formatMetadata()).toMatchObject({
      kind: "criware-usm",
      crid_filename: "opening.usm",
      chunk_count: 5,
      width: 1920,
      height: 1080,
      video_codec: 5,
      audio_codec: 4,
      sample_rate: 48000,
      channels: 2,
      has_video: true,
      has_audio: true,
      has_alpha: false,
    });

    const outDir = join(mkdtempSync(join(tmpdir(), "usm-out-")), "extracted");
    dirs.push(outDir);
    const resourceScope = new ArtifactResourceScope();
    try {
      const extracted = await extractArtifact({
        inputPath: usmPath,
        inputFormat: "criware-usm",
        outputRoot: outDir,
        environment: {},
        integrityPolicy: "fail",
        resourceScope,
      });
      expect(extracted.artifacts.map((a) => a.relative_path)).toEqual([
        "00000_CRID_ch0.utf",
        "00001_SFV_ch0.utf",
        "00002_SFA_ch0.utf",
        "00003_SFV_ch0.bin",
        "00004_SFA_ch0.bin",
      ]);
      const actualVideo = readFileSync(join(outDir, "00003_SFV_ch0.bin"));
      expect(Buffer.compare(actualVideo, videoFrame)).toBe(0);
    } finally {
      await resourceScope.close();
    }
  });
});

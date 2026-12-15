import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { collectEntriesWithCoverage } from "../../tests/fixtures/artifactEntries.js";
import { ArtifactResourceScope } from "../resources/index.js";
import { extractArtifact } from "./extraction/ArtifactExtraction.js";
import { CriwareAwbArtifactReader } from "./CriwareAwbArtifactReader.js";

const dirs: string[] = [];
const makeTempFile = (name: string, data: Uint8Array): string => {
  const dir = mkdtempSync(join(tmpdir(), "awb-test-"));
  dirs.push(dir);
  const file = join(dir, name);
  writeFileSync(file, data);
  return file;
};

afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

const buildAwb = (options: {
  readonly subkey?: number;
  readonly alignment?: number;
  readonly waves: readonly { readonly id: number; readonly data: Buffer }[];
}): Buffer => {
  const alignment = options.alignment ?? 32;
  const subkey = options.subkey ?? 0;
  const count = options.waves.length;
  const tableBytes = 16 + count * 2 + (count + 1) * 4;
  const hdr = Buffer.alloc(tableBytes);
  hdr.write("AFS2", 0, "ascii");
  hdr[4] = 2;
  hdr[5] = 4;
  hdr.writeUInt16LE(2, 6);
  hdr.writeUInt32LE(count, 8);
  hdr.writeUInt16LE(alignment, 12);
  hdr.writeUInt16LE(subkey, 14);

  let pos = 16;
  for (const w of options.waves) {
    hdr.writeUInt16LE(w.id, pos);
    pos += 2;
  }

  let cursor = Math.ceil(tableBytes / alignment) * alignment;
  const paddings: Buffer[] = [Buffer.alloc(cursor - tableBytes)];
  const chunks: Buffer[] = [];
  for (let i = 0; i < count; i++) {
    hdr.writeUInt32LE(cursor, pos + i * 4);
    const w = options.waves[i]!;
    chunks.push(w.data);
    const next = cursor + w.data.length;
    const alignedNext = Math.ceil(next / alignment) * alignment;
    if (i < count - 1 && alignedNext > next) {
      chunks.push(Buffer.alloc(alignedNext - next));
      cursor = alignedNext;
    } else {
      cursor = next;
    }
  }
  hdr.writeUInt32LE(cursor, pos + count * 4);
  return Buffer.concat([hdr, ...paddings, ...chunks]);
};

describe("CriwareAwbArtifactReader", () => {
  it("inventories and extracts aligned wave entries", async () => {
    const w0 = Buffer.from("HCA0_DATA");
    const w1 = Buffer.from("HCA1_LONGER_DATA");
    const awbPath = makeTempFile(
      "bgm.awb",
      buildAwb({
        waves: [
          { id: 10, data: w0 },
          { id: 25, data: w1 },
        ],
      }),
    );

    const { entries, coverage } = await collectEntriesWithCoverage(
      new CriwareAwbArtifactReader(awbPath),
    );
    expect(coverage[0]?.status).toBe("complete");
    expect(entries.map((e) => e.path)).toEqual([
      "wave_0000_id_10.bin",
      "wave_0001_id_25.bin",
    ]);

    const outDir = join(mkdtempSync(join(tmpdir(), "awb-out-")), "extracted");
    dirs.push(outDir);
    const resourceScope = new ArtifactResourceScope();
    try {
      const extracted = await extractArtifact({
        inputPath: awbPath,
        inputFormat: "criware-awb",
        outputRoot: outDir,
        environment: {},
        integrityPolicy: "fail",
        resourceScope,
      });
      expect(extracted.artifacts.map((a) => a.relative_path)).toEqual([
        "wave_0000_id_10.bin",
        "wave_0001_id_25.bin",
      ]);
      const actual = readFileSync(join(outDir, "wave_0001_id_25.bin"));
      expect(Buffer.compare(actual, w1)).toBe(0);
    } finally {
      await resourceScope.close();
    }
  });

  it("marks entries encrypted when subkey is non-zero", async () => {
    const awbPath = makeTempFile(
      "enc.awb",
      buildAwb({
        subkey: 0x1234,
        waves: [{ id: 1, data: Buffer.from("enc") }],
      }),
    );
    const { entries, coverage } = await collectEntriesWithCoverage(
      new CriwareAwbArtifactReader(awbPath),
    );
    expect(coverage[0]?.status).toBe("unknown");
    expect(entries[0]?.encrypted).toBe(true);
  });

  it("probes HCA, WAV, and OGG wave codecs and assigns matching extensions", async () => {
    const hca = Buffer.alloc(38);
    hca.write("HCA\0", 0, "ascii");
    hca.writeUInt16BE(0x0200, 4);
    hca.writeUInt16BE(0x26, 6);
    hca.write("fmt\0", 8, "ascii");
    hca[12] = 2; // channels
    hca[13] = 0;
    hca[14] = 0xbb;
    hca[15] = 0x80; // 48000 Hz (0x00BB80)
    hca.write("ciph", 24, "ascii");
    hca.writeUInt16BE(0, 28);

    const wav = Buffer.alloc(44);
    wav.write("RIFF", 0, "ascii");
    wav.write("WAVE", 8, "ascii");
    wav.write("fmt ", 12, "ascii");
    wav.writeUInt16LE(2, 22);
    wav.writeUInt32LE(44100, 24);

    const ogg = Buffer.from("OggS\x00\x02dummy_vorbis_opus");

    const awbPath = makeTempFile(
      "codecs.awb",
      buildAwb({
        waves: [
          { id: 1, data: hca },
          { id: 2, data: wav },
          { id: 3, data: ogg },
        ],
      }),
    );
    const { entries } = await collectEntriesWithCoverage(
      new CriwareAwbArtifactReader(awbPath),
    );
    expect(entries.map((e) => e.path)).toEqual([
      "wave_0000_id_1.hca",
      "wave_0001_id_2.wav",
      "wave_0002_id_3.ogg",
    ]);
    expect(entries[0]?.formatMetadata).toMatchObject({
      kind: "criware-awb-entry",
      codec: "hca",
      channels: 2,
      sample_rate: 48000,
      cipher_type: 0,
    });
    expect(entries[1]?.formatMetadata).toMatchObject({
      kind: "criware-awb-entry",
      codec: "wav",
      channels: 2,
      sample_rate: 44100,
    });
    expect(entries[2]?.formatMetadata).toMatchObject({
      kind: "criware-awb-entry",
      codec: "ogg",
    });
  });
});

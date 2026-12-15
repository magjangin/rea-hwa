import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { collectEntriesWithCoverage } from "../../tests/fixtures/artifactEntries.js";
import { recognizeArtifactFormat } from "../domain/artifactFormatRecognition.js";
import { ArtifactResourceScope } from "../resources/index.js";
import { extractArtifact } from "./extraction/ArtifactExtraction.js";
import {
  FmodBankArtifactReader,
  FmodFsb5ArtifactReader,
} from "./FmodArtifactReaders.js";

const dirs: string[] = [];
const makeTempFile = (name: string, data: Uint8Array): string => {
  const dir = mkdtempSync(join(tmpdir(), "fmod-test-"));
  dirs.push(dir);
  const file = join(dir, name);
  writeFileSync(file, data);
  return file;
};

afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

interface Fsb5Sample {
  readonly name: string;
  readonly data: Buffer;
  /** Index into FSB5's sample-rate table (8 = 44100 Hz). */
  readonly rateIndex?: number;
  /** Index into FSB5's channel table (1 = stereo). */
  readonly channelIndex?: number;
  readonly frames: number;
  /** Written as a frequency extra chunk, overriding the rate index. */
  readonly frequency?: number;
}

const align32 = (value: number) => Math.ceil(value / 32) * 32;

const buildFsb5 = (samples: readonly Fsb5Sample[], codec = 15) => {
  const headers: Buffer[] = [];
  let dataOffset = 0;
  const payloads: Buffer[] = [];
  for (const sample of samples) {
    const units = dataOffset / 32;
    const hasChunk = sample.frequency === undefined ? 0 : 1;
    const low =
      (hasChunk |
        ((sample.rateIndex ?? 8) << 1) |
        ((sample.channelIndex ?? 1) << 5) |
        ((units & 0x1ffffff) << 7)) >>>
      0;
    const high = (((units >>> 25) & 3) | (sample.frames << 2)) >>> 0;
    const header = Buffer.alloc(8);
    header.writeUInt32LE(low, 0);
    header.writeUInt32LE(high, 4);
    headers.push(header);
    if (sample.frequency !== undefined) {
      const chunk = Buffer.alloc(8);
      chunk.writeUInt32LE(((4 << 1) | (2 << 25)) >>> 0, 0);
      chunk.writeUInt32LE(sample.frequency, 4);
      headers.push(chunk);
    }
    const padded = Buffer.alloc(align32(sample.data.length));
    sample.data.copy(padded);
    payloads.push(padded);
    dataOffset += padded.length;
  }
  const sampleHeaders = Buffer.concat(headers);
  const nameOffsets = Buffer.alloc(samples.length * 4);
  const names: Buffer[] = [];
  let nameAt = nameOffsets.length;
  samples.forEach((sample, index) => {
    nameOffsets.writeUInt32LE(nameAt, index * 4);
    const name = Buffer.from(`${sample.name}\0`, "utf8");
    names.push(name);
    nameAt += name.length;
  });
  const nameTable = Buffer.concat([nameOffsets, ...names]);
  const data = Buffer.concat(payloads);
  const header = Buffer.alloc(0x3c);
  header.write("FSB5", 0, "latin1");
  header.writeUInt32LE(1, 4);
  header.writeUInt32LE(samples.length, 8);
  header.writeUInt32LE(sampleHeaders.length, 0x0c);
  header.writeUInt32LE(nameTable.length, 0x10);
  header.writeUInt32LE(data.length, 0x14);
  header.writeUInt32LE(codec, 0x18);
  return Buffer.concat([header, sampleHeaders, nameTable, data]);
};

const riffChunk = (id: string, payload: Buffer): Buffer => {
  const header = Buffer.alloc(8);
  header.write(id, 0, "latin1");
  header.writeUInt32LE(payload.length, 4);
  const pad = payload.length & 1 ? Buffer.alloc(1) : Buffer.alloc(0);
  return Buffer.concat([header, payload, pad]);
};

const buildBank = (sound: Buffer): Buffer => {
  const fmt = Buffer.alloc(8);
  fmt.writeUInt32LE(0x84, 0);
  const body = Buffer.concat([
    Buffer.from("FEV ", "latin1"),
    riffChunk("FMT ", fmt),
    riffChunk("LIST", Buffer.from("PROJdummy!", "latin1")),
    riffChunk("SND ", sound),
  ]);
  const header = Buffer.alloc(8);
  header.write("RIFF", 0, "latin1");
  header.writeUInt32LE(body.length, 4);
  return Buffer.concat([header, body]);
};

const sampleA = Buffer.from("vorbis-frames-of-sample-a");
const sampleB = Buffer.from(
  "vorbis-frames-of-sample-b-which-is-longer-than-32",
);

describe("FmodFsb5ArtifactReader", () => {
  it("is recognized and lists sample payloads with declared facts", async () => {
    const fsb = buildFsb5([
      { name: "bgm_intro", data: sampleA, frames: 1000 },
      {
        name: "../evil/name",
        data: sampleB,
        frames: 2000,
        channelIndex: 0,
        frequency: 32000,
      },
    ]);
    expect(
      recognizeArtifactFormat({ prefix: fsb, fileSize: fsb.length }),
    ).toMatchObject({ state: "recognized", format: "fmod-fsb5" });

    const path = makeTempFile("music.fsb", fsb);
    const reader = new FmodFsb5ArtifactReader(path);
    const { entries, coverage } = await collectEntriesWithCoverage(reader);
    expect(coverage[0]?.status).toBe("complete");
    expect(entries.map((entry) => entry.path)).toEqual([
      "0000_bgm_intro.bin",
      "0001__evil_name.bin",
    ]);
    expect(entries[0]?.formatMetadata).toMatchObject({
      kind: "fmod-fsb5-entry",
      name: "bgm_intro",
      codec: "vorbis",
      sample_rate: 44100,
      channels: 2,
      frame_count: 1000,
      data_offset: 0,
    });
    expect(entries[1]?.formatMetadata).toMatchObject({
      sample_rate: 32000,
      channels: 1,
      frame_count: 2000,
      data_offset: 32,
    });
    expect(reader.formatMetadata()).toMatchObject({
      kind: "fmod-fsb5",
      sample_count: 2,
      codec: "vorbis",
    });

    const outDir = join(mkdtempSync(join(tmpdir(), "fsb-out-")), "out");
    dirs.push(outDir);
    const resourceScope = new ArtifactResourceScope();
    try {
      await extractArtifact({
        inputPath: path,
        inputFormat: "fmod-fsb5",
        outputRoot: outDir,
        environment: {},
        integrityPolicy: "fail",
        resourceScope,
      });
      const first = readFileSync(join(outDir, "0000_bgm_intro.bin"));
      expect(first.subarray(0, sampleA.length).equals(sampleA)).toBe(true);
      expect(first.length).toBe(32);
    } finally {
      await resourceScope.close();
    }
  });

  it("names MPEG samples .mp3 and refuses a truncated sample blob", async () => {
    const fsb = buildFsb5([{ name: "sfx", data: sampleA, frames: 1 }], 11);
    const { entries } = await collectEntriesWithCoverage(
      new FmodFsb5ArtifactReader(makeTempFile("sfx.fsb", fsb)),
    );
    expect(entries[0]?.path).toBe("0000_sfx.mp3");

    const cut = makeTempFile("cut.fsb", fsb.subarray(0, fsb.length - 4));
    const truncated = new FmodFsb5ArtifactReader(cut);
    try {
      await expect(collectEntriesWithCoverage(truncated)).rejects.toThrow(
        /truncated/u,
      );
    } finally {
      await truncated.close();
    }
  });
});

describe("FmodBankArtifactReader", () => {
  it("exposes the FSB5 inside the SND chunk after padding", async () => {
    const fsb = buildFsb5([{ name: "a", data: sampleA, frames: 10 }]);
    const bank = buildBank(Buffer.concat([Buffer.alloc(20), fsb]));
    expect(
      recognizeArtifactFormat({ prefix: bank, fileSize: bank.length }),
    ).toMatchObject({ state: "recognized", format: "fmod-bank" });

    const path = makeTempFile("Master.bank", bank);
    const reader = new FmodBankArtifactReader(path);
    const { entries, coverage } = await collectEntriesWithCoverage(reader);
    expect(coverage[0]?.status).toBe("complete");
    expect(entries.map((entry) => entry.path)).toEqual(["sound_0.fsb"]);
    expect(entries[0]?.declaredSize).toBe(fsb.length);
    expect(reader.formatMetadata()).toMatchObject({
      kind: "fmod-bank",
      format_version: 0x84,
      sound_bank_count: 1,
      encrypted_sound_bank_count: 0,
    });
    expect(reader.formatMetadata()?.chunks.map((chunk) => chunk.id)).toEqual([
      "FMT ",
      "LIST",
      "SND ",
    ]);

    const outDir = join(mkdtempSync(join(tmpdir(), "bank-out-")), "out");
    dirs.push(outDir);
    const resourceScope = new ArtifactResourceScope();
    try {
      await extractArtifact({
        inputPath: path,
        inputFormat: "fmod-bank",
        outputRoot: outDir,
        environment: {},
        integrityPolicy: "fail",
        resourceScope,
      });
      expect(readFileSync(join(outDir, "sound_0.fsb")).equals(fsb)).toBe(true);
    } finally {
      await resourceScope.close();
    }
  });

  it("lists an SND chunk without FSB5 magic as encrypted", async () => {
    const bank = buildBank(Buffer.from("scrambled-bytes-without-magic!"));
    const { entries, coverage } = await collectEntriesWithCoverage(
      new FmodBankArtifactReader(makeTempFile("enc.bank", bank)),
    );
    expect(coverage[0]?.status).toBe("unknown");
    expect(entries[0]).toMatchObject({
      path: "sound_0.encrypted.bin",
      encrypted: true,
    });
  });
});

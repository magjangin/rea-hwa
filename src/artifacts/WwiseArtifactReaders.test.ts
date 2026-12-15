import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { collectEntriesWithCoverage } from "../../tests/fixtures/artifactEntries.js";
import { recognizeArtifactFormat } from "../domain/artifactFormatRecognition.js";
import { ArtifactResourceScope } from "../resources/index.js";
import { extractArtifact } from "./extraction/ArtifactExtraction.js";
import {
  WwiseBnkArtifactReader,
  WwisePckArtifactReader,
  WwiseWemArtifactReader,
} from "./WwiseArtifactReaders.js";

const dirs: string[] = [];
const makeTempFile = (name: string, data: Uint8Array): string => {
  const dir = mkdtempSync(join(tmpdir(), "wwise-test-"));
  dirs.push(dir);
  const file = join(dir, name);
  writeFileSync(file, data);
  return file;
};

afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

const recognize = (bytes: Buffer) =>
  recognizeArtifactFormat({ prefix: bytes, fileSize: bytes.length });

const chunk = (id: string, payload: Buffer, little = true, pad = true) => {
  const header = Buffer.alloc(8);
  header.write(id, 0, "latin1");
  if (little) header.writeUInt32LE(payload.length, 4);
  else header.writeUInt32BE(payload.length, 4);
  const padding = pad && payload.length & 1 ? Buffer.alloc(1) : Buffer.alloc(0);
  return Buffer.concat([header, payload, padding]);
};

const fmtPayload = (tag: number, little = true) => {
  const fmt = Buffer.alloc(0x18);
  const u16 = (value: number, at: number) =>
    little ? fmt.writeUInt16LE(value, at) : fmt.writeUInt16BE(value, at);
  const u32 = (value: number, at: number) =>
    little ? fmt.writeUInt32LE(value, at) : fmt.writeUInt32BE(value, at);
  u16(tag, 0);
  u16(2, 2);
  u32(48000, 4);
  u32(24000, 8);
  u16(0, 12);
  u16(0, 14);
  return fmt;
};

const buildWem = (tag: number, little = true, extra: Buffer[] = []) => {
  const body = Buffer.concat([
    Buffer.from("WAVE", "latin1"),
    chunk("fmt ", fmtPayload(tag, little), little),
    ...extra,
    chunk("data", Buffer.from("odd-sized-audio"), little),
  ]);
  const header = Buffer.alloc(8);
  header.write(little ? "RIFF" : "RIFX", 0, "latin1");
  if (little) header.writeUInt32LE(body.length, 4);
  else header.writeUInt32BE(body.length, 4);
  return Buffer.concat([header, body]);
};

describe("WwiseWemArtifactReader", () => {
  it("recognizes Wwise Vorbis and lists its chunks with fmt facts", async () => {
    const wem = buildWem(0xffff);
    expect(recognize(wem)).toMatchObject({
      state: "recognized",
      format: "wwise-wem",
    });
    const reader = new WwiseWemArtifactReader(makeTempFile("1234.wem", wem));
    const { entries, coverage } = await collectEntriesWithCoverage(reader);
    expect(coverage[0]?.status).toBe("complete");
    expect(entries.map((entry) => entry.path)).toEqual([
      "chunks/0.fmt",
      "chunks/1.data",
    ]);
    expect(reader.formatMetadata()).toMatchObject({
      kind: "wwise-wem",
      byte_order: "little",
      codec: "vorbis",
      channels: 2,
      sample_rate: 48000,
    });
  });

  it("claims RIFX and akd-marked streams but not a plain PCM WAVE", async () => {
    expect(recognize(buildWem(0x0001))?.format).not.toBe("wwise-wem");
    expect(recognize(buildWem(0x0166))?.format).toBe("riff-xma2");
    expect(
      recognize(buildWem(0x0166, true, [chunk("akd ", Buffer.alloc(16))]))
        ?.format,
    ).not.toBe("riff-xma2");

    const rifx = buildWem(0x0166, false);
    expect(recognize(rifx)?.format).toBe("wwise-wem");
    const reader = new WwiseWemArtifactReader(makeTempFile("x.wem", rifx));
    await collectEntriesWithCoverage(reader);
    expect(reader.formatMetadata()).toMatchObject({
      byte_order: "big",
      codec: "xma2",
      sample_rate: 48000,
    });
  });
});

const buildBnk = (little = true) => {
  const u32 = (value: number) => {
    const word = Buffer.alloc(4);
    if (little) word.writeUInt32LE(value);
    else word.writeUInt32BE(value);
    return word;
  };
  const media = [
    { id: 111, data: Buffer.from("first-embedded-wem") },
    { id: 222, data: Buffer.from("second-embedded-wem-data") },
  ];
  const index: Buffer[] = [];
  const blobs: Buffer[] = [];
  let at = 0;
  for (const item of media) {
    index.push(u32(item.id), u32(at), u32(item.data.length));
    const padded = Buffer.alloc(Math.ceil(item.data.length / 16) * 16);
    item.data.copy(padded);
    blobs.push(padded);
    at += padded.length;
  }
  const bkhd = Buffer.concat([u32(0x8c), u32(0xabcd), u32(7), Buffer.alloc(8)]);
  const hirc = Buffer.concat([u32(3), Buffer.alloc(12)]);
  return {
    media,
    bytes: Buffer.concat([
      chunk("BKHD", bkhd, little, false),
      chunk("DIDX", Buffer.concat(index), little, false),
      chunk("DATA", Buffer.concat(blobs), little, false),
      chunk("HIRC", hirc, little, false),
    ]),
  };
};

describe("WwiseBnkArtifactReader", () => {
  for (const little of [true, false]) {
    it(`lists DIDX media in DATA (${little ? "little" : "big"}-endian)`, async () => {
      const { media, bytes } = buildBnk(little);
      expect(recognize(bytes)).toMatchObject({ format: "wwise-bnk" });
      const path = makeTempFile("Init.bnk", bytes);
      const reader = new WwiseBnkArtifactReader(path);
      const { entries, coverage } = await collectEntriesWithCoverage(reader);
      expect(coverage[0]?.status).toBe("complete");
      expect(entries.map((entry) => entry.path)).toEqual([
        "media/111.wem",
        "media/222.wem",
      ]);
      expect(entries[1]?.declaredSize).toBe(media[1]!.data.length);
      expect(reader.formatMetadata()).toMatchObject({
        kind: "wwise-bnk",
        byte_order: little ? "little" : "big",
        bank_version: 0x8c,
        bank_id: 0xabcd,
        language_id: 7,
        media_count: 2,
        hirc_object_count: 3,
      });
      if (!little) return;
      const outDir = join(mkdtempSync(join(tmpdir(), "bnk-out-")), "out");
      dirs.push(outDir);
      const resourceScope = new ArtifactResourceScope();
      try {
        await extractArtifact({
          inputPath: path,
          inputFormat: "wwise-bnk",
          outputRoot: outDir,
          environment: {},
          integrityPolicy: "fail",
          resourceScope,
        });
        const extracted = readFileSync(join(outDir, "media", "222.wem"));
        expect(extracted.equals(media[1]!.data)).toBe(true);
      } finally {
        await resourceScope.close();
      }
    });
  }
});

const utf16z = (text: string) => Buffer.from(`${text}\0`, "utf16le");

const buildPck = () => {
  const blockSize = 16;
  const languageNames = [
    { id: 0, name: "sfx" },
    { id: 1, name: "english(us)" },
  ];
  const entriesBytes = 4 + languageNames.length * 8;
  const names = languageNames.map((language) => utf16z(language.name));
  const map = Buffer.alloc(
    Math.ceil(
      (entriesBytes + names.reduce((sum, name) => sum + name.length, 0)) / 4,
    ) * 4,
  );
  map.writeUInt32LE(languageNames.length, 0);
  let nameAt = entriesBytes;
  languageNames.forEach((language, index) => {
    map.writeUInt32LE(nameAt, 4 + index * 8);
    map.writeUInt32LE(language.id, 8 + index * 8);
    names[index]!.copy(map, nameAt);
    nameAt += names[index]!.length;
  });

  const files = {
    bank: { id: 3_000_000_001n, language: 0, data: Buffer.from("BKHD-bank") },
    stream: { id: 42n, language: 1, data: Buffer.from("RIFF-stream-wem") },
    external: {
      id: 0x1_0000_0002n,
      language: 0,
      data: Buffer.from("external-wem"),
    },
  };
  const lut = (wide: boolean, file: (typeof files)["bank"], start: number) => {
    const entry = Buffer.alloc(wide ? 28 : 24);
    entry.writeUInt32LE(1, 0);
    let at = 4;
    if (wide) {
      entry.writeBigUInt64LE(file.id, at);
      at += 8;
    } else {
      entry.writeUInt32LE(Number(file.id), at);
      at += 4;
    }
    entry.writeUInt32LE(blockSize, at);
    entry.writeUInt32LE(file.data.length, at + 4);
    entry.writeUInt32LE(start, at + 8);
    entry.writeUInt32LE(file.language, at + 12);
    return entry;
  };
  const headerBytes = 0x1c;
  const tablesBytes = map.length + 24 + 24 + 28;
  const dataStart = Math.ceil((headerBytes + tablesBytes) / blockSize);
  const starts = [dataStart, dataStart + 1, dataStart + 2];
  const tables = [
    map,
    lut(false, files.bank, starts[0]!),
    lut(false, files.stream, starts[1]!),
    lut(true, files.external, starts[2]!),
  ];
  const header = Buffer.alloc(headerBytes);
  header.write("AKPK", 0, "latin1");
  header.writeUInt32LE(0x14 + tablesBytes, 4);
  header.writeUInt32LE(1, 8);
  header.writeUInt32LE(map.length, 0x0c);
  header.writeUInt32LE(24, 0x10);
  header.writeUInt32LE(24, 0x14);
  header.writeUInt32LE(28, 0x18);
  const out = Buffer.alloc((dataStart + 3) * blockSize);
  Buffer.concat([header, ...tables]).copy(out, 0);
  files.bank.data.copy(out, starts[0]! * blockSize);
  files.stream.data.copy(out, starts[1]! * blockSize);
  files.external.data.copy(out, starts[2]! * blockSize);
  return { files, bytes: out };
};

describe("WwisePckArtifactReader", () => {
  it("lists banks, streams and externals grouped by language", async () => {
    const { files, bytes } = buildPck();
    expect(recognize(bytes)).toMatchObject({ format: "wwise-pck" });
    const path = makeTempFile("sounds.pck", bytes);
    const reader = new WwisePckArtifactReader(path);
    const { entries, coverage } = await collectEntriesWithCoverage(reader);
    expect(coverage[0]?.status).toBe("complete");
    expect(entries.map((entry) => entry.path)).toEqual([
      "banks/sfx/3000000001.bnk",
      "streams/english(us)/42.wem",
      "externals/sfx/4294967298.wem",
    ]);
    expect(reader.formatMetadata()).toMatchObject({
      kind: "wwise-pck",
      byte_order: "little",
      version: 1,
      languages: [
        { id: 0, name: "sfx" },
        { id: 1, name: "english(us)" },
      ],
      bank_count: 1,
      stream_count: 1,
      external_count: 1,
    });

    const outDir = join(mkdtempSync(join(tmpdir(), "pck-out-")), "out");
    dirs.push(outDir);
    const resourceScope = new ArtifactResourceScope();
    try {
      await extractArtifact({
        inputPath: path,
        inputFormat: "wwise-pck",
        outputRoot: outDir,
        environment: {},
        integrityPolicy: "fail",
        resourceScope,
      });
      const stream = readFileSync(
        join(outDir, "streams", "english(us)", "42.wem"),
      );
      expect(stream.equals(files.stream.data)).toBe(true);
    } finally {
      await resourceScope.close();
    }
  });
});

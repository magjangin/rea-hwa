import { BinaryReader } from "./binaryContainer.js";
import { malformedInput, truncatedInput } from "./parseFailure.js";
import { DEFAULT_ARTIFACT_MEMBER_COUNT } from "./artifactReaderLimits.js";

/**
 * FMOD sound banks.
 *
 * - FSB5 (`.fsb`): a header, packed sample headers, an optional name table
 *   and one sample-data blob. Sample payloads are codec frames without a
 *   container of their own (Vorbis frames need FMOD's setup tables).
 * - FMOD Studio `.bank`: a RIFF form `FEV ` whose `SND ` chunk carries one
 *   FSB5 after alignment padding. An encrypted bank hides the FSB5 magic.
 */
export const FMOD_FSB5_MAGIC = Buffer.from("FSB5", "latin1");
/** Version 0 holds one more word than version 1 before the hash. */
export const FMOD_FSB5_MAX_HEADER_BYTES = 0x40;
/** Bound on the sample-header and name tables read in one piece. */
export const MAX_FMOD_FSB5_TABLE_BYTES = 64 * 1024 * 1024;
/** How far into a `SND ` chunk the FSB5 magic may sit after padding. */
export const FMOD_BANK_FSB_SEARCH_BYTES = 512;

export const hasFmodFsb5Header = (bytes: Uint8Array): boolean =>
  bytes.length >= 4 &&
  bytes[0] === 0x46 &&
  bytes[1] === 0x53 &&
  bytes[2] === 0x42 &&
  bytes[3] === 0x35;

/** `RIFF` with form type `FEV `, the FMOD Studio bank layout. */
export const hasFmodBankHeader = (bytes: Uint8Array): boolean =>
  bytes.length >= 12 &&
  Buffer.from(bytes.buffer, bytes.byteOffset, 12).toString("latin1", 0, 4) ===
    "RIFF" &&
  Buffer.from(bytes.buffer, bytes.byteOffset, 12).toString("latin1", 8, 12) ===
    "FEV ";

/** FSB5 codec numbers as FMOD's `FMOD_SOUND_FORMAT` orders them. */
const FSB5_CODECS = [
  "none",
  "pcm8",
  "pcm16",
  "pcm24",
  "pcm32",
  "pcmfloat",
  "gcadpcm",
  "imaadpcm",
  "vag",
  "hevag",
  "xma",
  "mpeg",
  "celt",
  "at9",
  "xwma",
  "vorbis",
  "fadpcm",
  "opus",
] as const;
export type FmodFsb5Codec = (typeof FSB5_CODECS)[number] | "unknown";
export const FMOD_FSB5_CODECS: readonly FmodFsb5Codec[] = [
  ...FSB5_CODECS,
  "unknown",
];

export const fmodFsb5CodecName = (id: number): FmodFsb5Codec =>
  FSB5_CODECS[id] ?? "unknown";

/** Sample-rate index of the packed sample header. */
const FSB5_SAMPLE_RATES = [
  4000, 8000, 11000, 11025, 16000, 22050, 24000, 32000, 44100, 48000, 96000,
];
/** Channel index of the packed sample header. */
const FSB5_CHANNELS = [1, 2, 6, 8];

export interface FmodFsb5Header {
  readonly version: number;
  readonly sampleCount: number;
  readonly sampleHeadersSize: number;
  readonly nameTableSize: number;
  readonly dataSize: number;
  readonly codecId: number;
  readonly headerSize: number;
  /** Offset of the sample-data blob from the FSB5 start. */
  readonly dataStart: number;
  /** Bytes from the FSB5 start through the end of the sample data. */
  readonly totalSize: number;
}

/**
 * Parse the FSB5 base header. `available` counts the bytes from the FSB5
 * start to the end of its carrier (file or `SND ` chunk).
 */
export const readFmodFsb5Header = (
  bytes: Uint8Array,
  available: number,
): FmodFsb5Header => {
  if (bytes.length < 0x1c)
    throw truncatedInput("fmod-fsb5", "header is truncated", {
      offset: 0,
      field: "header",
      extent: { availableBytes: bytes.length, requiredBytes: 0x1c },
    });
  if (!hasFmodFsb5Header(bytes))
    throw malformedInput("fmod-fsb5", "expected FSB5", {
      offset: 0,
      field: "magic",
    });
  const reader = BinaryReader.fromView(bytes, true, "fmod-fsb5");
  const version = reader.u32(4);
  if (version !== 0 && version !== 1)
    throw malformedInput("fmod-fsb5", "expected version 0 or 1", {
      offset: 4,
      field: "version",
    });
  const headerSize = version === 0 ? 0x40 : 0x3c;
  if (bytes.length < headerSize && available >= headerSize)
    throw truncatedInput("fmod-fsb5", "header is truncated", {
      offset: 0,
      field: "header",
      extent: { availableBytes: bytes.length, requiredBytes: headerSize },
    });
  const sampleCount = reader.u32(8);
  if (sampleCount > DEFAULT_ARTIFACT_MEMBER_COUNT)
    throw malformedInput(
      "fmod-fsb5",
      `exceeds ${String(DEFAULT_ARTIFACT_MEMBER_COUNT)} samples`,
      { offset: 8, field: "sample_count" },
    );
  const sampleHeadersSize = reader.u32(0x0c);
  const nameTableSize = reader.u32(0x10);
  const dataSize = reader.u32(0x14);
  const codecId = reader.u32(0x18);
  if (sampleHeadersSize < sampleCount * 8)
    throw malformedInput(
      "fmod-fsb5",
      "sample header table is smaller than 8 bytes per sample",
      { offset: 0x0c, field: "sample_headers_size" },
    );
  if (nameTableSize !== 0 && nameTableSize < sampleCount * 4)
    throw malformedInput(
      "fmod-fsb5",
      "name table is smaller than its offset table",
      { offset: 0x10, field: "name_table_size" },
    );
  const dataStart = headerSize + sampleHeadersSize + nameTableSize;
  const totalSize = dataStart + dataSize;
  if (totalSize > available)
    throw truncatedInput("fmod-fsb5", "sample data is truncated", {
      offset: dataStart,
      field: "sample_data",
      extent: { availableBytes: available, requiredBytes: totalSize },
    });
  return {
    version,
    sampleCount,
    sampleHeadersSize,
    nameTableSize,
    dataSize,
    codecId,
    headerSize,
    dataStart,
    totalSize,
  };
};

export interface FmodFsb5Sample {
  readonly index: number;
  readonly name: string | null;
  /** Offset of the payload from the start of the sample-data blob. */
  readonly dataOffset: number;
  readonly size: number;
  readonly sampleRate: number | null;
  readonly channels: number;
  readonly frameCount: number;
  readonly loopStart: number | null;
  readonly loopEnd: number | null;
}

const EXTRA_CHUNK_CHANNELS = 1;
const EXTRA_CHUNK_FREQUENCY = 2;
const EXTRA_CHUNK_LOOP = 3;

/**
 * Parse the packed sample headers and name table. `tables` holds the bytes
 * from the end of the base header through the end of the name table.
 */
export const parseFmodFsb5Samples = (
  tables: Uint8Array,
  header: FmodFsb5Header,
): readonly FmodFsb5Sample[] => {
  const required = header.sampleHeadersSize + header.nameTableSize;
  if (tables.length < required)
    throw truncatedInput("fmod-fsb5", "sample tables are truncated", {
      offset: header.headerSize,
      field: "sample_headers",
      extent: { availableBytes: tables.length, requiredBytes: required },
    });
  const reader = BinaryReader.fromView(tables, true, "fmod-fsb5");
  const at = (pos: number) => header.headerSize + pos;
  const parsed: Omit<FmodFsb5Sample, "size" | "name">[] = [];
  let pos = 0;
  for (let index = 0; index < header.sampleCount; index++) {
    if (pos + 8 > header.sampleHeadersSize)
      throw malformedInput("fmod-fsb5", "sample header overruns its table", {
        offset: at(pos),
        field: "sample_header",
      });
    const low = reader.u32(pos);
    const high = reader.u32(pos + 4);
    pos += 8;
    let hasChunk = (low & 1) === 1;
    let sampleRate = FSB5_SAMPLE_RATES[(low >>> 1) & 0x0f] ?? null;
    let channels = FSB5_CHANNELS[(low >>> 5) & 0x03]!;
    // Bits 7..33 hold the data offset in 32-byte units, 34..63 the frames.
    const dataOffset = ((low >>> 7) + (high & 0x3) * 0x2000000) * 32;
    const frameCount = high >>> 2;
    let loopStart: number | null = null;
    let loopEnd: number | null = null;
    while (hasChunk) {
      if (pos + 4 > header.sampleHeadersSize)
        throw malformedInput("fmod-fsb5", "extra chunk overruns its table", {
          offset: at(pos),
          field: "sample_chunk",
        });
      const word = reader.u32(pos);
      pos += 4;
      hasChunk = (word & 1) === 1;
      const size = (word >>> 1) & 0xffffff;
      const type = (word >>> 25) & 0x7f;
      if (pos + size > header.sampleHeadersSize)
        throw malformedInput("fmod-fsb5", "extra chunk overruns its table", {
          offset: at(pos),
          field: "sample_chunk",
        });
      if (type === EXTRA_CHUNK_CHANNELS && size >= 1) channels = tables[pos]!;
      else if (type === EXTRA_CHUNK_FREQUENCY && size >= 4)
        sampleRate = reader.u32(pos);
      else if (type === EXTRA_CHUNK_LOOP && size >= 8) {
        loopStart = reader.u32(pos);
        loopEnd = reader.u32(pos + 4);
      }
      pos += size;
    }
    if (dataOffset > header.dataSize)
      throw malformedInput(
        "fmod-fsb5",
        `sample ${String(index)} data offset exceeds the sample data`,
        { offset: at(pos - 8), field: "data_offset" },
      );
    parsed.push({
      index,
      dataOffset,
      sampleRate,
      channels,
      frameCount,
      loopStart,
      loopEnd,
    });
  }

  const names = parseNameTable(
    tables.subarray(header.sampleHeadersSize, required),
    header,
  );
  // A payload ends where the next higher offset starts, or at the blob end.
  const starts = [...new Set(parsed.map((sample) => sample.dataOffset))].sort(
    (a, b) => a - b,
  );
  const endOf = (offset: number): number => {
    const next = starts.find((start) => start > offset);
    return next ?? header.dataSize;
  };
  return parsed.map((sample) => ({
    ...sample,
    name: names[sample.index] ?? null,
    size: endOf(sample.dataOffset) - sample.dataOffset,
  }));
};

const parseNameTable = (
  table: Uint8Array,
  header: FmodFsb5Header,
): readonly (string | null)[] => {
  if (header.nameTableSize === 0) return [];
  const reader = BinaryReader.fromView(table, true, "fmod-fsb5");
  const bytes = Buffer.from(table.buffer, table.byteOffset, table.byteLength);
  const names: (string | null)[] = [];
  for (let index = 0; index < header.sampleCount; index++) {
    const start = reader.u32(index * 4);
    if (start >= table.length) {
      names.push(null);
      continue;
    }
    const end = bytes.indexOf(0, start);
    names.push(bytes.toString("utf8", start, end < 0 ? table.length : end));
  }
  return names;
};

/**
 * A path segment for a name taken from the target: only portable characters
 * survive, so a crafted name cannot add separators or dot segments.
 */
export const audioEntryNameSegment = (
  name: string | null,
  fallback: string,
): string => {
  if (name === null) return fallback;
  const cleaned = name
    .replace(/[^A-Za-z0-9_\-().]/gu, "_")
    .replace(/^\.+/u, "")
    .slice(0, 96);
  return cleaned === "" ? fallback : cleaned;
};

/** Find the FSB5 magic in the leading bytes of a bank `SND ` payload. */
export const locateFmodBankFsb5 = (
  payloadPrefix: Uint8Array,
): number | null => {
  const bytes = Buffer.from(
    payloadPrefix.buffer,
    payloadPrefix.byteOffset,
    payloadPrefix.byteLength,
  );
  const at = bytes.indexOf(FMOD_FSB5_MAGIC);
  return at < 0 ? null : at;
};

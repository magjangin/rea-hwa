import { BinaryReader } from "./binaryContainer.js";
import { malformedInput, truncatedInput } from "./parseFailure.js";
import { DEFAULT_ARTIFACT_MEMBER_COUNT } from "./artifactReaderLimits.js";

/**
 * Audiokinetic Wwise audio files.
 *
 * - `.wem`: RIFF (little-endian) or RIFX (big-endian) WAVE whose fmt tag is
 *   one of Wwise's own codec tags, or which carries Wwise's `akd ` chunk.
 * - `.bnk`: SoundBank sections (`BKHD`, `DIDX`, `DATA`, `HIRC`, ...); `DIDX`
 *   indexes the media embedded in `DATA`.
 * - `.pck`: `AKPK` file package with bank, stream and external lookup tables.
 */
export type WwiseByteOrder = "little" | "big";

const ascii = (bytes: Uint8Array, start: number, end: number): string =>
  Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString(
    "latin1",
    start,
    end,
  );

/** Wwise fmt tags, as vgmstream's Wwise reader names them. */
const WWISE_CODECS: Readonly<Record<number, string>> = {
  0x0001: "pcm",
  0x0002: "ima-adpcm",
  0x0069: "ima-adpcm",
  0x0161: "xwma",
  0x0162: "xwma",
  0x0165: "xma2",
  0x0166: "xma2",
  0xaac0: "aac",
  0xfff0: "dsp-adpcm",
  0xfffb: "hevag",
  0xfffc: "atrac9",
  0xfffe: "pcm-extensible",
  0xffff: "vorbis",
  0x3039: "opus-nx",
  0x3040: "opus",
  0x3041: "opus-wem",
  0x8311: "ptadpcm",
};
/** Tags only Wwise writes; a plain WAVE with one is still a `.wem`. */
const WWISE_ONLY_TAGS = new Set([
  0xaac0, 0xfff0, 0xfffb, 0xfffc, 0xffff, 0x3039, 0x3040, 0x3041, 0x8311,
]);

export const wwiseCodecName = (tag: number | null): string =>
  tag === null ? "unknown" : (WWISE_CODECS[tag] ?? "unknown");

const riffOrder = (bytes: Uint8Array): WwiseByteOrder | undefined => {
  if (bytes.length < 12 || ascii(bytes, 8, 12) !== "WAVE") return undefined;
  const magic = ascii(bytes, 0, 4);
  return magic === "RIFF" ? "little" : magic === "RIFX" ? "big" : undefined;
};

/**
 * A RIFF/RIFX WAVE whose visible chunks show a Wwise-only fmt tag or an
 * `akd ` chunk. A RIFX WAVE with any fmt is Wwise's console layout.
 */
export const hasWwiseWemHeader = (prefix: Uint8Array): boolean => {
  const order = riffOrder(prefix);
  if (order === undefined) return false;
  const reader = BinaryReader.fromView(prefix, order === "little", "wwise-wem");
  let at = 12;
  while (at + 8 <= prefix.length) {
    const id = ascii(prefix, at, at + 4);
    const size = reader.u32(at + 4);
    if (id === "akd ") return true;
    if (id === "fmt " && at + 10 <= prefix.length) {
      if (order === "big" || WWISE_ONLY_TAGS.has(reader.u16(at + 8)))
        return true;
    }
    // Keep looking: `akd ` usually follows `fmt `.
    at += 8 + size + (size & 1);
  }
  return false;
};

export interface WwiseWemFormat {
  readonly formatTag: number;
  readonly channels: number | null;
  readonly sampleRate: number | null;
  readonly avgBytesPerSec: number | null;
  readonly blockAlign: number | null;
  readonly bitsPerSample: number | null;
}

/** Read the WAVEFORMAT fields present in a fmt payload. */
export const readWwiseWemFormat = (
  payload: Uint8Array,
  order: WwiseByteOrder,
): WwiseWemFormat | null => {
  if (payload.length < 2) return null;
  const reader = BinaryReader.fromView(
    payload,
    order === "little",
    "wwise-wem",
  );
  const field = <T>(end: number, read: () => T): T | null =>
    payload.length >= end ? read() : null;
  return {
    formatTag: reader.u16(0),
    channels: field(4, () => reader.u16(2)),
    sampleRate: field(8, () => reader.u32(4)),
    avgBytesPerSec: field(12, () => reader.u32(8)),
    blockAlign: field(14, () => reader.u16(12)),
    bitsPerSample: field(16, () => reader.u16(14)),
  };
};

export const wwiseRiffByteOrder = (
  header: Uint8Array,
): WwiseByteOrder | undefined => riffOrder(header);

/** `BKHD` whose payload size reads plausibly in one byte order. */
export const hasWwiseBnkHeader = (prefix: Uint8Array): boolean =>
  prefix.length >= 8 &&
  ascii(prefix, 0, 4) === "BKHD" &&
  wwiseBnkByteOrder(prefix) !== undefined;

const MAX_BKHD_BYTES = 0x10000;

/**
 * BKHD stores the bank version first; versions stay far below 0x1000, so
 * the byte order that reads a small version is the file's byte order.
 */
export const wwiseBnkByteOrder = (
  prefix: Uint8Array,
): WwiseByteOrder | undefined => {
  if (prefix.length < 8) return undefined;
  const le = BinaryReader.fromView(prefix, true, "wwise-bnk");
  const be = BinaryReader.fromView(prefix, false, "wwise-bnk");
  const plausible = (size: number) => size >= 8 && size <= MAX_BKHD_BYTES;
  if (prefix.length >= 12) {
    if (plausible(le.u32(4)) && le.u32(8) < 0x1000) return "little";
    if (plausible(be.u32(4)) && be.u32(8) < 0x1000) return "big";
    return undefined;
  }
  if (plausible(le.u32(4))) return "little";
  if (plausible(be.u32(4))) return "big";
  return undefined;
};

export interface WwiseBnkMedia {
  readonly index: number;
  readonly id: number;
  readonly offset: number;
  readonly size: number;
}

/** Parse `DIDX` (12 bytes per media: id, offset into DATA, size). */
export const parseWwiseBnkMediaIndex = (
  payload: Uint8Array,
  order: WwiseByteOrder,
  didxAt: number,
  dataSize: number | null,
): readonly WwiseBnkMedia[] => {
  if (payload.length % 12 !== 0)
    throw malformedInput("wwise-bnk", "DIDX size is not a multiple of 12", {
      offset: didxAt,
      field: "DIDX",
    });
  const count = payload.length / 12;
  if (count > DEFAULT_ARTIFACT_MEMBER_COUNT)
    throw malformedInput(
      "wwise-bnk",
      `exceeds ${String(DEFAULT_ARTIFACT_MEMBER_COUNT)} media`,
      { offset: didxAt, field: "DIDX" },
    );
  const reader = BinaryReader.fromView(
    payload,
    order === "little",
    "wwise-bnk",
  );
  const media: WwiseBnkMedia[] = [];
  for (let index = 0; index < count; index++) {
    const id = reader.u32(index * 12);
    const offset = reader.u32(index * 12 + 4);
    const size = reader.u32(index * 12 + 8);
    if (dataSize !== null && offset + size > dataSize)
      throw malformedInput(
        "wwise-bnk",
        `media ${String(id)} range exceeds DATA`,
        { offset: didxAt + index * 12, field: "DIDX" },
      );
    media.push({ index, id, offset, size });
  }
  return media;
};

export const hasWwisePckHeader = (prefix: Uint8Array): boolean =>
  prefix.length >= 8 && ascii(prefix, 0, 4) === "AKPK";

export const WWISE_PCK_FIXED_HEADER_BYTES = 0x1c;

export interface WwisePckHeader {
  readonly order: WwiseByteOrder;
  readonly headerSize: number;
  readonly version: number;
  readonly languageMapSize: number;
  readonly bankTableSize: number;
  readonly streamTableSize: number;
  readonly externalTableSize: number | null;
  /** Offset of the language map; the lookup tables follow it. */
  readonly tablesStart: number;
}

/** Parse the AKPK header; the version word decides the byte order. */
export const readWwisePckHeader = (
  bytes: Uint8Array,
  fileSize: number,
): WwisePckHeader => {
  if (bytes.length < 0x18)
    throw truncatedInput("wwise-pck", "header is truncated", {
      offset: 0,
      field: "header",
      extent: { availableBytes: bytes.length, requiredBytes: 0x18 },
    });
  if (!hasWwisePckHeader(bytes))
    throw malformedInput("wwise-pck", "expected AKPK", {
      offset: 0,
      field: "magic",
    });
  const le = BinaryReader.fromView(bytes, true, "wwise-pck");
  const be = BinaryReader.fromView(bytes, false, "wwise-pck");
  const order: WwiseByteOrder =
    le.u32(8) > 0xffff && be.u32(8) <= 0xffff ? "big" : "little";
  const reader = BinaryReader.fromView(bytes, order === "little", "wwise-pck");
  const headerSize = reader.u32(4);
  const version = reader.u32(8);
  const languageMapSize = reader.u32(0x0c);
  const bankTableSize = reader.u32(0x10);
  const streamTableSize = reader.u32(0x14);
  const sum = languageMapSize + bankTableSize + streamTableSize;
  let externalTableSize: number | null = null;
  let tablesStart = 0x18;
  if (headerSize !== 0x10 + sum) {
    if (bytes.length >= WWISE_PCK_FIXED_HEADER_BYTES) {
      const external = reader.u32(0x18);
      if (headerSize === 0x14 + sum + external) {
        externalTableSize = external;
        tablesStart = WWISE_PCK_FIXED_HEADER_BYTES;
      }
    }
    if (externalTableSize === null)
      throw malformedInput(
        "wwise-pck",
        "header size does not match its table sizes",
        { offset: 4, field: "header_size" },
      );
  }
  if (8 + headerSize > fileSize)
    throw truncatedInput("wwise-pck", "lookup tables are truncated", {
      offset: tablesStart,
      field: "tables",
      extent: { availableBytes: fileSize, requiredBytes: 8 + headerSize },
    });
  return {
    order,
    headerSize,
    version,
    languageMapSize,
    bankTableSize,
    streamTableSize,
    externalTableSize,
    tablesStart,
  };
};

export interface WwisePckLanguage {
  readonly id: number;
  readonly name: string | null;
}

/** Parse the language map: count, then (name offset, id), then names. */
export const parseWwisePckLanguages = (
  map: Uint8Array,
  order: WwiseByteOrder,
  mapAt: number,
): readonly WwisePckLanguage[] => {
  if (map.length < 4) return [];
  const reader = BinaryReader.fromView(map, order === "little", "wwise-pck");
  const count = reader.u32(0);
  if (4 + count * 8 > map.length)
    throw malformedInput("wwise-pck", "language map entries overrun it", {
      offset: mapAt,
      field: "language_map",
    });
  const view = Buffer.from(map.buffer, map.byteOffset, map.byteLength);
  const languages: WwisePckLanguage[] = [];
  for (let index = 0; index < count; index++) {
    const nameAt = reader.u32(4 + index * 8);
    const id = reader.u32(8 + index * 8);
    languages.push({ id, name: readLanguageName(view, nameAt, order) });
  }
  return languages;
};

/** Names are UTF-16 in most packages and single-byte in some newer ones. */
const readLanguageName = (
  view: Buffer,
  at: number,
  order: WwiseByteOrder,
): string | null => {
  if (at + 1 >= view.length) return null;
  const wide =
    order === "little"
      ? view[at] !== 0 && view[at + 1] === 0
      : view[at] === 0 && view[at + 1] !== 0;
  if (!wide) {
    const end = view.indexOf(0, at);
    return view.toString("utf8", at, end < 0 ? view.length : end);
  }
  let end = at;
  while (end + 1 < view.length && (view[end] !== 0 || view[end + 1] !== 0))
    end += 2;
  const units = Buffer.from(view.subarray(at, end));
  if (order === "big") units.swap16();
  return units.toString("utf16le");
};

export type WwisePckTable = "bank" | "stream" | "external";

export interface WwisePckFile {
  readonly table: WwisePckTable;
  readonly id: bigint;
  readonly blockSize: number;
  readonly size: number;
  readonly startBlock: number;
  readonly languageId: number;
  readonly offset: number;
}

/**
 * Parse one lookup table: count, then entries of (id, block size, size,
 * start block, language). IDs are 32-bit or 64-bit; the table size says
 * which.
 */
export const parseWwisePckTable = (
  table: Uint8Array,
  kind: WwisePckTable,
  order: WwiseByteOrder,
  tableAt: number,
  fileSize: number,
): readonly WwisePckFile[] => {
  if (table.length < 4) return [];
  const reader = BinaryReader.fromView(table, order === "little", "wwise-pck");
  const count = reader.u32(0);
  if (count === 0) return [];
  if (count > DEFAULT_ARTIFACT_MEMBER_COUNT)
    throw malformedInput(
      "wwise-pck",
      `exceeds ${String(DEFAULT_ARTIFACT_MEMBER_COUNT)} files`,
      { offset: tableAt, field: `${kind}_table` },
    );
  const entryBytes = (table.length - 4) / count;
  if (entryBytes !== 20 && entryBytes !== 24)
    throw malformedInput(
      "wwise-pck",
      `${kind} table entries are neither 20 nor 24 bytes`,
      { offset: tableAt, field: `${kind}_table` },
    );
  const files: WwisePckFile[] = [];
  for (let index = 0; index < count; index++) {
    let at = 4 + index * entryBytes;
    let id: bigint;
    if (entryBytes === 24) {
      const first = BigInt(reader.u32(at));
      const second = BigInt(reader.u32(at + 4));
      id =
        order === "little" ? (second << 32n) | first : (first << 32n) | second;
      at += 8;
    } else {
      id = BigInt(reader.u32(at));
      at += 4;
    }
    const blockSize = reader.u32(at);
    const size = reader.u32(at + 4);
    const startBlock = reader.u32(at + 8);
    const languageId = reader.u32(at + 12);
    const offset = startBlock * Math.max(blockSize, 1);
    if (offset + size > fileSize)
      throw malformedInput(
        "wwise-pck",
        `${kind} ${id.toString()} range exceeds the file`,
        { offset: tableAt + 4 + index * entryBytes, field: `${kind}_table` },
      );
    files.push({
      table: kind,
      id,
      blockSize,
      size,
      startBlock,
      languageId,
      offset,
    });
  }
  return files;
};

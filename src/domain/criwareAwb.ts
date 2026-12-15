import { BinaryReader, bufferView, readUint32At } from "./binaryContainer.js";
import { malformedInput, truncatedInput } from "./parseFailure.js";
import { DEFAULT_ARTIFACT_MEMBER_COUNT } from "./artifactReaderLimits.js";

/** CriWare AFS2 (.awb) magic (`"AFS2"`). */
export const CRIWARE_AWB_MAGIC = 0x41465332;
export const CRIWARE_AWB_HEADER_BYTES = 16;

export const hasCriwareAwbHeader = (bytes: Uint8Array): boolean =>
  bytes.length >= 4 && readUint32At(bytes, 0, false) === CRIWARE_AWB_MAGIC;

export interface CriwareAwbHeader {
  readonly version: number;
  readonly offsetSize: 2 | 4;
  readonly idSize: 2 | 4;
  readonly entryCount: number;
  readonly alignment: number;
  readonly subkey: number;
  readonly tableBytes: number;
}

export interface CriwareAwbEntry {
  readonly index: number;
  readonly waveId: number;
  readonly declaredOffset: number;
  readonly alignedOffset: number;
  readonly size: number;
}

/** Parse the 16-byte AFS2 header and validate table bounds. */
export const readCriwareAwbHeader = (
  bytes: Uint8Array,
  fileSize: number,
): CriwareAwbHeader => {
  if (bytes.length < CRIWARE_AWB_HEADER_BYTES)
    throw truncatedInput("criware-awb", "header is truncated", {
      offset: 0,
      field: "header",
      extent: {
        availableBytes: bytes.length,
        requiredBytes: CRIWARE_AWB_HEADER_BYTES,
      },
    });
  if (!hasCriwareAwbHeader(bytes))
    throw malformedInput("criware-awb", "expected AFS2", {
      offset: 0,
      field: "magic",
    });
  const reader = new BinaryReader(bufferView(bytes), true, "criware-awb");
  const version = bytes[4]!;
  const offsetSize = bytes[5]!;
  if (offsetSize !== 2 && offsetSize !== 4)
    throw malformedInput("criware-awb", "expected 2 or 4", {
      offset: 5,
      field: "offset_size",
    });
  const idSize = reader.u16(6);
  if (idSize !== 2 && idSize !== 4)
    throw malformedInput("criware-awb", "expected 2 or 4", {
      offset: 6,
      field: "id_size",
    });
  const entryCount = reader.u32(8);
  if (entryCount > DEFAULT_ARTIFACT_MEMBER_COUNT)
    throw malformedInput(
      "criware-awb",
      `exceeds ${String(DEFAULT_ARTIFACT_MEMBER_COUNT)} entries`,
      { offset: 8, field: "entry_count" },
    );
  const alignment = reader.u16(12);
  if (alignment === 0)
    throw malformedInput("criware-awb", "expected non-zero alignment", {
      offset: 12,
      field: "alignment",
    });
  const subkey = reader.u16(14);
  const tableBytes =
    CRIWARE_AWB_HEADER_BYTES +
    entryCount * idSize +
    (entryCount + 1) * offsetSize;
  if (tableBytes > fileSize)
    throw truncatedInput("criware-awb", "offset_table is truncated", {
      offset: CRIWARE_AWB_HEADER_BYTES,
      field: "offset_table",
      extent: { availableBytes: fileSize, requiredBytes: tableBytes },
    });
  return {
    version,
    offsetSize,
    idSize,
    entryCount,
    alignment,
    subkey,
    tableBytes,
  };
};

export type CriwareWaveCodec = "hca" | "adx" | "wav" | "ogg" | "unknown";

export interface CriwareWaveProbe {
  readonly codec: CriwareWaveCodec;
  readonly sampleRate: number | null;
  readonly channels: number | null;
  readonly cipherType: number | null;
}

export const CRIWARE_WAVE_PROBE_BYTES = 96;

/**
 * Identify the audio codec and header parameters (HCA, ADX, WAV, OGG) from
 * the leading bytes of an AWB wave entry without decoding audio samples.
 */
export const probeCriwareWaveAudio = (prefix: Uint8Array): CriwareWaveProbe => {
  if (prefix.length >= 4) {
    // HCA magic can have bit 7 set on each ASCII byte (0xC8 0xC3 0xC1 0x00).
    const b0 = prefix[0]! & 0x7f;
    const b1 = prefix[1]! & 0x7f;
    const b2 = prefix[2]! & 0x7f;
    const b3 = prefix[3]! & 0x7f;
    if (b0 === 0x48 && b1 === 0x43 && b2 === 0x41 && b3 === 0x00) {
      let channels: number | null = null;
      let sampleRate: number | null = null;
      let cipherType: number | null = null;
      const reader = new BinaryReader(bufferView(prefix), false, "criware-awb");
      let pos = 8;
      while (pos + 4 <= prefix.length) {
        const c0 = prefix[pos]! & 0x7f;
        const c1 = prefix[pos + 1]! & 0x7f;
        const c2 = prefix[pos + 2]! & 0x7f;
        const c3 = prefix[pos + 3]! & 0x7f;
        const tag = String.fromCharCode(c0, c1, c2, c3);
        if (tag === "fmt\0" && pos + 16 <= prefix.length) {
          channels = prefix[pos + 4]!;
          sampleRate =
            (prefix[pos + 5]! << 16) |
            (prefix[pos + 6]! << 8) |
            prefix[pos + 7]!;
          pos += 16;
        } else if (tag === "comp" && pos + 16 <= prefix.length) {
          pos += 16;
        } else if (tag === "ciph" && pos + 6 <= prefix.length) {
          cipherType = reader.u16(pos + 4);
          pos += 6;
        } else if (tag === "dec\0" && pos + 8 <= prefix.length) {
          pos += 8;
        } else if (tag === "loop" && pos + 16 <= prefix.length) {
          pos += 16;
        } else {
          break;
        }
      }
      return { codec: "hca", sampleRate, channels, cipherType };
    }
    if (
      prefix.length >= 12 &&
      prefix[0] === 0x52 &&
      prefix[1] === 0x49 &&
      prefix[2] === 0x46 &&
      prefix[3] === 0x46 &&
      prefix[8] === 0x57 &&
      prefix[9] === 0x41 &&
      prefix[10] === 0x56 &&
      prefix[11] === 0x45
    ) {
      let channels: number | null = null;
      let sampleRate: number | null = null;
      if (
        prefix.length >= 36 &&
        prefix[12] === 0x66 &&
        prefix[13] === 0x6d &&
        prefix[14] === 0x74 &&
        prefix[15] === 0x20
      ) {
        const le = new BinaryReader(bufferView(prefix), true, "criware-awb");
        channels = le.u16(22);
        sampleRate = le.u32(24);
      }
      return { codec: "wav", sampleRate, channels, cipherType: null };
    }
    if (
      prefix[0] === 0x4f &&
      prefix[1] === 0x67 &&
      prefix[2] === 0x67 &&
      prefix[3] === 0x53
    )
      return {
        codec: "ogg",
        sampleRate: null,
        channels: null,
        cipherType: null,
      };
  }
  if (prefix.length >= 12 && prefix[0] === 0x80 && prefix[1] === 0x00) {
    const be = new BinaryReader(bufferView(prefix), false, "criware-awb");
    const channels = prefix[7]!;
    const sampleRate = be.u32(8);
    if (channels > 0 && sampleRate >= 4000 && sampleRate <= 192000)
      return { codec: "adx", sampleRate, channels, cipherType: null };
  }
  return {
    codec: "unknown",
    sampleRate: null,
    channels: null,
    cipherType: null,
  };
};

/** Parse the wave ID and aligned offset tables from an AFS2 buffer. */
export const parseCriwareAwbTable = (
  bytes: Uint8Array,
  header: CriwareAwbHeader,
  fileSize: number,
): readonly CriwareAwbEntry[] => {
  if (bytes.length < header.tableBytes)
    throw truncatedInput("criware-awb", "offset_table is truncated", {
      offset: 0,
      field: "offset_table",
      extent: {
        availableBytes: bytes.length,
        requiredBytes: header.tableBytes,
      },
    });
  const reader = new BinaryReader(bufferView(bytes), true, "criware-awb");
  let pos = CRIWARE_AWB_HEADER_BYTES;
  const waveIds: number[] = [];
  for (let i = 0; i < header.entryCount; i++) {
    waveIds.push(header.idSize === 2 ? reader.u16(pos) : reader.u32(pos));
    pos += header.idSize;
  }
  const offsets: number[] = [];
  for (let i = 0; i <= header.entryCount; i++) {
    offsets.push(header.offsetSize === 2 ? reader.u16(pos) : reader.u32(pos));
    pos += header.offsetSize;
  }
  const entries: CriwareAwbEntry[] = [];
  for (let i = 0; i < header.entryCount; i++) {
    const declaredOffset = offsets[i]!;
    const endOffset = offsets[i + 1]!;
    const alignedOffset =
      Math.ceil(declaredOffset / header.alignment) * header.alignment;
    if (alignedOffset > endOffset || endOffset > fileSize)
      throw malformedInput(
        "criware-awb",
        `entry ${String(i)} range [${String(alignedOffset)}, ${String(endOffset)}) exceeds file`,
        { offset: pos, field: "entry_offset" },
      );
    entries.push({
      index: i,
      waveId: waveIds[i]!,
      declaredOffset,
      alignedOffset,
      size: endOffset - alignedOffset,
    });
  }
  return entries;
};

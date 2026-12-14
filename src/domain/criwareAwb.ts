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

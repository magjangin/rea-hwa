import { BinaryReader, bufferView, readUint32At } from "./binaryContainer.js";
import { malformedInput, truncatedInput } from "./parseFailure.js";
import { decodeStrictUtf8 } from "./strictUtf8.js";
import { hasCriwareUtfHeader, parseCriwareUtfTable } from "./criwareUtf.js";

/** CriWare Sofdec2 USM container magic (`"CRID"`). */
export const CRIWARE_USM_MAGIC = 0x43524944;
export const CRIWARE_USM_CHUNK_HEADER_BYTES = 32;

export const hasCriwareUsmHeader = (bytes: Uint8Array): boolean =>
  bytes.length >= 4 && readUint32At(bytes, 0, false) === CRIWARE_USM_MAGIC;

export type CriwareUsmPayloadType =
  | "stream"
  | "header"
  | "section-end"
  | "seek";

export interface CriwareUsmChunkHeader {
  readonly id: string;
  readonly chunkSize: number;
  readonly payloadOffset: number;
  readonly payloadSize: number;
  readonly payloadType: CriwareUsmPayloadType;
  readonly channelNumber: number;
  readonly frameTime: number;
  readonly frameRate: number;
}

const PAYLOAD_TYPES: readonly CriwareUsmPayloadType[] = [
  "stream",
  "header",
  "section-end",
  "seek",
];

/** Parse a 32-byte Sofdec2 USM chunk header (`CRID`, `@SFV`, `@SFA`, `@ALP`, etc.). */
export const readCriwareUsmChunkHeader = (
  bytes: Uint8Array,
  offset: number,
  fileSize: number,
): CriwareUsmChunkHeader => {
  if (bytes.length < CRIWARE_USM_CHUNK_HEADER_BYTES)
    throw truncatedInput("criware-usm", "USM chunk header is truncated", {
      offset,
      field: "chunk_header",
      extent: {
        availableBytes: bytes.length,
        requiredBytes: CRIWARE_USM_CHUNK_HEADER_BYTES,
      },
    });
  const id = decodeStrictUtf8(bytes.subarray(0, 4), "preserve");
  const reader = new BinaryReader(bufferView(bytes), false, "criware-usm");
  const chunkSize = reader.u32(4);
  const totalBytes = 8 + chunkSize;
  if (chunkSize < 24 || offset + totalBytes > fileSize)
    throw truncatedInput("criware-usm", `USM chunk ${id} exceeds file`, {
      offset: offset + 4,
      field: "chunk_size",
      extent: { availableBytes: fileSize - offset, requiredBytes: totalBytes },
    });
  const dataOffset = bytes[9]!;
  const paddingSize = reader.u16(10);
  const channelNumber = reader.u16(12);
  const payloadTypeCode = bytes[15]! & 0x03;
  const payloadType = PAYLOAD_TYPES[payloadTypeCode]!;
  const frameTime = reader.u32(16);
  const frameRate = reader.u32(20);

  const relPayloadStart = 8 + dataOffset;
  if (
    relPayloadStart > totalBytes ||
    relPayloadStart + paddingSize > totalBytes
  )
    throw malformedInput(
      "criware-usm",
      `USM chunk ${id} payload/padding bounds exceed chunkSize`,
      { offset: offset + 9, field: "data_offset" },
    );

  return {
    id,
    chunkSize,
    payloadOffset: offset + relPayloadStart,
    payloadSize: totalBytes - relPayloadStart - paddingSize,
    payloadType,
    channelNumber,
    frameTime,
    frameRate,
  };
};

export interface CriwareUsmStreamFacts {
  width: number | null;
  height: number | null;
  videoCodec: number | null;
  audioCodec: number | null;
  sampleRate: number | null;
  channels: number | null;
  cridFilename: string | null;
}

const asNumber = (v: unknown): number | null =>
  typeof v === "number" ? v : null;

/** Inspect a `payloadType === "header"` `@UTF` payload to enrich USM video/audio facts. */
export const applyCriwareUsmHeaderUtf = (
  payload: Uint8Array,
  chunkId: string,
  facts: CriwareUsmStreamFacts,
): void => {
  if (!hasCriwareUtfHeader(payload)) return;
  const table = parseCriwareUtfTable(payload, "criware-usm");
  for (const row of table.rows) {
    if (
      chunkId === "CRID" &&
      typeof row.filename === "string" &&
      facts.cridFilename === null
    )
      facts.cridFilename = row.filename;
    if (chunkId === "@SFV") {
      facts.width ??= asNumber(row.width);
      facts.height ??= asNumber(row.height);
      facts.videoCodec ??= asNumber(row.mpeg_codec);
    }
    if (chunkId === "@SFA") {
      facts.audioCodec ??= asNumber(row.audio_codec);
      facts.sampleRate ??= asNumber(row.sampling_rate);
      facts.channels ??= asNumber(row.num_channels);
    }
  }
};

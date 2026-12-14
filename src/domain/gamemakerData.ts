import { BinaryReader, bufferView, readUint32At } from "./binaryContainer.js";
import { malformedInput, truncatedInput } from "./parseFailure.js";
import { decodeStrictUtf8 } from "./strictUtf8.js";

/** GameMaker data.win IFF container magic (`"FORM"`) + first chunk `"GEN8"`. */
export const GAMEMAKER_FORM_MAGIC = 0x464f524d;
export const GAMEMAKER_GEN8_MAGIC = 0x47454e38;
export const GAMEMAKER_HEADER_BYTES = 16;

export const hasGamemakerDataHeader = (bytes: Uint8Array): boolean =>
  bytes.length >= 12 &&
  readUint32At(bytes, 0, false) === GAMEMAKER_FORM_MAGIC &&
  readUint32At(bytes, 8, false) === GAMEMAKER_GEN8_MAGIC;

export interface GamemakerGen8Facts {
  readonly bytecodeVersion: number;
  readonly gameId: number;
  readonly versionMajor: number;
  readonly versionMinor: number;
  readonly versionRelease: number;
  readonly versionBuild: number;
}

export interface GamemakerChunkHeader {
  readonly index: number;
  readonly id: string;
  readonly dataOffset: number;
  readonly size: number;
}

/** Validate the 8-byte FORM header and return the declared payload end. */
export const readGamemakerFormSize = (
  bytes: Uint8Array,
  fileSize: number,
): number => {
  if (bytes.length < 12)
    throw truncatedInput("gamemaker-data", "form_header is truncated", {
      offset: 0,
      field: "form_header",
      extent: { availableBytes: bytes.length, requiredBytes: 12 },
    });
  if (!hasGamemakerDataHeader(bytes))
    throw malformedInput("gamemaker-data", "expected FORM + GEN8", {
      offset: 0,
      field: "magic",
    });
  const reader = new BinaryReader(bufferView(bytes), true, "gamemaker-data");
  const totalSize = reader.u32(4);
  if (8 + totalSize > fileSize)
    throw truncatedInput("gamemaker-data", "total_size exceeds file", {
      offset: 4,
      field: "total_size",
      extent: { availableBytes: fileSize, requiredBytes: 8 + totalSize },
    });
  return totalSize;
};

/** Parse one 8-byte chunk header (`id` + `size`) at the start of `bytes`. */
export const readGamemakerChunkHeader = (
  bytes: Uint8Array,
  offset: number,
  index: number,
  containerEnd: number,
): GamemakerChunkHeader => {
  if (bytes.length < 8)
    throw truncatedInput("gamemaker-data", "chunk_header is truncated", {
      offset,
      field: "chunk_header",
      extent: { availableBytes: bytes.length, requiredBytes: 8 },
    });
  const id = decodeStrictUtf8(bytes.subarray(0, 4), "preserve");
  const size = new BinaryReader(bufferView(bytes), true, "gamemaker-data").u32(
    4,
  );
  const dataOffset = offset + 8;
  if (dataOffset + size > containerEnd)
    throw truncatedInput("gamemaker-data", "chunk_size exceeds container", {
      offset: offset + 4,
      field: "chunk_size",
      extent: {
        availableBytes: containerEnd,
        requiredBytes: dataOffset + size,
      },
    });
  return { index, id, dataOffset, size };
};

/** Extract well-known GEN8 fields when the GEN8 chunk is at least 60 bytes. */
export const readGamemakerGen8Facts = (
  bytes: Uint8Array,
): GamemakerGen8Facts | undefined => {
  if (bytes.length < 60) return undefined;
  const reader = new BinaryReader(bufferView(bytes), true, "gamemaker-data");
  return {
    bytecodeVersion: bytes[1]!,
    gameId: reader.u32(20),
    versionMajor: reader.u32(44),
    versionMinor: reader.u32(48),
    versionRelease: reader.u32(52),
    versionBuild: reader.u32(56),
  };
};

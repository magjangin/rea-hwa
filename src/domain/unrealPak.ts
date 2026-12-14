import { BinaryReader, bufferView } from "./binaryContainer.js";
import { malformedInput, truncatedInput } from "./parseFailure.js";
import { decodeStrictUtf8 } from "./strictUtf8.js";
import { DEFAULT_ARTIFACT_MEMBER_COUNT } from "./artifactReaderLimits.js";

/** Unreal Engine FPakInfo magic (`0x5A6F12E1`). */
export const UNREAL_PAK_MAGIC = 0x5a6f12e1;
/** Largest FPakInfo footer layout (v9 with bFrozenIndex + 5 compression names). */
export const UNREAL_PAK_MAX_FOOTER_BYTES = 205;
/** Smallest FPakInfo footer layout (v1-v3). */
export const UNREAL_PAK_MIN_FOOTER_BYTES = 44;
/** Bounded index read ceiling (64 MiB). */
export const MAX_UNREAL_PAK_INDEX_BYTES = 64 * 1024 * 1024;
const MAX_UNREAL_PAK_STRING_BYTES = 4096;

/** Candidate footer lengths from EOF for Unreal Pak v1-v11. */
const FOOTER_CANDIDATES: readonly {
  readonly totalBytes: number;
  readonly magicBackOffset: number;
  readonly minVersion: number;
  readonly maxVersion: number;
  readonly compressionSlots: number;
}[] = [
  {
    totalBytes: 44,
    magicBackOffset: 44,
    minVersion: 1,
    maxVersion: 3,
    compressionSlots: 0,
  },
  {
    totalBytes: 61,
    magicBackOffset: 44,
    minVersion: 4,
    maxVersion: 7,
    compressionSlots: 0,
  },
  {
    totalBytes: 189,
    magicBackOffset: 172,
    minVersion: 8,
    maxVersion: 8,
    compressionSlots: 4,
  },
  {
    totalBytes: 221,
    magicBackOffset: 204,
    minVersion: 8,
    maxVersion: 11,
    compressionSlots: 5,
  },
  {
    totalBytes: 222,
    magicBackOffset: 205,
    minVersion: 9,
    maxVersion: 9,
    compressionSlots: 5,
  },
];

export interface UnrealPakFooter {
  readonly version: number;
  readonly indexOffset: number;
  readonly indexSize: number;
  readonly encryptedIndex: boolean;
  readonly compressionMethods: readonly string[];
  readonly footerStart: number;
}

const decodeAsciiSlot = (bytes: Uint8Array): string => {
  const zero = bytes.indexOf(0);
  const slice = zero === -1 ? bytes : bytes.subarray(0, zero);
  return decodeStrictUtf8(slice, "strip-signature");
};

/**
 * Locate and validate an Unreal Engine `.pak` footer within a bounded EOF suffix.
 * Returns `undefined` when no valid FPakInfo trailer matches.
 */
export const locateUnrealPakFooter = (
  suffix: Uint8Array,
  fileSize: number,
): UnrealPakFooter | undefined => {
  if (fileSize < UNREAL_PAK_MIN_FOOTER_BYTES) return undefined;
  const reader = new BinaryReader(bufferView(suffix), true, "unreal-pak");
  for (const candidate of FOOTER_CANDIDATES) {
    if (
      suffix.length < candidate.magicBackOffset ||
      fileSize < candidate.totalBytes
    )
      continue;
    const magicOffsetInSuffix = suffix.length - candidate.magicBackOffset;
    if (reader.u32(magicOffsetInSuffix) !== UNREAL_PAK_MAGIC) continue;
    const version = reader.u32(magicOffsetInSuffix + 4);
    if (version < candidate.minVersion || version > candidate.maxVersion)
      continue;
    const indexOffsetBig = reader.word(magicOffsetInSuffix + 8, 64);
    const indexSizeBig = reader.word(magicOffsetInSuffix + 16, 64);
    const footerStart = fileSize - candidate.totalBytes;
    if (
      indexOffsetBig > BigInt(footerStart) ||
      indexSizeBig > BigInt(footerStart) ||
      indexOffsetBig + indexSizeBig > BigInt(footerStart)
    )
      continue;
    const encryptedIndex =
      version >= 4 && suffix.length >= candidate.magicBackOffset + 1
        ? suffix[magicOffsetInSuffix - 1] !== 0
        : false;
    const compressionMethods: string[] = [];
    if (candidate.compressionSlots > 0) {
      const slotsOffset = magicOffsetInSuffix + 44 + (version === 9 ? 1 : 0);
      for (let i = 0; i < candidate.compressionSlots; i++) {
        const start = slotsOffset + i * 32;
        if (start + 32 > suffix.length) break;
        const name = decodeAsciiSlot(suffix.subarray(start, start + 32));
        if (name.length > 0) compressionMethods.push(name);
      }
    }
    return {
      version,
      indexOffset: Number(indexOffsetBig),
      indexSize: Number(indexSizeBig),
      encryptedIndex,
      compressionMethods,
      footerStart,
    };
  }
  return undefined;
};

export interface UnrealPakEntry {
  readonly index: number;
  readonly path: string;
  readonly payloadOffset: number;
  readonly size: number;
  readonly uncompressedSize: number;
  readonly compressionMethod: number;
  readonly encrypted: boolean;
}

export interface UnrealPakIndex {
  readonly mountPoint: string;
  readonly declaredFileCount: number;
  readonly entries: readonly UnrealPakEntry[];
}

const readFString = (
  reader: BinaryReader,
  bytes: Uint8Array,
  pos: { value: number },
  field: string,
): string => {
  if (pos.value + 4 > bytes.length)
    throw truncatedInput("unreal-pak", `${field} length is truncated`, {
      offset: pos.value,
      field,
      extent: { availableBytes: bytes.length - pos.value, requiredBytes: 4 },
    });
  const rawLen = reader.i32(pos.value);
  pos.value += 4;
  if (rawLen === 0) return "";
  if (rawLen < 0) {
    const charCount = -rawLen;
    const byteLen = charCount * 2;
    if (byteLen > MAX_UNREAL_PAK_STRING_BYTES)
      throw malformedInput("unreal-pak", "string exceeds limit", {
        offset: pos.value - 4,
        field,
      });
    if (pos.value + byteLen > bytes.length)
      throw truncatedInput("unreal-pak", `${field} is truncated`, {
        offset: pos.value,
        field,
        extent: {
          availableBytes: bytes.length - pos.value,
          requiredBytes: byteLen,
        },
      });
    const slice = bytes.subarray(pos.value, pos.value + byteLen);
    pos.value += byteLen;
    const end =
      byteLen >= 2 && slice[byteLen - 2] === 0 && slice[byteLen - 1] === 0
        ? byteLen - 2
        : byteLen;
    return new TextDecoder("utf-16le", { fatal: true }).decode(
      slice.subarray(0, end),
    );
  }
  if (rawLen > MAX_UNREAL_PAK_STRING_BYTES)
    throw malformedInput("unreal-pak", "string exceeds limit", {
      offset: pos.value - 4,
      field,
    });
  if (pos.value + rawLen > bytes.length)
    throw truncatedInput("unreal-pak", `${field} is truncated`, {
      offset: pos.value,
      field,
      extent: {
        availableBytes: bytes.length - pos.value,
        requiredBytes: rawLen,
      },
    });
  const slice = bytes.subarray(pos.value, pos.value + rawLen);
  pos.value += rawLen;
  const end = slice[rawLen - 1] === 0 ? rawLen - 1 : rawLen;
  return decodeStrictUtf8(slice.subarray(0, end), "preserve");
};

/** Parse an unencrypted Unreal Pak v1-v9 index buffer. */
export const parseUnrealPakIndex = (
  bytes: Uint8Array,
  footer: UnrealPakFooter,
): UnrealPakIndex => {
  const reader = new BinaryReader(bufferView(bytes), true, "unreal-pak");
  const pos = { value: 0 };
  const mountPoint = readFString(reader, bytes, pos, "mount_point");
  if (pos.value + 4 > bytes.length)
    throw truncatedInput("unreal-pak", "entry_count is truncated", {
      offset: pos.value,
      field: "entry_count",
      extent: { availableBytes: bytes.length - pos.value, requiredBytes: 4 },
    });
  const declaredFileCount = reader.u32(pos.value);
  pos.value += 4;
  if (declaredFileCount > DEFAULT_ARTIFACT_MEMBER_COUNT)
    throw malformedInput(
      "unreal-pak",
      `exceeds ${String(DEFAULT_ARTIFACT_MEMBER_COUNT)} entries`,
      { offset: pos.value - 4, field: "entry_count" },
    );
  const entries: UnrealPakEntry[] = [];
  for (let i = 0; i < declaredFileCount; i++) {
    const path = readFString(reader, bytes, pos, "entry_path");
    const fixedHeaderBytes = 8 + 8 + 8 + 4 + 20;
    if (pos.value + fixedHeaderBytes > bytes.length)
      throw truncatedInput("unreal-pak", "entry_header is truncated", {
        offset: pos.value,
        field: "entry_header",
        extent: {
          availableBytes: bytes.length - pos.value,
          requiredBytes: fixedHeaderBytes,
        },
      });
    const offsetBig = reader.word(pos.value, 64);
    const sizeBig = reader.word(pos.value + 8, 64);
    const uncompressedBig = reader.word(pos.value + 16, 64);
    const compressionMethod = reader.u32(pos.value + 24);
    pos.value += fixedHeaderBytes;
    let blockBytes = 0;
    if (footer.version >= 3 && compressionMethod !== 0) {
      if (pos.value + 4 > bytes.length)
        throw truncatedInput(
          "unreal-pak",
          "compression_block_count is truncated",
          {
            offset: pos.value,
            field: "compression_block_count",
            extent: {
              availableBytes: bytes.length - pos.value,
              requiredBytes: 4,
            },
          },
        );
      const blockCount = reader.u32(pos.value);
      pos.value += 4;
      blockBytes = 4 + blockCount * 16;
      if (pos.value + blockCount * 16 > bytes.length)
        throw truncatedInput("unreal-pak", "compression_blocks is truncated", {
          offset: pos.value,
          field: "compression_blocks",
          extent: {
            availableBytes: bytes.length - pos.value,
            requiredBytes: blockCount * 16,
          },
        });
      pos.value += blockCount * 16;
    }
    let encrypted = false;
    let trailerBytes = 0;
    if (footer.version >= 4) {
      if (pos.value + 5 > bytes.length)
        throw truncatedInput("unreal-pak", "entry_flags is truncated", {
          offset: pos.value,
          field: "entry_flags",
          extent: {
            availableBytes: bytes.length - pos.value,
            requiredBytes: 5,
          },
        });
      encrypted = (bytes[pos.value]! & 1) !== 0;
      pos.value += 5;
      trailerBytes = 5;
    }
    const entryHeaderSize = fixedHeaderBytes + blockBytes + trailerBytes;
    const payloadOffsetBig = offsetBig + BigInt(entryHeaderSize);
    if (
      payloadOffsetBig > BigInt(footer.indexOffset) ||
      sizeBig > BigInt(footer.indexOffset) ||
      payloadOffsetBig + sizeBig > BigInt(footer.indexOffset)
    )
      throw malformedInput(
        "unreal-pak",
        "entry payload extends beyond index offset",
        { offset: pos.value, field: "entry_offset" },
      );
    entries.push({
      index: i,
      path,
      payloadOffset: Number(payloadOffsetBig),
      size: Number(sizeBig),
      uncompressedSize: Number(uncompressedBig),
      compressionMethod,
      encrypted,
    });
  }
  return { mountPoint, declaredFileCount, entries };
};

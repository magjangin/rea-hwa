import { createHash } from "node:crypto";
import { inflateSync } from "node:zlib";
import { nodeCodecResult } from "../kernel/nodeCodecResult.js";
import { systemCodeFromError } from "../kernel/reportedSystemCode.js";

import type {
  SwfBinaryDataMetadata,
  SwfMetadata,
  SwfResourceMetadata,
} from "./formatMetadata/swfMetadata.js";
import {
  createBufferedRegionDecoder,
  type RegionDecodeFailure,
  type RegionDecoder,
} from "./firmware/regionDecoder.js";
import { artifactExpansionBudgetBytes } from "./artifactExpansionBudget.js";
import { BinaryReader } from "./binaryContainer.js";
import { Budget } from "./budget.js";
import { decodeUtf8PreservingBomOrNull } from "./strictUtf8.js";
import type {
  ArtifactReaderLimitParameter,
  SwfReaderLimits,
} from "./artifactReaderLimits.js";
import { err, ok, type Result } from "./result.js";
import { appendToMapList } from "./appendToMapList.js";
import { swfSignature, truncatedSwfSignature } from "./swfSignature.js";

const HEADER_BYTES = 8;
const BINARY_DATA_HEADER_BYTES = 6;
const END = 0;
const DEFINE_BITS = 6;
const DO_ACTION = 12;
const DEFINE_SOUND = 14;
const DEFINE_BITS_LOSSLESS = 20;
const DEFINE_BITS_JPEG2 = 21;
const DEFINE_BITS_JPEG3 = 35;
const DEFINE_BITS_LOSSLESS2 = 36;
const DO_INIT_ACTION = 59;
const FILE_ATTRIBUTES = 69;
const SYMBOL_CLASS = 76;
const DO_ABC = 82;
const DEFINE_BINARY_DATA = 87;

interface SwfBinaryData {
  readonly metadata: SwfBinaryDataMetadata;
  readonly bytes: Uint8Array;
}

export interface SwfResource {
  readonly path: string;
  readonly metadata: SwfResourceMetadata;
  readonly bytes: Uint8Array;
}

export interface SwfMovie {
  readonly metadata: SwfMetadata;
  readonly binaryData: readonly SwfBinaryData[];
  readonly resources: readonly SwfResource[];
}

type SwfResult<T> = Result<T, RegionDecodeFailure>;

const malformed = (message: string) =>
  err({ kind: "malformed", message } as const);
const truncated = (
  message: string,
  availableBytes: number,
  requiredBytes: number,
) =>
  err({
    kind: "truncated",
    message,
    extent: { availableBytes, requiredBytes },
  } as const);

const shortBody = (message: string, body: Buffer, required: number) =>
  truncated(message, body.length + HEADER_BYTES, required + HEADER_BYTES);

const limit = (
  parameter: ArtifactReaderLimitParameter,
  size: { readonly effective: number; readonly required?: number },
  boundary: NonNullable<RegionDecodeFailure["boundary"]>,
  unit: "bytes" | "count" = "bytes",
) =>
  err({
    kind: "limit",
    message: "SWF reached its artifact admission.",
    readerLimit: { parameter, ...size, unit },
    boundary,
  } as const);

const movieSizeLimit = (
  effective: number,
  required: number,
  boundary: "file-size" | "memory",
) =>
  limit("artifact_limits.swf.movie_bytes", { effective, required }, boundary);

export const createSwfDecoder = (
  fileBytes: number,
  limits: SwfReaderLimits,
  expandedBytes = artifactExpansionBudgetBytes(fileBytes),
): SwfResult<RegionDecoder<SwfMovie>> => {
  if (fileBytes > limits.movie_bytes)
    return movieSizeLimit(limits.movie_bytes, fileBytes, "file-size");
  return ok(
    createBufferedRegionDecoder(fileBytes, (bytes) =>
      parseMovie(
        Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength),
        limits,
        expandedBytes,
      ),
    ),
  );
};

const decodeBody = (
  source: Buffer,
  signature: SwfMetadata["signature"],
  size: number,
  expandedBytes: number,
): SwfResult<Buffer> => {
  if (signature === "FWS") {
    if (source.length < size)
      return truncated(
        "FWS body ends before the declared file length.",
        source.length,
        size,
      );
    if (source.length !== size)
      return malformed("FWS has bytes after its declared file length.");
    return ok(source.subarray(HEADER_BYTES));
  }

  const input = source.subarray(HEADER_BYTES);
  const expected = size - HEADER_BYTES;
  if (expected > expandedBytes)
    return limit(
      "artifact_limits.expanded_bytes",
      { effective: expandedBytes, required: expected },
      "memory",
    );
  let decoded: { readonly buffer: Buffer; readonly consumedBytes: number };
  try {
    decoded = nodeCodecResult(
      inflateSync(input, { info: true, maxOutputLength: expected }),
    );
  } catch (cause) {
    if (systemCodeFromError(cause) === "Z_BUF_ERROR")
      return err({
        kind: "truncated",
        message: "CWS zlib stream is truncated.",
      } as const);
    return malformed(
      "CWS zlib stream is invalid or expands past the declared file length.",
    );
  }
  const { buffer, consumedBytes } = decoded;
  if (consumedBytes !== input.length)
    return malformed("CWS has bytes after its zlib stream.");
  if (buffer.length !== expected)
    return malformed(
      "CWS decoded body does not match the declared file length.",
    );
  return ok(buffer);
};

const readStage = (body: Buffer, width: number): SwfMetadata["stage_twips"] => {
  let bit = 5;
  const coordinate = (): number => {
    let raw = 0;
    for (let i = 0; i < width; i += 1, bit += 1)
      raw = raw * 2 + ((body[bit >> 3]! >> (7 - (bit & 7))) & 1);
    const range = 2 ** width;
    return raw >= range / 2 ? raw - range : raw;
  };
  return {
    x_min: coordinate(),
    x_max: coordinate(),
    y_min: coordinate(),
    y_max: coordinate(),
  };
};

const imageExtension = (bytes: Uint8Array): string => {
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xd8) return "jpg";
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47
  )
    return "png";
  if (
    bytes.length >= 4 &&
    bytes[0] === 0x47 &&
    bytes[1] === 0x49 &&
    bytes[2] === 0x46 &&
    bytes[3] === 0x38
  )
    return "gif";
  return "bin";
};

class SwfTags {
  readonly counts = new Uint32Array(1024);
  readonly binary = new Map<
    number,
    { tagOffset: number; payloadOffset: number; bytes: Buffer }
  >();
  readonly #resources: SwfResource[] = [];
  readonly #symbols = new Map<number, string[]>();
  readonly #symbolBytes: Budget;
  actionScript3: boolean | null = null;
  #doActionIndex = 0;
  #doAbcIndex = 0;

  constructor(private readonly limits: SwfReaderLimits) {
    this.#symbolBytes = new Budget(limits.symbol_bytes);
  }

  #pushResource(
    path: string,
    resourceKind: SwfResourceMetadata["resource_kind"],
    tagCode: number,
    characterId: number | null,
    name: string | null,
    tagOffset: number,
    payloadOffset: number,
    bytes: Uint8Array,
  ): void {
    this.#resources.push({
      path,
      metadata: {
        kind: "swf-resource",
        resource_kind: resourceKind,
        tag_code: tagCode,
        character_id: characterId,
        name,
        normalized_tag_offset: HEADER_BYTES + tagOffset,
        normalized_payload_offset: HEADER_BYTES + payloadOffset,
      },
      bytes,
    });
  }

  read(
    code: number,
    tagOffset: number,
    payloadOffset: number,
    bytes: Buffer,
  ): SwfResult<void> {
    this.counts[code]! += 1;
    switch (code) {
      case FILE_ATTRIBUTES:
        if (bytes.length !== 4 || this.actionScript3 !== null)
          return malformed(
            "SWF has an invalid or repeated FileAttributes tag.",
          );
        this.actionScript3 =
          (new BinaryReader(bytes, true, "swf").u32(0) & 0x08) !== 0;
        break;
      case DO_ACTION: {
        const index = this.#doActionIndex++;
        this.#pushResource(
          `scripts/do_action_${String(index).padStart(4, "0")}.asbin`,
          "actionscript-2",
          code,
          null,
          null,
          tagOffset,
          payloadOffset,
          bytes,
        );
        break;
      }
      case DO_INIT_ACTION: {
        if (bytes.length >= 2) {
          const spriteId = new BinaryReader(bytes, true, "swf").u16(0);
          this.#pushResource(
            `scripts/do_init_${String(spriteId)}.asbin`,
            "actionscript-2",
            code,
            spriteId,
            null,
            tagOffset,
            payloadOffset + 2,
            bytes.subarray(2),
          );
        }
        break;
      }
      case DO_ABC: {
        const index = this.#doAbcIndex++;
        if (bytes.length >= 5) {
          const zero = bytes.indexOf(0, 4);
          const rawName =
            zero !== -1
              ? decodeUtf8PreservingBomOrNull(bytes.subarray(4, zero))
              : null;
          const safeName =
            rawName && rawName.length > 0
              ? rawName.replace(/[^A-Za-z0-9_.-]/gu, "_")
              : `abc_${String(index).padStart(4, "0")}`;
          const abcStart = zero !== -1 ? zero + 1 : 0;
          this.#pushResource(
            `scripts/${safeName}_${String(index).padStart(4, "0")}.abc`,
            "actionscript-3",
            code,
            null,
            rawName,
            tagOffset,
            payloadOffset + abcStart,
            bytes.subarray(abcStart),
          );
        }
        break;
      }
      case DEFINE_SOUND: {
        if (bytes.length >= 7) {
          const reader = new BinaryReader(bytes, true, "swf");
          const soundId = reader.u16(0);
          const format = (bytes[2]! >> 4) & 0x0f;
          const isMp3 = format === 2 && bytes.length >= 9;
          const start = isMp3 ? 9 : 7;
          const ext = isMp3 ? "mp3" : "snd";
          this.#pushResource(
            `sounds/${String(soundId)}.${ext}`,
            "sound",
            code,
            soundId,
            null,
            tagOffset,
            payloadOffset + start,
            bytes.subarray(start),
          );
        }
        break;
      }
      case DEFINE_BITS:
      case DEFINE_BITS_JPEG2: {
        if (bytes.length >= 2) {
          const id = new BinaryReader(bytes, true, "swf").u16(0);
          const data = bytes.subarray(2);
          const ext = imageExtension(data);
          this.#pushResource(
            `images/${String(id)}.${ext}`,
            "image",
            code,
            id,
            null,
            tagOffset,
            payloadOffset + 2,
            data,
          );
        }
        break;
      }
      case DEFINE_BITS_JPEG3: {
        if (bytes.length >= 6) {
          const reader = new BinaryReader(bytes, true, "swf");
          const id = reader.u16(0);
          const alphaOffset = reader.u32(2);
          const end = Math.min(bytes.length, 6 + alphaOffset);
          const data = bytes.subarray(6, end);
          const ext = imageExtension(data);
          this.#pushResource(
            `images/${String(id)}.${ext}`,
            "image",
            code,
            id,
            null,
            tagOffset,
            payloadOffset + 6,
            data,
          );
        }
        break;
      }
      case DEFINE_BITS_LOSSLESS:
      case DEFINE_BITS_LOSSLESS2: {
        if (bytes.length >= 7) {
          const id = new BinaryReader(bytes, true, "swf").u16(0);
          this.#pushResource(
            `images/${String(id)}.lossless.bin`,
            "image",
            code,
            id,
            null,
            tagOffset,
            payloadOffset + 2,
            bytes.subarray(2),
          );
        }
        break;
      }
      case DEFINE_BINARY_DATA: {
        if (bytes.length < BINARY_DATA_HEADER_BYTES)
          return malformed("SWF DefineBinaryData has an incomplete header.");
        const reader = new BinaryReader(bytes, true, "swf");
        const id = reader.u16(0);
        if (id === 0 || this.binary.has(id) || reader.u32(2) !== 0)
          return malformed(
            "SWF DefineBinaryData has a reserved or repeated character ID or a nonzero reserved field.",
          );
        if (this.binary.size === this.limits.binary_data_count)
          return limit(
            "artifact_limits.swf.binary_data_count",
            { effective: this.limits.binary_data_count },
            "capacity",
            "count",
          );
        this.binary.set(id, {
          tagOffset,
          payloadOffset: payloadOffset + BINARY_DATA_HEADER_BYTES,
          bytes: bytes.subarray(BINARY_DATA_HEADER_BYTES),
        });
        break;
      }
      case SYMBOL_CLASS:
        return this.#readSymbols(bytes);
    }
    return ok(undefined);
  }

  #readSymbols(bytes: Buffer): SwfResult<void> {
    if (bytes.length < 2)
      return malformed("SWF SymbolClass has no symbol count.");
    if (!this.#symbolBytes.tryCharge(bytes.length))
      return limit(
        "artifact_limits.swf.symbol_bytes",
        { effective: this.#symbolBytes.maximum },
        "memory",
      );
    const reader = new BinaryReader(bytes, true, "swf");
    const count = reader.u16(0);
    let offset = 2;
    for (let i = 0; i < count; i += 1) {
      if (bytes.length - offset < 3)
        return malformed("SWF SymbolClass ends before its declared symbols.");
      const id = reader.u16(offset);
      offset += 2;
      const end = bytes.indexOf(0, offset);
      if (end === -1)
        return malformed("SWF SymbolClass name has no terminator.");
      const name = decodeUtf8PreservingBomOrNull(bytes.subarray(offset, end));
      if (name === null) return malformed("SWF SymbolClass name is not UTF-8.");
      appendToMapList(this.#symbols, id, name);
      offset = end + 1;
    }
    return offset === bytes.length
      ? ok(undefined)
      : malformed("SWF SymbolClass has bytes after its declared symbols.");
  }

  resources(): readonly SwfResource[] {
    return this.#resources;
  }

  binaryData(): SwfBinaryData[] {
    return Array.from(
      this.binary,
      ([id, { tagOffset, payloadOffset, bytes }]) => ({
        metadata: {
          kind: "swf-binary-data",
          character_id: id,
          symbol_names: this.#symbols.get(id) ?? [],
          normalized_tag_offset: HEADER_BYTES + tagOffset,
          normalized_payload_offset: HEADER_BYTES + payloadOffset,
          nested_swf_signature: swfSignature(bytes) ?? null,
        },
        bytes,
      }),
    );
  }
}

const readTags = (
  reader: BinaryReader,
  start: number,
  limits: SwfReaderLimits,
): SwfResult<SwfTags> => {
  const body = reader.bytes;
  const tags = new SwfTags(limits);
  let offset = start;
  for (let index = 0; offset < body.length; index += 1) {
    if (index === limits.tag_count)
      return limit(
        "artifact_limits.swf.tag_count",
        { effective: limits.tag_count },
        "capacity",
        "count",
      );
    const tagOffset = offset;
    if (body.length - offset < 2)
      return shortBody("SWF tag header ends early.", body, offset + 2);
    const header = reader.u16(offset);
    offset += 2;
    const code = header >> 6;
    let length = header & 0x3f;
    if (length === 0x3f) {
      if (body.length - offset < 4)
        return shortBody("SWF long tag header ends early.", body, offset + 4);
      length = reader.i32(offset);
      offset += 4;
      if (length < 0)
        return malformed("SWF long tag has a negative payload length.");
    }
    const end = offset + length;
    if (end > body.length)
      return shortBody("SWF tag payload ends early.", body, end);
    const read = tags.read(code, tagOffset, offset, body.subarray(offset, end));
    if (!read.ok) return read;
    if (code === END)
      return length === 0 && end === body.length
        ? ok(tags)
        : malformed(
            "SWF End must be empty and finish the top-level tag stream.",
          );
    offset = end;
  }
  return malformed("SWF has no top-level End tag.");
};

const parseMovie = (
  source: Buffer,
  limits: SwfReaderLimits,
  expandedBytes: number,
): SwfResult<SwfMovie> => {
  const signature = swfSignature(source) ?? truncatedSwfSignature(source);
  if (signature === undefined) return malformed("SWF signature is missing.");
  if (source.length < HEADER_BYTES)
    return truncated(
      "SWF file header ends early.",
      source.length,
      HEADER_BYTES,
    );
  if (signature === "ZWS")
    return err({
      kind: "unsupported",
      message: "ZWS uses LZMA. Supply an FWS or CWS copy for inventory.",
    });
  const version = source[3]!;
  const size = new BinaryReader(source, true, "swf").u32(4);
  if (
    version === 0 ||
    (signature === "CWS" && version < 6) ||
    size < HEADER_BYTES + 7
  )
    return malformed("SWF version or declared file length is invalid.");
  if (size > limits.movie_bytes)
    return movieSizeLimit(limits.movie_bytes, size, "memory");
  const decoded = decodeBody(source, signature, size, expandedBytes);
  if (!decoded.ok) return decoded;
  const body = decoded.value;
  const width = body[0]! >> 3;
  const stageBytes = Math.ceil((5 + 4 * width) / 8);
  const firstTag = stageBytes + 4;
  if (firstTag > body.length)
    return shortBody("SWF stage or frame header ends early.", body, firstTag);
  const reader = new BinaryReader(body, true, "swf");
  const tags = readTags(reader, firstTag, limits);
  if (!tags.ok) return tags;
  const frameRate = reader.u16(stageBytes);
  const normalizedSha = createHash("sha256")
    .update("FWS")
    .update(source.subarray(3, HEADER_BYTES))
    .update(body)
    .digest("hex");
  return ok({
    metadata: {
      kind: "swf",
      signature,
      version,
      normalized_bytes: size,
      normalized_sha256: normalizedSha,
      stage_twips: readStage(body, width),
      frame_rate_raw: frameRate,
      frame_rate: frameRate / 256,
      frame_count: reader.u16(stageBytes + 2),
      action_script_3: tags.value.actionScript3,
      top_level_tag_counts: Array.from(tags.value.counts).flatMap(
        (count, code) => (count === 0 ? [] : [{ code, count }]),
      ),
    },
    binaryData: tags.value.binaryData(),
    resources: tags.value.resources(),
  });
};

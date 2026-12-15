import { BinaryReader } from "../../domain/binaryContainer.js";
import { DEFAULT_ARTIFACT_MEMBER_COUNT } from "../../domain/artifactReaderLimits.js";
import { malformedArtifact } from "../../resources/index.js";

export interface AudioChunk {
  /** The FourCC as stored, four latin1 characters. */
  readonly id: string;
  /** Offset of the chunk payload. */
  readonly offset: number;
  readonly length: number;
}

export interface AudioChunkWalk {
  readonly chunks: readonly AudioChunk[];
  /** Chunks whose payload lies wholly inside the walked range. */
  readonly complete: readonly AudioChunk[];
  readonly limitations: readonly string[];
}

/** A FourCC for messages, with non-printable bytes escaped. */
export const chunkLabel = (id: string): string =>
  JSON.stringify(id).slice(1, -1) || "chunk";

/**
 * A FourCC is four arbitrary bytes. Entry paths use it only when it is
 * alphanumeric after trailing spaces, so a crafted ID cannot add separators,
 * dot segments or control characters; the exact ID stays in metadata.
 */
export const chunkFileSuffix = (id: string): string => {
  const trimmed = id.replace(/ +$/u, "");
  return /^[A-Za-z0-9]{1,4}$/u.test(trimmed) ? trimmed : "bin";
};

/**
 * Walk `id`, `size` chunk headers from `start` to `end`. RIFF pads odd
 * payloads to even; Wwise SoundBank sections do not.
 */
export const walkAudioChunks = async (
  format: string,
  read: (offset: number, length: number) => Promise<Buffer>,
  options: {
    readonly start: number;
    readonly end: number;
    readonly little: boolean;
    readonly pad: boolean;
  },
): Promise<AudioChunkWalk> => {
  const chunks: AudioChunk[] = [];
  const complete: AudioChunk[] = [];
  const limitations: string[] = [];
  let at = options.start;
  while (at + 8 <= options.end) {
    if (chunks.length >= DEFAULT_ARTIFACT_MEMBER_COUNT)
      throw malformedArtifact(
        format,
        `exceeds ${String(DEFAULT_ARTIFACT_MEMBER_COUNT)} chunks`,
      );
    const header = await read(at, 8);
    const id = header.toString("latin1", 0, 4);
    const length = new BinaryReader(header, options.little, format).u32(4);
    const chunk = { id, offset: at + 8, length };
    chunks.push(chunk);
    const payloadEnd = chunk.offset + length;
    if (payloadEnd > options.end) {
      limitations.push(
        `Chunk ${chunkLabel(id)} at offset ${String(at)} declares ${String(length)} byte(s) extending past ${String(options.end)}; it is kept in metadata but not listed as an entry.`,
      );
      return { chunks, complete, limitations };
    }
    complete.push(chunk);
    at = payloadEnd + (options.pad ? length & 1 : 0);
  }
  if (at < options.end)
    limitations.push(
      `A partial chunk header remains at offset ${String(at)} before ${String(options.end)}.`,
    );
  return { chunks, complete, limitations };
};

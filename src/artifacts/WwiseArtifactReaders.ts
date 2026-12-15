import { setImmediate } from "node:timers/promises";
import { readArtifactFileBytes } from "./ArtifactFileRange.js";
import {
  assertArtifactReadActive,
  malformedArtifact,
} from "../resources/index.js";
import { ParseFailureError } from "../domain/parseFailure.js";
import { BinaryReader } from "../domain/binaryContainer.js";
import { audioEntryNameSegment } from "../domain/fmodAudio.js";
import {
  WWISE_PCK_FIXED_HEADER_BYTES,
  parseWwiseBnkMediaIndex,
  parseWwisePckLanguages,
  parseWwisePckTable,
  readWwisePckHeader,
  readWwiseWemFormat,
  wwiseBnkByteOrder,
  wwiseCodecName,
  wwiseRiffByteOrder,
  type WwisePckFile,
} from "../domain/wwiseAudio.js";
import type {
  WwiseBnkMetadata,
  WwisePckMetadata,
  WwiseWemMetadata,
} from "../domain/formatMetadata/packageAndGameMetadata.js";
import type { StableRegularFileDescriptor } from "../filesystem/RegularFile.js";
import {
  PositionalArtifactReader,
  positionalRegionEntry,
  type PositionalArtifactEntries,
  type PositionalArtifactEntry,
} from "./PositionalArtifactReader.js";
import { splitArtifactReaderAdmission } from "./ArtifactReaderAdmission.js";
import {
  chunkFileSuffix,
  walkAudioChunks,
} from "./audioMiddleware/audioChunkWalk.js";

const parsed = <T>(format: string, parse: () => T): T => {
  try {
    return parse();
  } catch (error) {
    if (error instanceof ParseFailureError)
      throw malformedArtifact(format, error.message);
    throw error;
  }
};

const coverageOf = (limitations: readonly string[]) =>
  limitations.length > 0
    ? { status: "unknown" as const, limitations: [...limitations] }
    : { status: "complete" as const, limitations: [] };

/** Bound on a table read in one piece. */
const MAX_WWISE_TABLE_BYTES = 64 * 1024 * 1024;

/** Paths stay unique: a repeated path gains its index. */
const uniquePaths = () => {
  const seen = new Set<string>();
  return (path: string, index: number): string => {
    let candidate = path;
    if (seen.has(candidate)) {
      const dot = path.lastIndexOf(".");
      candidate = `${path.slice(0, dot)}_${String(index)}${path.slice(dot)}`;
    }
    seen.add(candidate);
    return candidate;
  };
};

/** Wwise `.wem` reader exposing its RIFF/RIFX chunks with declared fmt facts. */
export class WwiseWemArtifactReader extends PositionalArtifactReader<WwiseWemMetadata> {
  override readonly format = "wwise-wem" as const;
  #header: WwiseWemMetadata | undefined;

  constructor(path: string, admitted?: StableRegularFileDescriptor) {
    const { source } = splitArtifactReaderAdmission(admitted);
    super(path, "Wwise WEM", source);
  }

  override formatMetadata(): WwiseWemMetadata | undefined {
    return this.#header === undefined ? undefined : { ...this.#header };
  }

  protected override async prepareEntries(
    signal?: AbortSignal,
  ): Promise<PositionalArtifactEntries<WwiseWemMetadata>> {
    const { handle, initial } = await this.verifyCarrier(signal);
    const read = (offset: number, length: number) =>
      readArtifactFileBytes(
        this.format,
        handle,
        offset,
        length,
        initial.size,
        signal,
      );
    if (initial.size < 12)
      throw malformedArtifact(this.format, "RIFF header is truncated");
    const root = await read(0, 12);
    const order = wwiseRiffByteOrder(root);
    if (order === undefined)
      throw malformedArtifact(this.format, "expected RIFF or RIFX WAVE");
    const little = order === "little";
    const riffDeclaredSize = new BinaryReader(root, little, this.format).u32(4);
    const walk = await walkAudioChunks(this.format, read, {
      start: 12,
      end: Math.min(initial.size, 8 + riffDeclaredSize),
      little,
      pad: true,
    });
    const fmtChunk = walk.complete.find((chunk) => chunk.id === "fmt ");
    const fmt =
      fmtChunk === undefined
        ? null
        : readWwiseWemFormat(
            await read(fmtChunk.offset, Math.min(fmtChunk.length, 16)),
            order,
          );
    this.#header = {
      kind: "wwise-wem",
      byte_order: order,
      riff_declared_size: riffDeclaredSize,
      format_tag: fmt?.formatTag ?? null,
      codec: wwiseCodecName(fmt?.formatTag ?? null),
      channels: fmt?.channels ?? null,
      sample_rate: fmt?.sampleRate ?? null,
      avg_bytes_per_sec: fmt?.avgBytesPerSec ?? null,
      block_align: fmt?.blockAlign ?? null,
      bits_per_sample: fmt?.bitsPerSample ?? null,
      chunks: walk.chunks.map(({ id, offset, length }) => ({
        id,
        offset,
        length,
      })),
    };
    const entries = walk.complete.map((chunk, index) =>
      positionalRegionEntry(
        {
          path: `chunks/${String(index)}.${chunkFileSuffix(chunk.id)}`,
          offset: chunk.offset,
          length: chunk.length,
        },
        this.format,
        { kind: "wwise-wem-entry", index, chunk_id: chunk.id },
      ),
    );
    return {
      entries,
      coverage: coverageOf(walk.limitations),
      formatMetadata: this.#header,
    };
  }
}

/** Wwise SoundBank (`.bnk`) reader exposing the media `DIDX` indexes in `DATA`. */
export class WwiseBnkArtifactReader extends PositionalArtifactReader<WwiseBnkMetadata> {
  override readonly format = "wwise-bnk" as const;
  #header: WwiseBnkMetadata | undefined;

  constructor(path: string, admitted?: StableRegularFileDescriptor) {
    const { source } = splitArtifactReaderAdmission(admitted);
    super(path, "Wwise SoundBank", source);
  }

  override formatMetadata(): WwiseBnkMetadata | undefined {
    return this.#header === undefined ? undefined : { ...this.#header };
  }

  protected override async prepareEntries(
    signal?: AbortSignal,
  ): Promise<PositionalArtifactEntries<WwiseBnkMetadata>> {
    const { handle, initial } = await this.verifyCarrier(signal);
    const read = (offset: number, length: number) =>
      readArtifactFileBytes(
        this.format,
        handle,
        offset,
        length,
        initial.size,
        signal,
      );
    const prefix = await read(0, Math.min(initial.size, 16));
    const order = wwiseBnkByteOrder(prefix);
    if (prefix.toString("latin1", 0, 4) !== "BKHD" || order === undefined)
      throw malformedArtifact(this.format, "expected a BKHD section");
    const little = order === "little";
    const walk = await walkAudioChunks(this.format, read, {
      start: 0,
      end: initial.size,
      little,
      pad: false,
    });
    const section = (id: string) =>
      walk.complete.find((chunk) => chunk.id === id);
    const u32 = (bytes: Buffer, at: number) =>
      new BinaryReader(bytes, little, this.format).u32(at);

    const bkhd = section("BKHD");
    if (bkhd === undefined || bkhd.length < 8)
      throw malformedArtifact(this.format, "BKHD section is truncated");
    const bkhdBytes = await read(bkhd.offset, Math.min(bkhd.length, 12));
    const hirc = section("HIRC");
    const hircCount =
      hirc !== undefined && hirc.length >= 4
        ? u32(await read(hirc.offset, 4), 0)
        : null;

    const limitations = [...walk.limitations];
    const didx = section("DIDX");
    const data = section("DATA");
    if (didx !== undefined && didx.length > MAX_WWISE_TABLE_BYTES)
      throw malformedArtifact(this.format, "DIDX section is too large");
    let media: ReturnType<typeof parseWwiseBnkMediaIndex> = [];
    if (didx !== undefined) {
      const payload = await read(didx.offset, didx.length);
      media = parsed(this.format, () =>
        parseWwiseBnkMediaIndex(
          payload,
          order,
          didx.offset,
          data?.length ?? null,
        ),
      );
    }
    const entries: PositionalArtifactEntry[] = [];
    if (media.length > 0 && data === undefined)
      limitations.push(
        "The SoundBank DIDX indexes media but no complete DATA section holds them; media are counted but not listed.",
      );
    else if (data !== undefined) {
      const unique = uniquePaths();
      for (const item of media) {
        if (item.index % 256 === 0) await setImmediate();
        assertArtifactReadActive(signal);
        entries.push(
          positionalRegionEntry(
            {
              path: unique(`media/${String(item.id)}.wem`, item.index),
              offset: data.offset + item.offset,
              length: item.size,
            },
            this.format,
            {
              kind: "wwise-bnk-entry",
              index: item.index,
              media_id: item.id,
              data_offset: item.offset,
            },
          ),
        );
      }
    }
    this.#header = {
      kind: "wwise-bnk",
      byte_order: order,
      bank_version: u32(bkhdBytes, 0),
      bank_id: u32(bkhdBytes, 4),
      language_id: bkhdBytes.length >= 12 ? u32(bkhdBytes, 8) : null,
      sections: walk.chunks.map(({ id, offset, length }) => ({
        id,
        offset,
        length,
      })),
      media_count: media.length,
      hirc_object_count: hircCount,
    };
    return {
      entries,
      coverage: coverageOf(limitations),
      formatMetadata: this.#header,
    };
  }
}

const PCK_TABLES = [
  { table: "bank", folder: "banks", extension: "bnk" },
  { table: "stream", folder: "streams", extension: "wem" },
  { table: "external", folder: "externals", extension: "wem" },
] as const;

/** Wwise file package (`AKPK`) reader exposing banks, streams and externals. */
export class WwisePckArtifactReader extends PositionalArtifactReader<WwisePckMetadata> {
  override readonly format = "wwise-pck" as const;
  #header: WwisePckMetadata | undefined;

  constructor(path: string, admitted?: StableRegularFileDescriptor) {
    const { source } = splitArtifactReaderAdmission(admitted);
    super(path, "Wwise file package (AKPK)", source);
  }

  override formatMetadata(): WwisePckMetadata | undefined {
    return this.#header === undefined ? undefined : { ...this.#header };
  }

  protected override async prepareEntries(
    signal?: AbortSignal,
  ): Promise<PositionalArtifactEntries<WwisePckMetadata>> {
    const { handle, initial } = await this.verifyCarrier(signal);
    const read = (offset: number, length: number) =>
      readArtifactFileBytes(
        this.format,
        handle,
        offset,
        length,
        initial.size,
        signal,
      );
    const headerBytes = await read(
      0,
      Math.min(initial.size, WWISE_PCK_FIXED_HEADER_BYTES),
    );
    const header = parsed(this.format, () =>
      readWwisePckHeader(headerBytes, initial.size),
    );
    const sizes = {
      bank: header.bankTableSize,
      stream: header.streamTableSize,
      external: header.externalTableSize ?? 0,
    };
    const tablesBytes =
      header.languageMapSize + sizes.bank + sizes.stream + sizes.external;
    if (tablesBytes > MAX_WWISE_TABLE_BYTES)
      throw malformedArtifact(
        this.format,
        `lookup tables of ${String(tablesBytes)} bytes exceed ${String(MAX_WWISE_TABLE_BYTES)} bytes`,
      );
    const tables = await read(header.tablesStart, tablesBytes);
    const languages = parsed(this.format, () =>
      parseWwisePckLanguages(
        tables.subarray(0, header.languageMapSize),
        header.order,
        header.tablesStart,
      ),
    );
    const languageFolder = new Map(
      languages.map((language) => [
        language.id,
        audioEntryNameSegment(language.name, `lang_${String(language.id)}`),
      ]),
    );

    const files: Record<WwisePckFile["table"], readonly WwisePckFile[]> = {
      bank: [],
      stream: [],
      external: [],
    };
    let at = header.languageMapSize;
    for (const { table } of PCK_TABLES) {
      const size = sizes[table];
      const slice = tables.subarray(at, at + size);
      const tableAt = header.tablesStart + at;
      files[table] = parsed(this.format, () =>
        parseWwisePckTable(slice, table, header.order, tableAt, initial.size),
      );
      at += size;
    }

    const entries: PositionalArtifactEntry[] = [];
    const unique = uniquePaths();
    let index = 0;
    for (const { table, folder, extension } of PCK_TABLES) {
      for (const file of files[table]) {
        if (index % 256 === 0) await setImmediate();
        assertArtifactReadActive(signal);
        const language =
          languageFolder.get(file.languageId) ??
          `lang_${String(file.languageId)}`;
        const path = unique(
          `${folder}/${language}/${file.id.toString()}.${extension}`,
          index,
        );
        entries.push(
          positionalRegionEntry(
            { path, offset: file.offset, length: file.size },
            this.format,
            {
              kind: "wwise-pck-entry",
              table,
              file_id: file.id.toString(),
              language_id: file.languageId,
              block_size: file.blockSize,
              start_block: file.startBlock,
            },
          ),
        );
        index++;
      }
    }
    this.#header = {
      kind: "wwise-pck",
      byte_order: header.order,
      version: header.version,
      languages: languages.map(({ id, name }) => ({ id, name })),
      bank_count: files.bank.length,
      stream_count: files.stream.length,
      external_count:
        header.externalTableSize === null ? null : files.external.length,
    };
    return {
      entries,
      coverage: { status: "complete", limitations: [] },
      formatMetadata: this.#header,
    };
  }
}

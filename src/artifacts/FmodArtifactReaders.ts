import { setImmediate } from "node:timers/promises";
import { readArtifactFileBytes } from "./ArtifactFileRange.js";
import {
  assertArtifactReadActive,
  malformedArtifact,
} from "../resources/index.js";
import { ParseFailureError } from "../domain/parseFailure.js";
import { BinaryReader } from "../domain/binaryContainer.js";
import {
  FMOD_BANK_FSB_SEARCH_BYTES,
  FMOD_FSB5_MAX_HEADER_BYTES,
  MAX_FMOD_FSB5_TABLE_BYTES,
  audioEntryNameSegment,
  fmodFsb5CodecName,
  locateFmodBankFsb5,
  parseFmodFsb5Samples,
  readFmodFsb5Header,
} from "../domain/fmodAudio.js";
import type {
  FmodBankMetadata,
  FmodFsb5Metadata,
} from "../domain/formatMetadata/packageAndGameMetadata.js";
import type { StableRegularFileDescriptor } from "../filesystem/RegularFile.js";
import {
  PositionalArtifactReader,
  positionalRegionEntry,
  type PositionalArtifactEntries,
  type PositionalArtifactEntry,
} from "./PositionalArtifactReader.js";
import { splitArtifactReaderAdmission } from "./ArtifactReaderAdmission.js";
import { walkAudioChunks } from "./audioMiddleware/audioChunkWalk.js";

const parsed = <T>(format: string, parse: () => T): T => {
  try {
    return parse();
  } catch (error) {
    if (error instanceof ParseFailureError)
      throw malformedArtifact(format, error.message);
    throw error;
  }
};

/** FMOD FSB5 sound bank reader exposing each sample's payload range. */
export class FmodFsb5ArtifactReader extends PositionalArtifactReader<FmodFsb5Metadata> {
  override readonly format = "fmod-fsb5" as const;
  #header: FmodFsb5Metadata | undefined;

  constructor(path: string, admitted?: StableRegularFileDescriptor) {
    const { source } = splitArtifactReaderAdmission(admitted);
    super(path, "FMOD FSB5", source);
  }

  override formatMetadata(): FmodFsb5Metadata | undefined {
    return this.#header === undefined ? undefined : { ...this.#header };
  }

  protected override async prepareEntries(
    signal?: AbortSignal,
  ): Promise<PositionalArtifactEntries<FmodFsb5Metadata>> {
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
      Math.min(initial.size, FMOD_FSB5_MAX_HEADER_BYTES),
    );
    const header = parsed(this.format, () =>
      readFmodFsb5Header(headerBytes, initial.size),
    );
    const tableBytes = header.sampleHeadersSize + header.nameTableSize;
    if (tableBytes > MAX_FMOD_FSB5_TABLE_BYTES)
      throw malformedArtifact(
        this.format,
        `sample tables of ${String(tableBytes)} bytes exceed ${String(MAX_FMOD_FSB5_TABLE_BYTES)} bytes`,
      );
    const tables = await read(header.headerSize, tableBytes);
    const samples = parsed(this.format, () =>
      parseFmodFsb5Samples(tables, header),
    );
    const codec = fmodFsb5CodecName(header.codecId);
    this.#header = {
      kind: "fmod-fsb5",
      version: header.version,
      sample_count: header.sampleCount,
      codec_id: header.codecId,
      codec,
      header_size: header.headerSize,
      sample_headers_size: header.sampleHeadersSize,
      name_table_size: header.nameTableSize,
      data_size: header.dataSize,
    };

    const entries: PositionalArtifactEntry[] = [];
    for (const sample of samples) {
      if (sample.index % 256 === 0) await setImmediate();
      assertArtifactReadActive(signal);
      const stem = audioEntryNameSegment(sample.name, "sample");
      const extension = codec === "mpeg" ? "mp3" : "bin";
      entries.push(
        positionalRegionEntry(
          {
            path: `${String(sample.index).padStart(4, "0")}_${stem}.${extension}`,
            offset: header.dataStart + sample.dataOffset,
            length: sample.size,
          },
          this.format,
          {
            kind: "fmod-fsb5-entry",
            index: sample.index,
            name: sample.name,
            codec,
            sample_rate: sample.sampleRate,
            channels: sample.channels,
            frame_count: sample.frameCount,
            loop_start: sample.loopStart,
            loop_end: sample.loopEnd,
            data_offset: sample.dataOffset,
          },
        ),
      );
    }
    return {
      entries,
      coverage: { status: "complete", limitations: [] },
      formatMetadata: this.#header,
    };
  }
}

const ENCRYPTED_BANK_LIMITATION =
  "An FMOD Studio bank SND chunk shows no FSB5 magic, which is how an encrypted bank stores it; the chunk payload is listed as encrypted without decryption.";

/** FMOD Studio bank (RIFF `FEV `) reader exposing each embedded FSB5. */
export class FmodBankArtifactReader extends PositionalArtifactReader<FmodBankMetadata> {
  override readonly format = "fmod-bank" as const;
  #header: FmodBankMetadata | undefined;

  constructor(path: string, admitted?: StableRegularFileDescriptor) {
    const { source } = splitArtifactReaderAdmission(admitted);
    super(path, "FMOD Studio bank", source);
  }

  override formatMetadata(): FmodBankMetadata | undefined {
    return this.#header === undefined ? undefined : { ...this.#header };
  }

  protected override async prepareEntries(
    signal?: AbortSignal,
  ): Promise<PositionalArtifactEntries<FmodBankMetadata>> {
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
    if (
      root.toString("latin1", 0, 4) !== "RIFF" ||
      root.toString("latin1", 8, 12) !== "FEV "
    )
      throw malformedArtifact(this.format, "expected RIFF form FEV ");
    const riffDeclaredSize = new BinaryReader(root, true, this.format).u32(4);
    const walk = await walkAudioChunks(this.format, read, {
      start: 12,
      end: Math.min(initial.size, 8 + riffDeclaredSize),
      little: true,
      pad: true,
    });

    let formatVersion: number | null = null;
    const fmt = walk.complete.find((chunk) => chunk.id === "FMT ");
    if (fmt !== undefined && fmt.length >= 4)
      formatVersion = new BinaryReader(
        await read(fmt.offset, 4),
        true,
        this.format,
      ).u32(0);

    const entries: PositionalArtifactEntry[] = [];
    const limitations = [...walk.limitations];
    let encryptedCount = 0;
    const sounds = walk.complete.filter((chunk) => chunk.id === "SND ");
    for (const [index, chunk] of sounds.entries()) {
      assertArtifactReadActive(signal);
      const prefix = await read(
        chunk.offset,
        Math.min(chunk.length, FMOD_BANK_FSB_SEARCH_BYTES),
      );
      const at = locateFmodBankFsb5(prefix);
      if (at === null) {
        encryptedCount++;
        entries.push({
          ...positionalRegionEntry(
            {
              path: `sound_${String(index)}.encrypted.bin`,
              offset: chunk.offset,
              length: chunk.length,
            },
            this.format,
            {
              kind: "fmod-bank-entry",
              index,
              chunk_offset: chunk.offset,
              fsb_offset: null,
              encrypted: true,
            },
            [ENCRYPTED_BANK_LIMITATION],
          ),
          encrypted: true,
        });
        continue;
      }
      const fsbOffset = chunk.offset + at;
      const available = chunk.length - at;
      const fsbHeader = await read(
        fsbOffset,
        Math.min(available, FMOD_FSB5_MAX_HEADER_BYTES),
      );
      const header = parsed(this.format, () =>
        readFmodFsb5Header(fsbHeader, available),
      );
      entries.push(
        positionalRegionEntry(
          {
            path: `sound_${String(index)}.fsb`,
            offset: fsbOffset,
            length: header.totalSize,
          },
          this.format,
          {
            kind: "fmod-bank-entry",
            index,
            chunk_offset: chunk.offset,
            fsb_offset: fsbOffset,
            encrypted: false,
          },
        ),
      );
    }
    if (encryptedCount > 0) limitations.push(ENCRYPTED_BANK_LIMITATION);

    this.#header = {
      kind: "fmod-bank",
      riff_declared_size: riffDeclaredSize,
      format_version: formatVersion,
      chunks: walk.chunks.map(({ id, offset, length }) => ({
        id,
        offset,
        length,
      })),
      sound_bank_count: sounds.length,
      encrypted_sound_bank_count: encryptedCount,
    };
    return {
      entries,
      coverage:
        limitations.length > 0
          ? { status: "unknown", limitations }
          : { status: "complete", limitations: [] },
      formatMetadata: this.#header,
    };
  }
}

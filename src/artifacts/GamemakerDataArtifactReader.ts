import { setImmediate } from "node:timers/promises";
import { readArtifactFileBytes } from "./ArtifactFileRange.js";
import {
  assertArtifactReadActive,
  malformedArtifact,
} from "../resources/index.js";
import { ParseFailureError } from "../domain/parseFailure.js";
import { DEFAULT_ARTIFACT_MEMBER_COUNT } from "../domain/artifactReaderLimits.js";
import {
  readGamemakerChunkHeader,
  readGamemakerFormSize,
  readGamemakerGen8Facts,
} from "../domain/gamemakerData.js";
import type { GamemakerDataMetadata } from "../domain/formatMetadata/packageAndGameMetadata.js";
import type { StableRegularFileDescriptor } from "../filesystem/RegularFile.js";
import {
  PositionalArtifactReader,
  positionalRegionEntry,
  type PositionalArtifactEntries,
  type PositionalArtifactEntry,
} from "./PositionalArtifactReader.js";
import { splitArtifactReaderAdmission } from "./ArtifactReaderAdmission.js";

/** GameMaker data.win (FORM/GEN8) IFF chunk container reader. */
export class GamemakerDataArtifactReader extends PositionalArtifactReader<GamemakerDataMetadata> {
  override readonly format = "gamemaker-data" as const;
  #header: GamemakerDataMetadata | undefined;

  constructor(path: string, admitted?: StableRegularFileDescriptor) {
    const { source } = splitArtifactReaderAdmission(admitted);
    super(path, "GameMaker data.win", source);
  }

  override formatMetadata(): GamemakerDataMetadata | undefined {
    return this.#header === undefined ? undefined : { ...this.#header };
  }

  protected override async prepareEntries(
    signal?: AbortSignal,
  ): Promise<PositionalArtifactEntries<GamemakerDataMetadata>> {
    const { handle, initial } = await this.verifyCarrier(signal);
    const prefix = await readArtifactFileBytes(
      this.format,
      handle,
      0,
      Math.min(initial.size, 12),
      initial.size,
      signal,
    );
    let totalSize: number;
    try {
      totalSize = readGamemakerFormSize(prefix, initial.size);
    } catch (error) {
      if (error instanceof ParseFailureError)
        throw malformedArtifact("gamemaker-data", error.message);
      throw error;
    }

    const containerEnd = 8 + totalSize;
    const entries: PositionalArtifactEntry[] = [];
    let pos = 8;
    let index = 0;
    let gen8Facts;
    while (pos < containerEnd) {
      if (index % 64 === 0) await setImmediate();
      assertArtifactReadActive(signal);
      if (index >= DEFAULT_ARTIFACT_MEMBER_COUNT)
        throw malformedArtifact(
          "gamemaker-data",
          `chunk count exceeds ${String(DEFAULT_ARTIFACT_MEMBER_COUNT)}`,
        );
      const chunkHdrBytes = await readArtifactFileBytes(
        this.format,
        handle,
        pos,
        Math.min(8, containerEnd - pos),
        initial.size,
        signal,
      );
      let chunk;
      try {
        chunk = readGamemakerChunkHeader(
          chunkHdrBytes,
          pos,
          index,
          containerEnd,
        );
      } catch (error) {
        if (error instanceof ParseFailureError)
          throw malformedArtifact("gamemaker-data", error.message);
        throw error;
      }
      if (index === 0 && chunk.id === "GEN8" && chunk.size >= 60) {
        const gen8Bytes = await readArtifactFileBytes(
          this.format,
          handle,
          chunk.dataOffset,
          60,
          initial.size,
          signal,
        );
        gen8Facts = readGamemakerGen8Facts(gen8Bytes);
      }
      const name = `${String(index).padStart(2, "0")}_${chunk.id}.bin`;
      entries.push(
        positionalRegionEntry(
          { path: name, offset: chunk.dataOffset, length: chunk.size },
          "gamemaker-data",
          {
            kind: "gamemaker-data-entry",
            index,
            chunk_id: chunk.id,
            declared_offset: chunk.dataOffset,
          },
        ),
      );
      pos = chunk.dataOffset + chunk.size;
      index++;
    }

    this.#header = {
      kind: "gamemaker-data",
      total_size: totalSize,
      chunk_count: entries.length,
      bytecode_version: gen8Facts?.bytecodeVersion ?? null,
      game_id: gen8Facts?.gameId ?? null,
      version_major: gen8Facts?.versionMajor ?? null,
      version_minor: gen8Facts?.versionMinor ?? null,
      version_release: gen8Facts?.versionRelease ?? null,
      version_build: gen8Facts?.versionBuild ?? null,
    };

    return {
      entries,
      coverage: { status: "complete", limitations: [] },
      formatMetadata: this.#header,
    };
  }
}

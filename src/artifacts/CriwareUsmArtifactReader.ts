import { setImmediate } from "node:timers/promises";
import { readArtifactFileBytes } from "./ArtifactFileRange.js";
import {
  assertArtifactReadActive,
  malformedArtifact,
} from "../resources/index.js";
import { ParseFailureError } from "../domain/parseFailure.js";
import { DEFAULT_ARTIFACT_MEMBER_COUNT } from "../domain/artifactReaderLimits.js";
import { MAX_CRIWARE_UTF_TABLE_BYTES } from "../domain/criwareUtf.js";
import {
  applyCriwareUsmHeaderUtf,
  CRIWARE_USM_CHUNK_HEADER_BYTES,
  hasCriwareUsmHeader,
  readCriwareUsmChunkHeader,
  type CriwareUsmStreamFacts,
} from "../domain/criwareUsm.js";
import type { CriwareUsmMetadata } from "../domain/formatMetadata/packageAndGameMetadata.js";
import type { StableRegularFileDescriptor } from "../filesystem/RegularFile.js";
import {
  PositionalArtifactReader,
  positionalRegionEntry,
  type PositionalArtifactEntries,
  type PositionalArtifactEntry,
} from "./PositionalArtifactReader.js";
import { splitArtifactReaderAdmission } from "./ArtifactReaderAdmission.js";

/** CriWare Sofdec2 USM (CRID) container reader exposing chunks and stream metadata. */
export class CriwareUsmArtifactReader extends PositionalArtifactReader<CriwareUsmMetadata> {
  override readonly format = "criware-usm" as const;
  #header: CriwareUsmMetadata | undefined;

  constructor(path: string, admitted?: StableRegularFileDescriptor) {
    const { source } = splitArtifactReaderAdmission(admitted);
    super(path, "CriWare Sofdec2 USM (CRID)", source);
  }

  override formatMetadata(): CriwareUsmMetadata | undefined {
    return this.#header === undefined ? undefined : { ...this.#header };
  }

  protected override async prepareEntries(
    signal?: AbortSignal,
  ): Promise<PositionalArtifactEntries<CriwareUsmMetadata>> {
    const { handle, initial } = await this.verifyCarrier(signal);
    const firstHdr = await readArtifactFileBytes(
      this.format,
      handle,
      0,
      Math.min(initial.size, CRIWARE_USM_CHUNK_HEADER_BYTES),
      initial.size,
      signal,
    );
    if (!hasCriwareUsmHeader(firstHdr))
      throw malformedArtifact(this.format, "expected CRID magic");

    const entries: PositionalArtifactEntry[] = [];
    const facts: CriwareUsmStreamFacts = {
      width: null,
      height: null,
      videoCodec: null,
      audioCodec: null,
      sampleRate: null,
      channels: null,
      cridFilename: null,
    };
    let hasVideo = false;
    let hasAudio = false;
    let hasAlpha = false;
    let pos = 0;
    let index = 0;
    let truncatedAtLimit = false;

    while (pos < initial.size) {
      if (index % 128 === 0) await setImmediate();
      assertArtifactReadActive(signal);
      if (index >= DEFAULT_ARTIFACT_MEMBER_COUNT) {
        truncatedAtLimit = true;
        break;
      }
      const hdrBytes =
        pos === 0
          ? firstHdr
          : await readArtifactFileBytes(
              this.format,
              handle,
              pos,
              Math.min(CRIWARE_USM_CHUNK_HEADER_BYTES, initial.size - pos),
              initial.size,
              signal,
            );
      let chunk;
      try {
        chunk = readCriwareUsmChunkHeader(hdrBytes, pos, initial.size);
      } catch (error) {
        if (error instanceof ParseFailureError)
          throw malformedArtifact(this.format, error.message);
        throw error;
      }
      if (chunk.id === "@SFV") hasVideo = true;
      else if (chunk.id === "@SFA") hasAudio = true;
      else if (chunk.id === "@ALP") hasAlpha = true;

      if (
        chunk.payloadType === "header" &&
        chunk.payloadSize >= 32 &&
        chunk.payloadSize <= MAX_CRIWARE_UTF_TABLE_BYTES
      ) {
        const utfBytes = await readArtifactFileBytes(
          this.format,
          handle,
          chunk.payloadOffset,
          chunk.payloadSize,
          initial.size,
          signal,
        );
        try {
          applyCriwareUsmHeaderUtf(utfBytes, chunk.id, facts);
        } catch (error) {
          if (!(error instanceof ParseFailureError)) throw error;
        }
      }

      const tag = chunk.id.replace(/^@/u, "");
      const ext = chunk.payloadType === "header" ? "utf" : "bin";
      const name = `${String(index).padStart(5, "0")}_${tag}_ch${String(chunk.channelNumber)}.${ext}`;
      entries.push(
        positionalRegionEntry(
          {
            path: name,
            offset: chunk.payloadOffset,
            length: chunk.payloadSize,
          },
          this.format,
          {
            kind: "criware-usm-entry",
            index,
            chunk_id: chunk.id,
            payload_type: chunk.payloadType,
            channel_number: chunk.channelNumber,
            declared_offset: chunk.payloadOffset,
          },
        ),
      );
      pos += 8 + chunk.chunkSize;
      index++;
    }

    this.#header = {
      kind: "criware-usm",
      crid_filename: facts.cridFilename,
      chunk_count: entries.length,
      width: facts.width,
      height: facts.height,
      video_codec: facts.videoCodec,
      audio_codec: facts.audioCodec,
      sample_rate: facts.sampleRate,
      channels: facts.channels,
      has_video: hasVideo,
      has_audio: hasAudio,
      has_alpha: hasAlpha,
    };

    return {
      entries,
      coverage: truncatedAtLimit
        ? {
            status: "unknown",
            limitations: [
              `USM chunk count reached ${String(DEFAULT_ARTIFACT_MEMBER_COUNT)} entries; remaining chunks were not traversed.`,
            ],
          }
        : { status: "complete", limitations: [] },
      formatMetadata: this.#header,
    };
  }
}

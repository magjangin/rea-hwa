import { readArtifactFileBytes } from "./ArtifactFileRange.js";
import { malformedArtifact } from "../resources/index.js";
import { ParseFailureError } from "../domain/parseFailure.js";
import { summarizeCriwareAcb } from "../domain/criwareAcb.js";
import {
  CRIWARE_UTF_HEADER_BYTES,
  MAX_CRIWARE_UTF_TABLE_BYTES,
  readCriwareUtfHeaderBounds,
} from "../domain/criwareUtf.js";
import type { CriwareAcbMetadata } from "../domain/formatMetadata/packageAndGameMetadata.js";
import type { StableRegularFileDescriptor } from "../filesystem/RegularFile.js";
import {
  PositionalArtifactReader,
  positionalRegionEntry,
  type PositionalArtifactEntries,
  type PositionalArtifactEntry,
} from "./PositionalArtifactReader.js";
import { splitArtifactReaderAdmission } from "./ArtifactReaderAdmission.js";

/** CriWare ACB (@UTF) reader exposing cue/waveform summary and embedded Memory AWB. */
export class CriwareAcbArtifactReader extends PositionalArtifactReader<CriwareAcbMetadata> {
  override readonly format = "criware-acb" as const;
  #header: CriwareAcbMetadata | undefined;

  constructor(path: string, admitted?: StableRegularFileDescriptor) {
    const { source } = splitArtifactReaderAdmission(admitted);
    super(path, "CriWare ACB (@UTF)", source);
  }

  override formatMetadata(): CriwareAcbMetadata | undefined {
    return this.#header === undefined ? undefined : { ...this.#header };
  }

  protected override async prepareEntries(
    signal?: AbortSignal,
  ): Promise<PositionalArtifactEntries<CriwareAcbMetadata>> {
    const { handle, initial } = await this.verifyCarrier(signal);
    const hdrBytes = await readArtifactFileBytes(
      this.format,
      handle,
      0,
      Math.min(initial.size, CRIWARE_UTF_HEADER_BYTES),
      initial.size,
      signal,
    );
    let bounds;
    try {
      bounds = readCriwareUtfHeaderBounds(hdrBytes, this.format);
    } catch (error) {
      if (error instanceof ParseFailureError)
        throw malformedArtifact(this.format, error.message);
      throw error;
    }
    if (bounds.dataStart > MAX_CRIWARE_UTF_TABLE_BYTES)
      throw malformedArtifact(
        this.format,
        `@UTF metadata size ${String(bounds.dataStart)} exceeds ${String(MAX_CRIWARE_UTF_TABLE_BYTES)} bytes`,
      );
    const readLength = Math.min(
      bounds.tableLength,
      initial.size,
      MAX_CRIWARE_UTF_TABLE_BYTES,
    );
    const tableBytes = await readArtifactFileBytes(
      this.format,
      handle,
      0,
      readLength,
      initial.size,
      signal,
    );

    let summary;
    try {
      summary = summarizeCriwareAcb(tableBytes, bounds.tableLength);
    } catch (error) {
      if (error instanceof ParseFailureError)
        throw malformedArtifact(this.format, error.message);
      throw error;
    }

    this.#header = {
      kind: "criware-acb",
      table_name: summary.tableName,
      asset_name: summary.assetName,
      acb_version: summary.acbVersion,
      cue_count: summary.cueCount,
      waveform_count: summary.waveformCount,
      encode_types: [...summary.encodeTypes],
      has_memory_awb: summary.memoryAwb !== null,
      has_stream_awb: summary.hasStreamAwb,
    };

    const entries: PositionalArtifactEntry[] = [];
    if (summary.memoryAwb !== null) {
      entries.push(
        positionalRegionEntry(
          {
            path: "memory.awb",
            offset: summary.memoryAwb.offset,
            length: summary.memoryAwb.length,
          },
          this.format,
          {
            kind: "criware-acb-entry",
            role: "memory-awb",
            declared_offset: summary.memoryAwb.offset,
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

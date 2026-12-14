import { readArtifactFileBytes } from "./ArtifactFileRange.js";
import { malformedArtifact } from "../resources/index.js";
import { ParseFailureError } from "../domain/parseFailure.js";
import {
  CRIWARE_AWB_HEADER_BYTES,
  parseCriwareAwbTable,
  readCriwareAwbHeader,
} from "../domain/criwareAwb.js";
import type { CriwareAwbMetadata } from "../domain/formatMetadata/packageAndGameMetadata.js";
import type { StableRegularFileDescriptor } from "../filesystem/RegularFile.js";
import {
  PositionalArtifactReader,
  type PositionalArtifactEntries,
  type PositionalArtifactEntry,
} from "./PositionalArtifactReader.js";
import { splitArtifactReaderAdmission } from "./ArtifactReaderAdmission.js";

/** CriWare AFS2 (.awb) container reader exposing aligned wave byte ranges. */
export class CriwareAwbArtifactReader extends PositionalArtifactReader<CriwareAwbMetadata> {
  override readonly format = "criware-awb" as const;
  #header: CriwareAwbMetadata | undefined;

  constructor(path: string, admitted?: StableRegularFileDescriptor) {
    const { source } = splitArtifactReaderAdmission(admitted);
    super(path, "CriWare AWB (AFS2)", source);
  }

  override formatMetadata(): CriwareAwbMetadata | undefined {
    return this.#header === undefined ? undefined : { ...this.#header };
  }

  protected override async prepareEntries(
    signal?: AbortSignal,
  ): Promise<PositionalArtifactEntries<CriwareAwbMetadata>> {
    const { handle, initial } = await this.verifyCarrier(signal);
    const headerBytes = await readArtifactFileBytes(
      this.format,
      handle,
      0,
      Math.min(initial.size, CRIWARE_AWB_HEADER_BYTES),
      initial.size,
      signal,
    );
    let header;
    try {
      header = readCriwareAwbHeader(headerBytes, initial.size);
    } catch (error) {
      if (error instanceof ParseFailureError)
        throw malformedArtifact("criware-awb", error.message);
      throw error;
    }

    const encrypted = header.subkey !== 0;
    this.#header = {
      kind: "criware-awb",
      version: header.version,
      offset_size: header.offsetSize,
      id_size: header.idSize,
      entry_count: header.entryCount,
      alignment: header.alignment,
      subkey: header.subkey,
      encrypted,
    };

    const tableBuffer = await readArtifactFileBytes(
      this.format,
      handle,
      0,
      header.tableBytes,
      initial.size,
      signal,
    );
    let parsedEntries;
    try {
      parsedEntries = parseCriwareAwbTable(tableBuffer, header, initial.size);
    } catch (error) {
      if (error instanceof ParseFailureError)
        throw malformedArtifact("criware-awb", error.message);
      throw error;
    }

    const entries: PositionalArtifactEntry[] = parsedEntries.map((entry) => {
      const name = `wave_${String(entry.index).padStart(4, "0")}_id_${String(entry.waveId)}.bin`;
      return {
        path: name,
        kind: "file",
        declaredSize: entry.size,
        compressedSize: null,
        executable: false,
        encrypted,
        byteOffset: entry.alignedOffset,
        declaredIntegrity: null,
        unpacked: false,
        limitations: encrypted
          ? [
              "CriWare AFS2 archive declares an HCA encryption subkey; entries are marked encrypted.",
            ]
          : [],
        adapterKey: `criware-awb:${String(entry.index)}:${String(entry.waveId)}`,
        formatMetadata: {
          kind: "criware-awb-entry",
          index: entry.index,
          wave_id: entry.waveId,
          declared_offset: entry.declaredOffset,
          aligned_offset: entry.alignedOffset,
        },
      };
    });

    return {
      entries,
      coverage: encrypted
        ? {
            status: "unknown",
            limitations: [
              "CriWare AFS2 archive declares an HCA encryption subkey; entries are listed as encrypted without decryption.",
            ],
          }
        : { status: "complete", limitations: [] },
      formatMetadata: this.#header,
    };
  }
}

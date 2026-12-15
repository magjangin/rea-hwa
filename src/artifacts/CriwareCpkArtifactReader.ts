import { readArtifactFileBytes } from "./ArtifactFileRange.js";
import { malformedArtifact } from "../resources/index.js";
import { ParseFailureError } from "../domain/parseFailure.js";
import {
  CRIWARE_CPK_HEADER_BYTES,
  CRIWARE_CPK_MAGIC,
  CRIWARE_TOC_MAGIC,
  parseCriwareCpkHeaderInfo,
  parseCriwareCpkTocEntries,
  readCriwareCpkContainerHeader,
} from "../domain/criwareCpk.js";
import {
  hasCriwareUtfHeader,
  MAX_CRIWARE_UTF_TABLE_BYTES,
} from "../domain/criwareUtf.js";
import type { CriwareCpkMetadata } from "../domain/formatMetadata/packageAndGameMetadata.js";
import type { StableRegularFileDescriptor } from "../filesystem/RegularFile.js";
import {
  PositionalArtifactReader,
  positionalRegionEntry,
  type PositionalArtifactEntries,
  type PositionalArtifactEntry,
} from "./PositionalArtifactReader.js";
import { splitArtifactReaderAdmission } from "./ArtifactReaderAdmission.js";

/** CriWare CPK container reader supporting unencrypted @UTF TOCs and uncompressed members. */
export class CriwareCpkArtifactReader extends PositionalArtifactReader<CriwareCpkMetadata> {
  override readonly format = "criware-cpk" as const;
  #header: CriwareCpkMetadata | undefined;

  constructor(path: string, admitted?: StableRegularFileDescriptor) {
    const { source } = splitArtifactReaderAdmission(admitted);
    super(path, "CriWare CPK", source);
  }

  override formatMetadata(): CriwareCpkMetadata | undefined {
    return this.#header === undefined ? undefined : { ...this.#header };
  }

  protected override async prepareEntries(
    signal?: AbortSignal,
  ): Promise<PositionalArtifactEntries<CriwareCpkMetadata>> {
    const { handle, initial } = await this.verifyCarrier(signal);
    const hdrBytes = await readArtifactFileBytes(
      this.format,
      handle,
      0,
      Math.min(initial.size, CRIWARE_CPK_HEADER_BYTES),
      initial.size,
      signal,
    );
    let cpkHdr;
    try {
      cpkHdr = readCriwareCpkContainerHeader(
        hdrBytes,
        initial.size,
        CRIWARE_CPK_MAGIC,
      );
    } catch (error) {
      if (error instanceof ParseFailureError)
        throw malformedArtifact(this.format, error.message);
      throw error;
    }

    if (cpkHdr.utfSize > MAX_CRIWARE_UTF_TABLE_BYTES)
      throw malformedArtifact(
        this.format,
        `CPK header @UTF size ${String(cpkHdr.utfSize)} exceeds ${String(MAX_CRIWARE_UTF_TABLE_BYTES)} bytes`,
      );

    const headerUtfBytes = await readArtifactFileBytes(
      this.format,
      handle,
      CRIWARE_CPK_HEADER_BYTES,
      cpkHdr.utfSize,
      initial.size,
      signal,
    );
    if (!hasCriwareUtfHeader(headerUtfBytes)) {
      this.#header = {
        kind: "criware-cpk",
        flags: cpkHdr.flags,
        toc_offset: null,
        content_offset: null,
        declared_file_count: null,
        directory_status: "encrypted",
      };
      return {
        entries: [],
        coverage: {
          status: "unknown",
          limitations: [
            "CPK header @UTF table is encrypted or masked; member identities and contents remain unknown.",
          ],
        },
        formatMetadata: this.#header,
      };
    }

    let info;
    try {
      info = parseCriwareCpkHeaderInfo(headerUtfBytes);
    } catch (error) {
      if (error instanceof ParseFailureError)
        throw malformedArtifact(this.format, error.message);
      throw error;
    }

    if (info === null || info.tocOffset === null) {
      this.#header = {
        kind: "criware-cpk",
        flags: cpkHdr.flags,
        toc_offset: null,
        content_offset: info?.contentOffset ?? null,
        declared_file_count: null,
        directory_status: "no-toc",
      };
      return {
        entries: [],
        coverage: {
          status: "unknown",
          limitations: [
            "CPK header has no TOC offset; members were not listed.",
          ],
        },
        formatMetadata: this.#header,
      };
    }

    const tocHdrBytes = await readArtifactFileBytes(
      this.format,
      handle,
      info.tocOffset,
      CRIWARE_CPK_HEADER_BYTES,
      initial.size,
      signal,
    );
    let tocHdr;
    try {
      tocHdr = readCriwareCpkContainerHeader(
        tocHdrBytes,
        initial.size,
        CRIWARE_TOC_MAGIC,
      );
    } catch (error) {
      if (error instanceof ParseFailureError)
        throw malformedArtifact(this.format, error.message);
      throw error;
    }
    if (tocHdr.utfSize > MAX_CRIWARE_UTF_TABLE_BYTES)
      throw malformedArtifact(
        this.format,
        `CPK TOC @UTF size ${String(tocHdr.utfSize)} exceeds ${String(MAX_CRIWARE_UTF_TABLE_BYTES)} bytes`,
      );
    const tocUtfBytes = await readArtifactFileBytes(
      this.format,
      handle,
      info.tocOffset + CRIWARE_CPK_HEADER_BYTES,
      tocHdr.utfSize,
      initial.size,
      signal,
    );
    if (!hasCriwareUtfHeader(tocUtfBytes)) {
      this.#header = {
        kind: "criware-cpk",
        flags: cpkHdr.flags,
        toc_offset: info.tocOffset,
        content_offset: info.contentOffset,
        declared_file_count: null,
        directory_status: "encrypted",
      };
      return {
        entries: [],
        coverage: {
          status: "unknown",
          limitations: [
            "CPK TOC @UTF table is encrypted or masked; member identities remain unknown.",
          ],
        },
        formatMetadata: this.#header,
      };
    }

    const baseOffset =
      info.contentOffset !== null &&
      info.contentOffset > 0 &&
      info.tocOffset > info.contentOffset
        ? info.contentOffset
        : info.tocOffset;
    let parsedEntries;
    try {
      parsedEntries = parseCriwareCpkTocEntries(
        tocUtfBytes,
        baseOffset,
        initial.size,
      );
    } catch (error) {
      if (error instanceof ParseFailureError)
        throw malformedArtifact(this.format, error.message);
      throw error;
    }

    this.#header = {
      kind: "criware-cpk",
      flags: cpkHdr.flags,
      toc_offset: info.tocOffset,
      content_offset: info.contentOffset,
      declared_file_count: parsedEntries.length,
      directory_status: "available",
    };

    const entries: PositionalArtifactEntry[] = [];
    let compressedSkipped = 0;
    for (const entry of parsedEntries) {
      if (entry.compressed) {
        compressedSkipped++;
        continue;
      }
      entries.push(
        positionalRegionEntry(
          { path: entry.path, offset: entry.offset, length: entry.size },
          this.format,
          {
            kind: "criware-cpk-entry",
            index: entry.index,
            source_path: entry.path,
            declared_offset: entry.offset,
            extract_size: entry.extractSize,
          },
        ),
      );
    }

    return {
      entries,
      coverage:
        compressedSkipped > 0
          ? {
              status: "unknown",
              limitations: [
                `Omitted ${String(compressedSkipped)} CRILAYLA-compressed CPK entries; compressed payloads are not decompressed.`,
              ],
            }
          : { status: "complete", limitations: [] },
      formatMetadata: this.#header,
    };
  }
}

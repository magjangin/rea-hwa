import { setImmediate } from "node:timers/promises";
import { readArtifactFileBytes } from "./ArtifactFileRange.js";
import {
  assertArtifactReadActive,
  malformedArtifact,
  truncatedArtifact,
} from "../resources/index.js";
import { ParseFailureError } from "../domain/parseFailure.js";
import {
  locateUnrealPakFooter,
  MAX_UNREAL_PAK_INDEX_BYTES,
  parseUnrealPakIndex,
  UNREAL_PAK_MAX_FOOTER_BYTES,
  UNREAL_PAK_MIN_FOOTER_BYTES,
} from "../domain/unrealPak.js";
import type { UnrealPakMetadata } from "../domain/formatMetadata/packageAndGameMetadata.js";
import type { StableRegularFileDescriptor } from "../filesystem/RegularFile.js";
import {
  PositionalArtifactReader,
  type PositionalArtifactEntries,
  type PositionalArtifactEntry,
} from "./PositionalArtifactReader.js";
import { splitArtifactReaderAdmission } from "./ArtifactReaderAdmission.js";

/** One descriptor, validated FPakInfo footer, and bounded positional member reads. */
export class UnrealPakArtifactReader extends PositionalArtifactReader<UnrealPakMetadata> {
  override readonly format = "unreal-pak" as const;
  #header: UnrealPakMetadata | undefined;

  constructor(
    path: string,
    admitted?: StableRegularFileDescriptor,
    private readonly expandedBytes?: number,
  ) {
    const { source } = splitArtifactReaderAdmission(admitted);
    super(path, "Unreal Engine Pak", source);
  }

  override formatMetadata(): UnrealPakMetadata | undefined {
    return this.#header === undefined ? undefined : { ...this.#header };
  }

  protected override async prepareEntries(
    signal?: AbortSignal,
  ): Promise<PositionalArtifactEntries<UnrealPakMetadata>> {
    const { handle, initial } = await this.verifyCarrier(signal);
    if (initial.size < UNREAL_PAK_MIN_FOOTER_BYTES)
      throw truncatedArtifact("unreal-pak", "FPakInfo footer is truncated", {
        offset: 0,
        field: "footer",
        availableBytes: initial.size,
        requiredBytes: UNREAL_PAK_MIN_FOOTER_BYTES,
      });
    const suffixLen = Math.min(initial.size, UNREAL_PAK_MAX_FOOTER_BYTES);
    const suffix = await readArtifactFileBytes(
      this.format,
      handle,
      initial.size - suffixLen,
      suffixLen,
      initial.size,
      signal,
    );
    const footer = locateUnrealPakFooter(suffix, initial.size);
    if (footer === undefined)
      throw malformedArtifact(
        "unreal-pak",
        "missing or invalid FPakInfo footer",
      );

    if (footer.encryptedIndex) {
      this.#header = {
        kind: "unreal-pak",
        format_version: footer.version,
        index_offset: footer.indexOffset,
        index_size: footer.indexSize,
        encrypted_index: true,
        mount_point: null,
        declared_file_count: null,
        compression_methods: [...footer.compressionMethods],
        directory_status: "encrypted",
      };
      return {
        entries: [],
        coverage: {
          status: "unknown",
          limitations: [
            "Unreal Pak index is encrypted; member identities and contents remain unknown.",
          ],
        },
        formatMetadata: this.#header,
      };
    }

    if (footer.version >= 10) {
      this.#header = {
        kind: "unreal-pak",
        format_version: footer.version,
        index_offset: footer.indexOffset,
        index_size: footer.indexSize,
        encrypted_index: false,
        mount_point: null,
        declared_file_count: null,
        compression_methods: [...footer.compressionMethods],
        directory_status: "unsupported-index-version",
      };
      return {
        entries: [],
        coverage: {
          status: "unknown",
          limitations: [
            "Unreal Pak v10+ encoded directory index is not parsed; footer metadata is reported.",
          ],
        },
        formatMetadata: this.#header,
      };
    }

    if (footer.indexSize > MAX_UNREAL_PAK_INDEX_BYTES)
      throw malformedArtifact(
        "unreal-pak",
        `index size ${String(footer.indexSize)} exceeds ${String(MAX_UNREAL_PAK_INDEX_BYTES)} bytes`,
        { offset: footer.indexOffset, field: "index_size" },
      );

    const indexBytes = await readArtifactFileBytes(
      this.format,
      handle,
      footer.indexOffset,
      footer.indexSize,
      initial.size,
      signal,
    );
    let parsed;
    try {
      parsed = parseUnrealPakIndex(indexBytes, footer);
    } catch (error) {
      if (error instanceof ParseFailureError)
        throw malformedArtifact("unreal-pak", error.message);
      throw error;
    }

    this.#header = {
      kind: "unreal-pak",
      format_version: footer.version,
      index_offset: footer.indexOffset,
      index_size: footer.indexSize,
      encrypted_index: false,
      mount_point: parsed.mountPoint,
      declared_file_count: parsed.declaredFileCount,
      compression_methods: [...footer.compressionMethods],
      directory_status: "available",
    };

    const entries: PositionalArtifactEntry[] = [];
    let compressedSkipped = 0;
    let encryptedCount = 0;
    for (let i = 0; i < parsed.entries.length; i++) {
      if (i % 256 === 0) await setImmediate();
      assertArtifactReadActive(signal);
      const entry = parsed.entries[i]!;
      if (entry.compressionMethod !== 0) {
        compressedSkipped++;
        continue;
      }
      if (entry.encrypted) encryptedCount++;
      entries.push({
        path: entry.path,
        kind: "file",
        declaredSize: entry.size,
        compressedSize: null,
        executable: false,
        encrypted: entry.encrypted,
        byteOffset: entry.payloadOffset,
        declaredIntegrity: null,
        unpacked: false,
        limitations: entry.encrypted
          ? ["Unreal Pak entry is marked encrypted."]
          : [],
        adapterKey: `unreal-pak:${String(entry.index)}:${entry.path}`,
        formatMetadata: {
          kind: "unreal-pak-entry",
          index: entry.index,
          source_path: entry.path,
          declared_offset: entry.payloadOffset,
          uncompressed_size: entry.uncompressedSize,
          compression_method: entry.compressionMethod,
          encrypted: entry.encrypted,
        },
      });
    }

    const limitations: string[] = [];
    if (compressedSkipped > 0)
      limitations.push(
        `Omitted ${String(compressedSkipped)} compressed Unreal Pak entries; compressed payloads are not decoded.`,
      );
    if (encryptedCount > 0)
      limitations.push(
        `${String(encryptedCount)} Unreal Pak entries are marked encrypted and cannot be extracted.`,
      );

    void this.expandedBytes;
    return {
      entries,
      coverage:
        compressedSkipped > 0 || encryptedCount > 0
          ? { status: "unknown", limitations }
          : { status: "complete", limitations: [] },
      formatMetadata: this.#header,
    };
  }
}

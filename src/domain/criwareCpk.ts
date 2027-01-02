import { BinaryReader, bufferView, readUint32At } from "./binaryContainer.js";
import { malformedInput, truncatedInput } from "./parseFailure.js";
import { hasCriwareUtfHeader, parseCriwareUtfTable } from "./criwareUtf.js";

/** CriWare CPK magic (`"CPK "`). */
export const CRIWARE_CPK_MAGIC = 0x43504b20;
/** CriWare TOC magic (`"TOC "`). */
export const CRIWARE_TOC_MAGIC = 0x544f4320;
export const CRIWARE_CPK_HEADER_BYTES = 16;

export const hasCriwareCpkHeader = (bytes: Uint8Array): boolean =>
  bytes.length >= 4 && readUint32At(bytes, 0, false) === CRIWARE_CPK_MAGIC;

export interface CriwareCpkContainerHeader {
  readonly flags: number;
  readonly utfSize: number;
}

export const readCriwareCpkContainerHeader = (
  bytes: Uint8Array,
  fileSize: number,
  expectedMagic = CRIWARE_CPK_MAGIC,
): CriwareCpkContainerHeader => {
  if (bytes.length < CRIWARE_CPK_HEADER_BYTES)
    throw truncatedInput("criware-cpk", "CPK/TOC header is truncated", {
      offset: 0,
      field: "header",
      extent: {
        availableBytes: bytes.length,
        requiredBytes: CRIWARE_CPK_HEADER_BYTES,
      },
    });
  if (readUint32At(bytes, 0, false) !== expectedMagic)
    throw malformedInput("criware-cpk", "unexpected CPK/TOC magic", {
      offset: 0,
      field: "magic",
    });
  const reader = new BinaryReader(bufferView(bytes), true, "criware-cpk");
  const flags = reader.u32(4);
  const utfSizeBig = reader.word(8, 64);
  if (utfSizeBig > BigInt(fileSize))
    throw truncatedInput("criware-cpk", "@UTF size exceeds file", {
      offset: 8,
      field: "utf_size",
      extent: {
        availableBytes: fileSize,
        requiredBytes: Number(utfSizeBig),
      },
    });
  return { flags, utfSize: Number(utfSizeBig) };
};

export interface CriwareCpkEntry {
  readonly index: number;
  readonly path: string;
  readonly offset: number;
  readonly size: number;
  readonly extractSize: number;
  readonly compressed: boolean;
}

export interface CriwareCpkTocSummary {
  readonly tocOffset: number | null;
  readonly tocSize: number | null;
  readonly contentOffset: number | null;
}

const toSafeNumber = (val: unknown): number | null => {
  if (typeof val === "number") return val;
  if (typeof val === "bigint")
    return val <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(val) : null;
  return null;
};

export const parseCriwareCpkHeaderInfo = (
  utfBytes: Uint8Array,
): CriwareCpkTocSummary | null => {
  if (!hasCriwareUtfHeader(utfBytes)) return null;
  const table = parseCriwareUtfTable(utfBytes, "criware-cpk");
  const row = table.rows[0];
  if (row === undefined) return null;
  return {
    tocOffset: toSafeNumber(row.TocOffset),
    tocSize: toSafeNumber(row.TocSize),
    contentOffset: toSafeNumber(row.ContentOffset),
  };
};

export const parseCriwareCpkTocEntries = (
  tocUtfBytes: Uint8Array,
  baseOffset: number,
  fileSize: number,
): readonly CriwareCpkEntry[] => {
  const table = parseCriwareUtfTable(tocUtfBytes, "criware-cpk");
  const entries: CriwareCpkEntry[] = [];
  for (let i = 0; i < table.rows.length; i++) {
    const row = table.rows[i]!;
    const dir = typeof row.DirName === "string" ? row.DirName : "";
    const file =
      typeof row.FileName === "string" ? row.FileName : `entry_${String(i)}`;
    const path = dir.length > 0 ? `${dir}/${file}` : file;
    const size = toSafeNumber(row.FileSize) ?? 0;
    const extractSize = toSafeNumber(row.ExtractSize) ?? size;
    const relOffset = toSafeNumber(row.FileOffset) ?? 0;
    const absOffset = baseOffset + relOffset;
    if (
      size < 0 ||
      extractSize < 0 ||
      relOffset < 0 ||
      absOffset < 0 ||
      absOffset + size > fileSize
    )
      throw malformedInput(
        "criware-cpk",
        `entry ${path} range exceeds CPK file`,
        { offset: absOffset, field: "FileOffset" },
      );
    entries.push({
      index: i,
      path,
      offset: absOffset,
      size,
      extractSize,
      compressed: size < extractSize,
    });
  }
  return entries;
};

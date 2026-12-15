import {
  hasCriwareUtfHeader,
  parseCriwareUtfTable,
  type CriwareUtfBlobRef,
  type CriwareUtfTable,
} from "./criwareUtf.js";

export const hasCriwareAcbHeader = (bytes: Uint8Array): boolean =>
  hasCriwareUtfHeader(bytes);

export interface CriwareAcbSummary {
  readonly tableName: string;
  readonly assetName: string | null;
  readonly acbVersion: number | null;
  readonly cueCount: number;
  readonly waveformCount: number;
  readonly encodeTypes: readonly number[];
  readonly memoryAwb: CriwareUtfBlobRef | null;
  readonly hasStreamAwb: boolean;
}

const isBlobRef = (value: unknown): value is CriwareUtfBlobRef =>
  typeof value === "object" &&
  value !== null &&
  "offset" in value &&
  "length" in value;

const parseSubtable = (
  bytes: Uint8Array,
  ref: unknown,
): CriwareUtfTable | undefined => {
  if (!isBlobRef(ref) || ref.length < 32) return undefined;
  if (ref.offset + ref.length > bytes.length) return undefined;
  const slice = bytes.subarray(ref.offset, ref.offset + ref.length);
  if (!hasCriwareUtfHeader(slice)) return undefined;
  return parseCriwareUtfTable(slice, "criware-acb");
};

/** Summarize an ACB `@UTF` root table, its cue/waveform counts, and embedded AWB range. */
export const summarizeCriwareAcb = (
  bytes: Uint8Array,
  totalTableBytes = bytes.length,
): CriwareAcbSummary => {
  const root = parseCriwareUtfTable(bytes, "criware-acb", {
    allowTruncatedData: totalTableBytes > bytes.length,
  });
  const row = root.rows[0] ?? {};
  const assetName = typeof row.Name === "string" ? row.Name : null;
  const acbVersion = typeof row.Version === "number" ? row.Version : null;

  const cueTable = parseSubtable(bytes, row.CueTable);
  const waveformTable = parseSubtable(bytes, row.WaveformTable);
  const encodeTypes = new Set<number>();
  if (waveformTable !== undefined) {
    for (const wf of waveformTable.rows) {
      if (typeof wf.EncodeType === "number") encodeTypes.add(wf.EncodeType);
    }
  }

  const awbRef =
    isBlobRef(row.AwbFile) &&
    row.AwbFile.length > 0 &&
    row.AwbFile.offset + row.AwbFile.length <= totalTableBytes
      ? row.AwbFile
      : null;
  const streamAwbRef =
    (isBlobRef(row.StreamAwbTocWorkOld) &&
      row.StreamAwbTocWorkOld.length > 0) ||
    (isBlobRef(row.StreamAwbHash) && row.StreamAwbHash.length > 0);

  return {
    tableName: root.tableName,
    assetName,
    acbVersion,
    cueCount: cueTable?.rows.length ?? 0,
    waveformCount: waveformTable?.rows.length ?? 0,
    encodeTypes: [...encodeTypes].sort((a, b) => a - b),
    memoryAwb: awbRef,
    hasStreamAwb: streamAwbRef,
  };
};

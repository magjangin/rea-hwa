import { BinaryReader, bufferView, readUint32At } from "./binaryContainer.js";
import { malformedInput, truncatedInput } from "./parseFailure.js";
import { decodeStrictUtf8 } from "./strictUtf8.js";
import { DEFAULT_ARTIFACT_MEMBER_COUNT } from "./artifactReaderLimits.js";

/** CriWare @UTF table magic (`"@UTF"`). */
export const CRIWARE_UTF_MAGIC = 0x40555446;
export const CRIWARE_UTF_HEADER_BYTES = 32;
export const MAX_CRIWARE_UTF_TABLE_BYTES = 32 * 1024 * 1024;

export const hasCriwareUtfHeader = (bytes: Uint8Array): boolean =>
  bytes.length >= 4 && readUint32At(bytes, 0, false) === CRIWARE_UTF_MAGIC;

export interface CriwareUtfBlobRef {
  readonly offset: number;
  readonly length: number;
}

export type CriwareUtfValue =
  | number
  | bigint
  | string
  | CriwareUtfBlobRef
  | null;

export interface CriwareUtfTable {
  readonly tableName: string;
  readonly dataOffset: number;
  readonly columns: readonly string[];
  readonly rows: readonly Readonly<Record<string, CriwareUtfValue>>[];
}

// Column types 0x8 and 0x9 are big-endian IEEE-754 float and double (FFmpeg
// aaxdec `COLUMN_TYPE_FLOAT`/`COLUMN_TYPE_DOUBLE`); returning their raw bits
// as integers misreported every fractional ACB/USM value.
const UTF_TYPE_MASK = 0x0f;
const UTF_STORAGE_MASK = 0xf0;
const UTF_STORAGE_ZERO = 0x00;
const UTF_STORAGE_CONST = 0x20;
const UTF_STORAGE_ROW = 0x40;
const UTF_STORAGE_NAME = 0x10;

const readCStringAt = (
  bytes: Uint8Array,
  stringsStart: number,
  offset: number,
  format: string,
): string => {
  const start = stringsStart + offset;
  if (start < stringsStart || start >= bytes.length)
    throw truncatedInput(format, "string offset exceeds @UTF table", {
      offset: start,
      field: "strings",
      extent: { availableBytes: bytes.length, requiredBytes: start + 1 },
    });
  let end = start;
  while (end < bytes.length && bytes[end] !== 0) end++;
  return decodeStrictUtf8(bytes.subarray(start, end), "preserve");
};

const readUtfField = (
  reader: BinaryReader,
  bytes: Uint8Array,
  pos: { value: number },
  type: number,
  stringsStart: number,
  dataStart: number,
  format: string,
): CriwareUtfValue => {
  const sizes: Record<number, number> = {
    0: 1,
    1: 1,
    2: 2,
    3: 2,
    4: 4,
    5: 4,
    6: 8,
    7: 8,
    8: 4,
    9: 8,
    10: 4,
    11: 8,
  };
  const need = sizes[type];
  if (need === undefined)
    throw malformedInput(format, `unknown @UTF column type ${String(type)}`, {
      offset: pos.value,
      field: "column_type",
    });
  if (pos.value + need > bytes.length)
    throw truncatedInput(format, "@UTF column value is truncated", {
      offset: pos.value,
      field: "column_value",
      extent: { availableBytes: bytes.length - pos.value, requiredBytes: need },
    });
  const at = pos.value;
  pos.value += need;
  switch (type) {
    case 0:
      return bytes[at]!;
    case 1:
      return reader.i8(at);
    case 2:
      return reader.u16(at);
    case 3:
      return reader.i16(at);
    case 4:
      return reader.u32(at);
    case 5:
      return reader.i32(at);
    case 6:
      return reader.word(at, 64);
    case 7:
      return reader.i64(at);
    case 8:
      return reader.f32(at);
    case 9:
      return reader.f64(at);
    case 10: {
      const strOff = reader.u32(at);
      return readCStringAt(bytes, stringsStart, strOff, format);
    }
    case 11: {
      const blobOff = reader.u32(at);
      const blobLen = reader.u32(at + 4);
      return { offset: dataStart + blobOff, length: blobLen };
    }
    default:
      return null;
  }
};

export interface CriwareUtfHeaderBounds {
  readonly tableLength: number;
  readonly dataStart: number;
}

/** Parse the 32-byte @UTF header to obtain total table length and data section start. */
export const readCriwareUtfHeaderBounds = (
  bytes: Uint8Array,
  format = "criware-utf",
): CriwareUtfHeaderBounds => {
  if (bytes.length < CRIWARE_UTF_HEADER_BYTES)
    throw truncatedInput(format, "@UTF header is truncated", {
      offset: 0,
      field: "header",
      extent: {
        availableBytes: bytes.length,
        requiredBytes: CRIWARE_UTF_HEADER_BYTES,
      },
    });
  if (!hasCriwareUtfHeader(bytes))
    throw malformedInput(format, "expected @UTF", {
      offset: 0,
      field: "magic",
    });
  const reader = new BinaryReader(bufferView(bytes), false, format);
  return {
    tableLength: 8 + reader.u32(4),
    dataStart: 8 + reader.u32(16),
  };
};

/**
 * Parse a CriWare `@UTF` table buffer (big-endian).
 * Blob values (`type === 11`) return byte offsets relative to the start of `bytes`.
 */
export const parseCriwareUtfTable = (
  bytes: Uint8Array,
  format = "criware-utf",
  options?: { readonly allowTruncatedData?: boolean },
): CriwareUtfTable => {
  if (bytes.length < CRIWARE_UTF_HEADER_BYTES)
    throw truncatedInput(format, "@UTF header is truncated", {
      offset: 0,
      field: "header",
      extent: {
        availableBytes: bytes.length,
        requiredBytes: CRIWARE_UTF_HEADER_BYTES,
      },
    });
  if (!hasCriwareUtfHeader(bytes))
    throw malformedInput(format, "expected @UTF", {
      offset: 0,
      field: "magic",
    });
  const reader = new BinaryReader(bufferView(bytes), false, format);
  const tableSize = reader.u32(4);
  const dataStart = 8 + reader.u32(16);
  if (options?.allowTruncatedData !== true && 8 + tableSize > bytes.length)
    throw truncatedInput(format, "@UTF table is truncated", {
      offset: 4,
      field: "table_size",
      extent: { availableBytes: bytes.length, requiredBytes: 8 + tableSize },
    });
  if (dataStart > bytes.length)
    throw truncatedInput(
      format,
      "@UTF metadata before data section is truncated",
      {
        offset: 16,
        field: "data_offset",
        extent: { availableBytes: bytes.length, requiredBytes: dataStart },
      },
    );
  const rowsStart = 8 + reader.u16(10);
  const stringsStart = 8 + reader.u32(12);
  const tableNameOffset = reader.u32(20);
  const numColumns = reader.u16(24);
  const rowWidth = reader.u16(26);
  const numRows = reader.u32(28);

  if (numColumns > DEFAULT_ARTIFACT_MEMBER_COUNT)
    throw malformedInput(format, "@UTF column count exceeds limit", {
      offset: 24,
      field: "num_columns",
    });
  if (numRows > DEFAULT_ARTIFACT_MEMBER_COUNT)
    throw malformedInput(format, "@UTF row count exceeds limit", {
      offset: 28,
      field: "num_rows",
    });

  const tableName = readCStringAt(bytes, stringsStart, tableNameOffset, format);
  const pos = { value: CRIWARE_UTF_HEADER_BYTES };
  const colDefs: {
    readonly name: string;
    readonly type: number;
    readonly storage: number;
    readonly constValue: CriwareUtfValue;
  }[] = [];

  for (let c = 0; c < numColumns; c++) {
    if (pos.value + 1 > bytes.length)
      throw truncatedInput(format, "@UTF column flags truncated", {
        offset: pos.value,
        field: "column_flags",
        extent: { availableBytes: bytes.length - pos.value, requiredBytes: 1 },
      });
    const flags = bytes[pos.value++]!;
    const type = flags & UTF_TYPE_MASK;
    const storage = flags & UTF_STORAGE_MASK;
    let name = `col_${String(c)}`;
    if ((storage & UTF_STORAGE_NAME) !== 0) {
      if (pos.value + 4 > bytes.length)
        throw truncatedInput(format, "@UTF column name offset truncated", {
          offset: pos.value,
          field: "column_name",
          extent: {
            availableBytes: bytes.length - pos.value,
            requiredBytes: 4,
          },
        });
      const nameOff = reader.u32(pos.value);
      pos.value += 4;
      name = readCStringAt(bytes, stringsStart, nameOff, format);
    }
    let constValue: CriwareUtfValue = null;
    if ((storage & UTF_STORAGE_CONST) !== 0) {
      constValue = readUtfField(
        reader,
        bytes,
        pos,
        type,
        stringsStart,
        dataStart,
        format,
      );
    } else if ((storage & ~UTF_STORAGE_NAME) === UTF_STORAGE_ZERO) {
      constValue = null;
    }
    colDefs.push({ name, type, storage, constValue });
  }

  const rows: Record<string, CriwareUtfValue>[] = [];
  for (let r = 0; r < numRows; r++) {
    const rowPos = { value: rowsStart + r * rowWidth };
    if (rowPos.value + rowWidth > bytes.length)
      throw truncatedInput(format, "@UTF row data truncated", {
        offset: rowPos.value,
        field: "row",
        extent: {
          availableBytes: bytes.length - rowPos.value,
          requiredBytes: rowWidth,
        },
      });
    const row: Record<string, CriwareUtfValue> = {};
    for (const col of colDefs) {
      if ((col.storage & UTF_STORAGE_ROW) !== 0) {
        row[col.name] = readUtfField(
          reader,
          bytes,
          rowPos,
          col.type,
          stringsStart,
          dataStart,
          format,
        );
      } else {
        row[col.name] = col.constValue;
      }
    }
    rows.push(row);
  }

  return {
    tableName,
    dataOffset: dataStart,
    columns: colDefs.map((c) => c.name),
    rows,
  };
};

import { describe, expect, it } from "vitest";

import { parseCriwareUtfTable } from "./criwareUtf.js";

// Builds a minimal big-endian @UTF table: one constant column and one per-row
// column for the given type, with `rows` per-row values.
const utfTable = (
  type: number,
  constValue: Buffer,
  rowValues: readonly Buffer[],
): Uint8Array => {
  const strings = Buffer.from("T\0c\0r\0", "latin1");
  const columns = Buffer.concat([
    Buffer.from([0x30 | type]),
    Buffer.from([0, 0, 0, 2]),
    constValue,
    Buffer.from([0x50 | type]),
    Buffer.from([0, 0, 0, 4]),
  ]);
  const rowWidth = rowValues[0]?.length ?? 0;
  const rows = Buffer.concat(rowValues);
  const rowsOffset = 32 + columns.length - 8;
  const stringsOffset = rowsOffset + rows.length;
  const dataOffset = stringsOffset + strings.length;
  const header = Buffer.alloc(32);
  header.write("@UTF", 0, "latin1");
  header.writeUInt32BE(dataOffset, 4);
  header.writeUInt16BE(1, 8);
  header.writeUInt16BE(rowsOffset, 10);
  header.writeUInt32BE(stringsOffset, 12);
  header.writeUInt32BE(dataOffset, 16);
  header.writeUInt32BE(0, 20);
  header.writeUInt16BE(2, 24);
  header.writeUInt16BE(rowWidth, 26);
  header.writeUInt32BE(rowValues.length, 28);
  return new Uint8Array(Buffer.concat([header, columns, rows, strings]));
};

const f32 = (value: number): Buffer => {
  const bytes = Buffer.alloc(4);
  bytes.writeFloatBE(value);
  return bytes;
};

const f64 = (value: number): Buffer => {
  const bytes = Buffer.alloc(8);
  bytes.writeDoubleBE(value);
  return bytes;
};

describe("parseCriwareUtfTable", () => {
  it("reads float columns as IEEE-754 single precision", () => {
    const table = parseCriwareUtfTable(
      utfTable(0x8, f32(1.5), [f32(0.25), f32(-3.75)]),
    );

    expect(table.tableName).toBe("T");
    expect(table.columns).toStrictEqual(["c", "r"]);
    expect(table.rows).toStrictEqual([
      { c: 1.5, r: 0.25 },
      { c: 1.5, r: -3.75 },
    ]);
  });

  it("reads double columns as IEEE-754 double precision", () => {
    const table = parseCriwareUtfTable(
      utfTable(0x9, f64(0.1), [f64(123.456)]),
    );

    expect(table.rows).toStrictEqual([{ c: 0.1, r: 123.456 }]);
  });

  it("keeps integer columns unchanged", () => {
    const u32 = (value: number): Buffer => {
      const bytes = Buffer.alloc(4);
      bytes.writeUInt32BE(value);
      return bytes;
    };
    const table = parseCriwareUtfTable(utfTable(0x4, u32(7), [u32(42)]));

    expect(table.rows).toStrictEqual([{ c: 7, r: 42 }]);
  });
});

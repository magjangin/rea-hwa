import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { collectEntriesWithCoverage } from "../../tests/fixtures/artifactEntries.js";
import { ArtifactResourceScope } from "../resources/index.js";
import { extractArtifact } from "./extraction/ArtifactExtraction.js";
import { GamemakerDataArtifactReader } from "./GamemakerDataArtifactReader.js";

const dirs: string[] = [];
const makeTempFile = (name: string, data: Uint8Array): string => {
  const dir = mkdtempSync(join(tmpdir(), "gm-test-"));
  dirs.push(dir);
  const file = join(dir, name);
  writeFileSync(file, data);
  return file;
};

afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

const buildGamemakerData = (
  chunks: readonly { readonly id: string; readonly data: Buffer }[],
): Buffer => {
  const chunkBufs = chunks.map((c) => {
    const hdr = Buffer.alloc(8);
    hdr.write(c.id, 0, "ascii");
    hdr.writeUInt32LE(c.data.length, 4);
    return Buffer.concat([hdr, c.data]);
  });
  const body = Buffer.concat(chunkBufs);
  const formHdr = Buffer.alloc(8);
  formHdr.write("FORM", 0, "ascii");
  formHdr.writeUInt32LE(body.length, 4);
  return Buffer.concat([formHdr, body]);
};

describe("GamemakerDataArtifactReader", () => {
  it("inventories and extracts FORM/GEN8 chunks", async () => {
    const gen8 = Buffer.alloc(60);
    gen8[1] = 17;
    gen8.writeUInt32LE(42, 20);
    gen8.writeUInt32LE(2, 44);
    gen8.writeUInt32LE(3, 48);
    const code = Buffer.from("GML_BYTECODE_SAMPLE");
    const gmPath = makeTempFile(
      "data.win",
      buildGamemakerData([
        { id: "GEN8", data: gen8 },
        { id: "CODE", data: code },
      ]),
    );

    const { entries, coverage } = await collectEntriesWithCoverage(
      new GamemakerDataArtifactReader(gmPath),
    );
    expect(coverage[0]?.status).toBe("complete");
    expect(entries.map((e) => e.path)).toEqual(["00_GEN8.bin", "01_CODE.bin"]);

    const outDir = join(mkdtempSync(join(tmpdir(), "gm-out-")), "extracted");
    dirs.push(outDir);
    const resourceScope = new ArtifactResourceScope();
    try {
      const extracted = await extractArtifact({
        inputPath: gmPath,
        inputFormat: "gamemaker-data",
        outputRoot: outDir,
        environment: {},
        integrityPolicy: "fail",
        resourceScope,
      });
      expect(extracted.artifacts.map((a) => a.relative_path)).toEqual([
        "00_GEN8.bin",
        "01_CODE.bin",
      ]);
      const actual = readFileSync(join(outDir, "01_CODE.bin"));
      expect(Buffer.compare(actual, code)).toBe(0);
    } finally {
      await resourceScope.close();
    }
  });
});

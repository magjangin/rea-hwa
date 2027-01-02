import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { collectEntriesWithCoverage } from "../../tests/fixtures/artifactEntries.js";
import { ArtifactResourceScope } from "../resources/index.js";
import { extractArtifact } from "./extraction/ArtifactExtraction.js";
import { UnrealPakArtifactReader } from "./UnrealPakArtifactReader.js";

const dirs: string[] = [];
const makeTempFile = (name: string, data: Uint8Array): string => {
  const dir = mkdtempSync(join(tmpdir(), "unreal-pak-test-"));
  dirs.push(dir);
  const file = join(dir, name);
  writeFileSync(file, data);
  return file;
};

afterEach(() => {
  while (dirs.length > 0) rmSync(dirs.pop()!, { recursive: true, force: true });
});

const fstring = (text: string): Buffer => {
  const raw = Buffer.from(`${text}\0`, "utf8");
  const hdr = Buffer.alloc(4);
  hdr.writeInt32LE(raw.length, 0);
  return Buffer.concat([hdr, raw]);
};

const buildUnrealPak = (options: {
  readonly version: number;
  readonly encryptedIndex?: boolean;
  readonly entries?: readonly {
    readonly path: string;
    readonly data: Buffer;
    readonly compressionMethod?: number;
    readonly encrypted?: boolean;
  }[];
}): Buffer => {
  const { version, encryptedIndex = false, entries = [] } = options;
  const parts: Buffer[] = [];
  const indexEntries: Buffer[] = [];
  let cursor = 0;

  for (const entry of entries) {
    const compressionMethod = entry.compressionMethod ?? 0;
    const fixed = Buffer.alloc(48);
    fixed.writeBigUInt64LE(BigInt(cursor), 0);
    fixed.writeBigUInt64LE(BigInt(entry.data.length), 8);
    fixed.writeBigUInt64LE(BigInt(entry.data.length), 16);
    fixed.writeUInt32LE(compressionMethod, 24);
    const blockBytes =
      version >= 3 && compressionMethod !== 0
        ? Buffer.alloc(4)
        : Buffer.alloc(0);
    const flags = Buffer.alloc(version >= 4 ? 5 : 0);
    if (version >= 4 && entry.encrypted) flags[0] = 1;
    const entryHeader = Buffer.concat([fixed, blockBytes, flags]);
    parts.push(entryHeader, entry.data);
    cursor += entryHeader.length + entry.data.length;

    indexEntries.push(Buffer.concat([fstring(entry.path), entryHeader]));
  }

  const indexOffset = cursor;
  const countBuf = Buffer.alloc(4);
  countBuf.writeUInt32LE(entries.length, 0);
  const indexBuf = Buffer.concat([
    fstring("../../../Game/"),
    countBuf,
    ...indexEntries,
  ]);
  parts.push(indexBuf);

  const encPrefix =
    version >= 4
      ? Buffer.concat([Buffer.alloc(16), Buffer.from([encryptedIndex ? 1 : 0])])
      : Buffer.alloc(0);
  const common = Buffer.alloc(44);
  common.writeUInt32LE(0x5a6f12e1, 0);
  common.writeUInt32LE(version, 4);
  common.writeBigUInt64LE(BigInt(indexOffset), 8);
  common.writeBigUInt64LE(BigInt(indexBuf.length), 16);
  const compSlots = version >= 8 ? Buffer.alloc(160) : Buffer.alloc(0);
  parts.push(encPrefix, common, compSlots);
  return Buffer.concat(parts);
};

describe("UnrealPakArtifactReader", () => {
  it("inventories and extracts uncompressed v7 entries", async () => {
    const payload = Buffer.from("HelloUnrealPak!");
    const pakPath = makeTempFile(
      "test.pak",
      buildUnrealPak({
        version: 7,
        entries: [{ path: "Content/test.txt", data: payload }],
      }),
    );

    const { entries, coverage } = await collectEntriesWithCoverage(
      new UnrealPakArtifactReader(pakPath),
    );
    expect(coverage[0]?.status).toBe("complete");
    expect(entries.map((e) => e.path)).toEqual(["Content/test.txt"]);

    const outDir = join(
      mkdtempSync(join(tmpdir(), "unreal-pak-out-")),
      "extracted",
    );
    dirs.push(outDir);
    const resourceScope = new ArtifactResourceScope();
    try {
      const extracted = await extractArtifact({
        inputPath: pakPath,
        inputFormat: "unreal-pak",
        outputRoot: outDir,
        environment: {},
        integrityPolicy: "fail",
        resourceScope,
      });
      expect(extracted.artifacts.map((a) => a.relative_path)).toEqual([
        "Content/test.txt",
      ]);
      const actual = readFileSync(join(outDir, "Content/test.txt"));
      expect(Buffer.compare(actual, payload)).toBe(0);
    } finally {
      await resourceScope.close();
    }
  });

  it("reports unknown coverage for encrypted indexes", async () => {
    const pakPath = makeTempFile(
      "enc.pak",
      buildUnrealPak({ version: 7, encryptedIndex: true }),
    );
    const { entries, coverage } = await collectEntriesWithCoverage(
      new UnrealPakArtifactReader(pakPath),
    );
    expect(coverage[0]?.status).toBe("unknown");
    expect(entries).toEqual([]);
  });

  it("detects encrypted index flag in v9 footers", async () => {
    const base = buildUnrealPak({ version: 9, encryptedIndex: true });
    const frozenByte = Buffer.from([0]);
    const head = base.subarray(0, base.length - 160);
    const slots = base.subarray(base.length - 160);
    const pakPath = makeTempFile(
      "enc-v9.pak",
      Buffer.concat([head, frozenByte, slots]),
    );
    const { entries, coverage } = await collectEntriesWithCoverage(
      new UnrealPakArtifactReader(pakPath),
    );
    expect(coverage[0]?.status).toBe("unknown");
    expect(entries).toEqual([]);
  });

  it("reports unknown coverage for v10+ encoded directory indexes", async () => {
    const pakPath = makeTempFile("v11.pak", buildUnrealPak({ version: 11 }));
    const { coverage } = await collectEntriesWithCoverage(
      new UnrealPakArtifactReader(pakPath),
    );
    expect(coverage[0]?.status).toBe("unknown");
  });

  it("reports partial coverage when compressed entries are omitted", async () => {
    const pakPath = makeTempFile(
      "mixed.pak",
      buildUnrealPak({
        version: 7,
        entries: [
          { path: "a.txt", data: Buffer.from("plain") },
          { path: "b.bin", data: Buffer.from("comp"), compressionMethod: 1 },
        ],
      }),
    );
    const { entries, coverage } = await collectEntriesWithCoverage(
      new UnrealPakArtifactReader(pakPath),
    );
    expect(coverage[0]?.status).toBe("unknown");
    expect(entries.map((e) => e.path)).toEqual(["a.txt"]);
  });
});

import { describe, expect, it } from "vitest";

import { parseConfig } from "../config/parseConfig.js";
import { ghidraHeadlessArguments } from "./GhidraLauncher.js";
import {
  GHIDRA_SESSION_CAPABILITIES,
  parseGhidraSessionInfo,
} from "./GhidraSessionValues.js";
import { ghidraHealthLimitations } from "./GhidraProviderCapabilities.js";
import { GHIDRA_BRIDGE_SOURCES } from "./GhidraBridgeSources.js";

const INSTALL = "/opt/ghidra_12.1.4_PUBLIC";
const SEED_FILE =
  process.platform === "win32" ? "C:\\seeds\\il2cpp.tsv" : "/tmp/il2cpp.tsv";

describe("REA_GHIDRA_ANALYSIS_MODE (seed-only)", () => {
  it("treats unset and default as normal auto-analysis", () => {
    for (const setting of [undefined, "default", " DEFAULT "]) {
      const config = parseConfig({
        GHIDRA_INSTALL_DIR: INSTALL,
        ...(setting === undefined ? {} : { REA_GHIDRA_ANALYSIS_MODE: setting }),
      });
      expect(config.ok).toBe(true);
      if (config.ok) expect(config.value.ghidraAnalysisMode).toBeUndefined();
    }
  });

  it("admits seed-only when paired with REA_GHIDRA_SEED_FILE", () => {
    const config = parseConfig({
      GHIDRA_INSTALL_DIR: INSTALL,
      REA_GHIDRA_ANALYSIS_MODE: "seed-only",
      REA_GHIDRA_SEED_FILE: SEED_FILE,
    });
    expect(config.ok).toBe(true);
    if (config.ok) {
      expect(config.value.ghidraAnalysisMode).toBe("seed-only");
      expect(config.value.ghidraSeedFile).toBe(SEED_FILE);
    }
  });

  it("rejects seed-only without REA_GHIDRA_SEED_FILE", () => {
    const config = parseConfig({
      GHIDRA_INSTALL_DIR: INSTALL,
      REA_GHIDRA_ANALYSIS_MODE: "seed-only",
    });
    expect(config).toMatchObject({
      ok: false,
      error: {
        settings: [
          expect.objectContaining({
            setting: "REA_GHIDRA_ANALYSIS_MODE",
            constraint: expect.stringContaining("REA_GHIDRA_SEED_FILE"),
          }),
        ],
      },
    });
  });

  it("rejects combining seed-only with disabled analyzers, checkpoints, or existing projects", () => {
    expect(
      parseConfig({
        GHIDRA_INSTALL_DIR: INSTALL,
        REA_GHIDRA_ANALYSIS_MODE: "seed-only",
        REA_GHIDRA_SEED_FILE: SEED_FILE,
        REA_GHIDRA_DISABLED_ANALYZERS: "Decompiler Switch Analysis",
      }).ok,
    ).toBe(false);

    expect(
      parseConfig({
        GHIDRA_INSTALL_DIR: INSTALL,
        REA_GHIDRA_ANALYSIS_MODE: "seed-only",
        REA_GHIDRA_SEED_FILE: SEED_FILE,
        REA_GHIDRA_CHECKPOINT_DIR: "/tmp/checkpoints",
      }).ok,
    ).toBe(false);

    expect(
      parseConfig({
        GHIDRA_INSTALL_DIR: INSTALL,
        REA_GHIDRA_ANALYSIS_MODE: "seed-only",
        REA_GHIDRA_SEED_FILE: SEED_FILE,
        REA_GHIDRA_PROJECT_PATH: "/tmp/existing.gpr",
      }).ok,
    ).toBe(false);
  });

  it("rejects unknown analysis mode values", () => {
    expect(
      parseConfig({
        GHIDRA_INSTALL_DIR: INSTALL,
        REA_GHIDRA_ANALYSIS_MODE: "fast",
      }).ok,
    ).toBe(false);
  });

  it("passes -noanalysis, keeps ReaGhidraApplySeeds, and skips ReaGhidraNoReturnFix", () => {
    const args = ghidraHeadlessArguments({
      platform: "linux",
      projectRoot: "/tmp/project",
      targetPath: "/tmp/GameAssembly.dll",
      bridgeScriptPath: "/opt/rea/bridge/ghidra/ReaGhidraBridge.java",
      descriptorPath: "/tmp/session.json",
      ghidraLogPath: "/tmp/ghidra.log",
      scriptLogPath: "/tmp/script.log",
      seedPath: "/tmp/seeds.tsv",
      autoAnalysisSkipped: true,
    });
    expect(args).toContain("-noanalysis");
    expect(args).toContain("-preScript");
    expect(
      args.some((arg) => arg.endsWith(GHIDRA_BRIDGE_SOURCES.applySeeds)),
    ).toBe(true);
    expect(
      args.some((arg) => arg.endsWith(GHIDRA_BRIDGE_SOURCES.noReturnFix)),
    ).toBe(false);
  });

  it("validates honest handshake semantics for auto_analysis_skipped sessions", () => {
    const base = {
      name: "REA Ghidra bridge",
      run_id: "11111111-1111-4111-8111-111111111111",
      profile_digest: "a".repeat(64),
      provider: { id: "ghidra", version: "12.1.4" },
      read_only: false,
      analysis_complete: false,
      auto_analysis_skipped: true,
      analysis_timed_out: false,
      capabilities: [...GHIDRA_SESSION_CAPABILITIES],
      target: {
        name: "GameAssembly.dll",
        language_id: "x86:LE:64:default",
        compiler_spec_id: "windows",
        image_base: "0x180000000",
        default_address_space: "ram",
        sha256: "b".repeat(64),
      },
    };
    const expected = {
      runId: base.run_id,
      providerVersion: base.provider.version,
      profileDigest: base.profile_digest,
      targetSha256: base.target.sha256,
    };

    expect(
      parseGhidraSessionInfo(base, {
        ...expected,
        expectedAutoAnalysisSkipped: true,
      }).ok,
    ).toBe(true);

    // Rejects unexpected auto_analysis_skipped on a default session.
    expect(parseGhidraSessionInfo(base, expected).ok).toBe(false);

    // Rejects claiming analysis_complete: true when auto-analysis was skipped.
    expect(
      parseGhidraSessionInfo(
        { ...base, analysis_complete: true },
        { ...expected, expectedAutoAnalysisSkipped: true },
      ).ok,
    ).toBe(false);
  });

  it("reports honest partial-coverage health limitations when auto-analysis is skipped", () => {
    const limitations = ghidraHealthLimitations(
      "fresh-import",
      undefined,
      true,
    );
    expect(limitations[0]).toContain("REA_GHIDRA_ANALYSIS_MODE=seed-only");
    expect(limitations[0]).toContain("-noanalysis");
    expect(limitations[0]).not.toContain("default auto-analysis complete");
  });
});

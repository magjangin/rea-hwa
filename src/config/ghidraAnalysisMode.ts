import { z } from "zod";

export const GHIDRA_ANALYSIS_MODES = ["default", "seed-only"] as const;
export type GhidraAnalysisMode = "seed-only";

/**
 * Parse `REA_GHIDRA_ANALYSIS_MODE`. `"default"` (or unset) keeps Ghidra's
 * standard whole-program auto-analysis; `"seed-only"` passes `-noanalysis`
 * and relies on `REA_GHIDRA_SEED_FILE` (`ReaGhidraApplySeeds.java`) to define
 * target code/functions without waiting for full-binary auto-analysis.
 */
export const ghidraAnalysisModeSchema = z
  .string()
  .transform((value) => value.trim().toLowerCase())
  .pipe(z.enum(GHIDRA_ANALYSIS_MODES))
  .transform((mode): GhidraAnalysisMode | undefined =>
    mode === "default" ? undefined : mode,
  );

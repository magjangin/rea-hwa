import { z } from "zod";

import { optionalSettingParser } from "./optionalSetting.js";

export const excludedToolsConstraint =
  "REA_MCP_EXCLUDE_TOOLS must be a comma-separated list of non-empty tool names.";

export const mcpExcludedToolsSchema = z.string().transform((value) => [
  ...new Set(
    value
      .split(",")
      .map((tool) => tool.trim())
      .filter((tool) => tool !== ""),
  ),
]);

export type McpExcludedTools = z.infer<typeof mcpExcludedToolsSchema>;

/** Parse the excluded tool list without loading the server. */
export const parseMcpExcludedTools = optionalSettingParser(
  "REA_MCP_EXCLUDE_TOOLS",
  mcpExcludedToolsSchema,
  excludedToolsConstraint,
);

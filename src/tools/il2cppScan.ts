import {
  defaultToolScript,
  runPythonTool,
  type PythonToolResult,
} from "./pythonTool.js";

interface Il2CppScanTarget {
  binaryPath: string;
  dumpCsPath: string;
  scriptJsonPath?: string;
  arch?: "arm64" | "x64";
  outputPath?: string;
}

export interface Il2CppCallersOptions extends Il2CppScanTarget {
  /** `Class::Method`; every overload is included. */
  methods?: string[];
  /** Hexadecimal RVAs. */
  rvas?: string[];
}

export interface Il2CppFieldsOptions extends Il2CppScanTarget {
  className: string;
  field?: string;
  /** Hexadecimal field offset, instead of a field name. */
  offset?: string;
  scanClasses?: string[];
  /** Scan every method in the game (slow). */
  all?: boolean;
}

export interface Il2CppDiffSide {
  dumpCsPath: string;
  binaryPath?: string;
  scriptJsonPath?: string;
}

export interface Il2CppDiffOptions {
  old: Il2CppDiffSide;
  new: Il2CppDiffSide;
  classes?: string[];
  arch?: "arm64" | "x64";
  outputPath?: string;
}

const repeated = (flag: string, values: readonly string[] = []) =>
  values.flatMap((value) => [flag, value]);

const optional = (flag: string, value: string | undefined) =>
  value === undefined ? [] : [flag, value];

const targetArgs = (options: Il2CppScanTarget) => [
  "--binary",
  options.binaryPath,
  "--dump",
  options.dumpCsPath,
  ...optional("--script-json", options.scriptJsonPath),
  ...optional("--arch", options.arch),
  ...optional("--out", options.outputPath),
];

const script = (override?: string) =>
  override ?? defaultToolScript("il2cpp_scan.py");

/** Executes `tools/il2cpp_scan.py callers`: direct calls to the given methods. */
export async function runIl2CppCallers(
  options: Il2CppCallersOptions,
  scriptPathOverride?: string,
): Promise<PythonToolResult> {
  return runPythonTool(script(scriptPathOverride), [
    "callers",
    ...targetArgs(options),
    ...repeated("--method", options.methods),
    ...repeated("--rva", options.rvas),
  ]);
}

/** Executes `tools/il2cpp_scan.py fields`: reads and writes of one instance field. */
export async function runIl2CppFields(
  options: Il2CppFieldsOptions,
  scriptPathOverride?: string,
): Promise<PythonToolResult> {
  return runPythonTool(script(scriptPathOverride), [
    "fields",
    ...targetArgs(options),
    "--class",
    options.className,
    ...optional("--field", options.field),
    ...optional("--offset", options.offset),
    ...repeated("--scan-class", options.scanClasses),
    ...(options.all === true ? ["--all"] : []),
  ]);
}

/** Executes `tools/il2cpp_scan.py diff`: methods added, removed or changed between two versions. */
export async function runIl2CppDiff(
  options: Il2CppDiffOptions,
  scriptPathOverride?: string,
): Promise<PythonToolResult> {
  const side = (name: "old" | "new", value: Il2CppDiffSide) => [
    `--${name}-dump`,
    value.dumpCsPath,
    ...optional(`--${name}-binary`, value.binaryPath),
    ...optional(`--${name}-script-json`, value.scriptJsonPath),
  ];
  return runPythonTool(script(scriptPathOverride), [
    "diff",
    ...side("old", options.old),
    ...side("new", options.new),
    ...repeated("--class", options.classes),
    ...optional("--arch", options.arch),
    ...optional("--out", options.outputPath),
  ]);
}

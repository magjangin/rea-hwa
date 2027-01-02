// Shared launcher for the Python tools in this directory.
// Finds a working Python 3 interpreter and forwards stdio and the exit status.
import { spawn } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const here = dirname(fileURLToPath(import.meta.url));

// Candidate interpreters, tried in order when one is not installed (ENOENT).
const CANDIDATES =
  process.platform === "win32"
    ? [["python"], ["py", "-3"], ["python3"]]
    : [["python3"], ["python"]];

const MAX_TIMER_MS = 2_147_483_647;

export function runPython(scriptName, label, args = process.argv.slice(2)) {
  const script = join(here, scriptName);
  const envTimeout = Number(process.env.REA_TOOL_TIMEOUT_SEC || "0");
  const timeoutMs =
    Number.isFinite(envTimeout) && envTimeout > 0
      ? Math.min(envTimeout * 1000, MAX_TIMER_MS)
      : 0;

  const attempt = (index) => {
    const [cmd, ...prefix] = CANDIDATES[index];
    const child = spawn(cmd, [...prefix, script, ...args], {
      stdio: "inherit",
      env: process.env,
      windowsHide: true,
    });
    let timedOut = false;
    let settled = false;
    const timer =
      timeoutMs > 0
        ? setTimeout(() => {
            timedOut = true;
            console.error(
              `[${label}] ${scriptName} exceeded timeout (${envTimeout}s); terminating`,
            );
            if (process.platform === "win32" && child.pid) {
              try {
                const killer = spawn(
                  "taskkill",
                  ["/PID", String(child.pid), "/T", "/F"],
                  { stdio: "ignore", windowsHide: true },
                );
                killer.on("error", () => {
                  try {
                    child.kill();
                  } catch {}
                });
                killer.unref();
              } catch {
                child.kill();
              }
            } else {
              child.kill();
            }
          }, timeoutMs)
        : null;
    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (err.code === "ENOENT" && index + 1 < CANDIDATES.length) {
        attempt(index + 1);
        return;
      }
      const why = err.code === "ENOENT" ? "Python 3 is required" : err.message;
      console.error(`[${label}] Error: ${why} to run ${scriptName}`);
      process.exit(1);
    });
    child.on("close", (code, signal) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (timedOut) {
        process.exit(124);
      }
      if (code === null) {
        // Killed by a signal: never report that as success.
        console.error(`[${label}] ${scriptName} was terminated by ${signal}`);
        process.exit(1);
      }
      process.exit(code);
    });
  };

  attempt(0);
}

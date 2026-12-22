/**
 * macOS: who listens on a port and when it started, asked of the hook runner's own lookup — one lookup, not a second
 * one in TypeScript (Node can not call libproc). Node only.
 *
 *   listenerOf(9700, home)   // -> { pid: 4242, start: 1766400000 } | null
 *
 * It runs `<home>/agent-hooks/dashboard_lookup.py` (agent_hooks/protect/platform/macos.py, copied beside the runner)
 * with the interpreter Blackbox recorded for the hooks (`<home>/agent-hooks/judge-here.json`), isolated (-I -S), with
 * no environment of ours. Never `/usr/bin/python3`: on a Mac without the developer tools that one opens an install
 * dialog. null means could not tell (no answer in time, or an answer that is not the shape): the caller trusts
 * nothing. `lookupInstalled(home)` says whether there is a lookup to ask at all (see `proveListener`).
 */

import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";

/** How long one lookup may take (it lists this user's processes' sockets: a few milliseconds, plus Python's start). */
export const LOOKUP_TIMEOUT_MS = 2000;
const RECORD_FILE = "judge-here.json";
const LOOKUP_FILE = "dashboard_lookup.py";

function recordedInterpreter(folder: string): string {
  try {
    const record = JSON.parse(fs.readFileSync(path.join(folder, RECORD_FILE), "utf8"));
    const listed = Array.isArray(record?.interpreters) ? record.interpreters : [];
    return listed.find((each: unknown): each is string => typeof each === "string" && path.isAbsolute(each)) ?? "";
  } catch {
    return "";
  }
}

/** Whether this home has the hook runner's lookup and an interpreter recorded to run it. */
export function lookupInstalled(home: string): boolean {
  const folder = path.join(home, "agent-hooks");
  return !!recordedInterpreter(folder) && fs.existsSync(path.join(folder, LOOKUP_FILE));
}

export function listenerOf(port: number, home: string): { pid: number; start: number } | null {
  const folder = path.join(home, "agent-hooks");
  const interpreter = recordedInterpreter(folder);
  const lookup = path.join(folder, LOOKUP_FILE);
  if (!interpreter || !fs.existsSync(lookup)) return null;
  try {
    const out = execFileSync(interpreter, ["-I", "-S", lookup, String(port)],
                             { encoding: "utf8", timeout: LOOKUP_TIMEOUT_MS, stdio: ["ignore", "pipe", "ignore"],
                               env: { PATH: "/usr/bin:/bin" } });
    const answer = JSON.parse(out.trim().split("\n").pop() || "{}");
    return Number.isInteger(answer?.pid) && Number.isInteger(answer?.start) ? { pid: answer.pid, start: answer.start } : null;
  } catch {
    return null;
  }
}

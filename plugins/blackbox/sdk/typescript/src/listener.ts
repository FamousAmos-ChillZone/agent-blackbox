/**
 * Whether what listens on the engine's port is the engine (the listener proof, for an agent connection: it holds no key,
 * so it can not ask for the signed nonce an owner connection checks). Node only.
 *
 *   proveListener(9700, home)   // -> "proven" | "not-ours" | "could-not-tell" | "unchecked"
 *
 * "proven": the one process listening on the port is the one the engine recorded in its home (`engine.json`: its pid),
 * and it started no later than the record was written (a reused pid never passes). "not-ours": another process holds
 * the port. "could-not-tell": no record, no listener found, two owners, another user's listener. "unchecked": this OS has
 * no lookup (Windows, or a Mac where the hook runner's lookup is not installed: the hook runner does not check there
 * either, and says so). The OS code is in `platform/`: Linux reads /proc; macOS asks the hook runner's own lookup
 * (`platform/macos.ts`).
 */

import * as fs from "node:fs";
import * as path from "node:path";

import * as discovery from "./discovery.ts";
import { listeningOwner, startedAt, startTicks } from "./platform/linux.ts";
import { listenerOf, lookupInstalled } from "./platform/macos.ts";

export type ListenerProof = "proven" | "not-ours" | "could-not-tell" | "unchecked";
/** How much later than its record the listener may have started (the record is written right after the bind). */
const RECORDED_SLACK_SECONDS = 2;
/** How long a macOS proof is kept (each one starts a Python process, ~50 ms): re-proved after it, or sooner when the
 * record names another listener or that process is gone. A failed proof is never kept. */
export const PROOF_TTL_MS = 30_000;
const kept = new Map<string, { pid: number; start: number | null; at: number }>();
/** The dashboard's own record of its process, beside the hook runner (`dashboard.command.DASHBOARD_RECORD_FILE`). */
const DASHBOARD_RECORD = "dashboard.json";

/** Whether *pid* is a running process of this user (signal 0: nothing is sent). */
function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function homesFor(home: string | null, env: NodeJS.ProcessEnv): string[] {
  return home ? [home] : [discovery.homeFrom(undefined, env), ...discovery.expectedHomes(env)].filter((each): each is string => !!each);
}

/** What names the listener on a port, and the start to hold it to:
 * - the engine's record (`engine.json`): its pid, and `engineStart` in unix seconds (the listener started no later);
 * - from an engine that writes none (1.9.x), the dashboard's own record (`agent-hooks/dashboard.json`, the one the hook
 *   runner proves against): its pid, and `dashboardStart` in this OS's own units (equal), or null when it keeps none. */
interface Recorded {
  home: string;
  pid: number;
  engineStart: number | null;
  dashboardStart: number | null;
}

function dashboardRecord(home: string, port: number): Recorded | null {
  try {
    const row = JSON.parse(fs.readFileSync(path.join(home, "agent-hooks", DASHBOARD_RECORD), "utf8").slice(0, 4096));
    if (row?.port !== port || !Number.isInteger(row?.pid)) return null;
    return { home, pid: row.pid, engineStart: null, dashboardStart: Number.isInteger(row.start) ? row.start : null };
  } catch {
    return null;
  }
}

/** The record for *port*: in *home* when given, else in the homes the SDK's discovery expects (`BLACKBOX_HOME`, then
 * `<HERMES_HOME>/blackbox`) — an engine record first in every home, then a dashboard record. */
function recordFor(port: number, home: string | null, env: NodeJS.ProcessEnv): Recorded | null {
  const homes = homesFor(home, env);
  for (const candidate of homes) {
    try {
      const record = discovery.readRecord(candidate);
      if (record.port === port) return { home: candidate, pid: record.pid, engineStart: record.startedAt, dashboardStart: null };
    } catch {
      // no engine recorded there
    }
  }
  for (const candidate of homes) {
    const found = dashboardRecord(candidate, port);
    if (found !== null) return found;
  }
  return null;
}

/** The listener's start held to its record: *unixStart* in unix seconds, *osStart* in this OS's own units. */
function startHolds(record: Recorded, unixStart: number | null, osStart: number | null): ListenerProof {
  if (record.engineStart !== null) {
    if (unixStart === null) return "could-not-tell";
    return unixStart <= record.engineStart + RECORDED_SLACK_SECONDS ? "proven" : "not-ours";
  }
  if (record.dashboardStart === null) return "proven";   // a record with no start (1.9.x on macOS): its pid, as the hook runner
  return osStart === record.dashboardStart ? "proven" : "not-ours";   // unreadable or another start: reused, as the runner
}

function proveOnMac(port: number, record: Recorded, now: () => number): ListenerProof {
  if (!lookupInstalled(record.home)) return "could-not-tell";   // the engine's own home has no lookup to ask
  // WHY kept, and keyed so: while the recorded listener runs it holds the port, so nothing else can take it; a new
  // record (another pid or start), the process gone or 30 s passed each prove it again.
  const key = `${record.home}\0${port}`;
  const start = record.engineStart ?? record.dashboardStart;
  const last = kept.get(key);
  if (last && last.pid === record.pid && last.start === start && now() - last.at < PROOF_TTL_MS && alive(record.pid)) {
    return "proven";
  }
  kept.delete(key);
  const found = listenerOf(port, record.home);
  if (found === null) return "could-not-tell";
  if (found.pid !== record.pid) return "not-ours";
  const proof = startHolds(record, found.start, found.start);   // macOS: the lookup's start is unix seconds, the OS's own unit
  if (proof === "proven") kept.set(key, { pid: record.pid, start, at: now() });
  return proof;
}

function proveOnLinux(port: number, record: Recorded, root?: string): ListenerProof {
  const owner = listeningOwner(port, root);
  if (owner === null) return "could-not-tell";
  if (owner !== record.pid) return "not-ours";
  return startHolds(record, startedAt(owner, root), startTicks(owner, root));
}

export function proveListener(port: number, home: string | null = null, platform: string = process.platform,
                              env: NodeJS.ProcessEnv = process.env, root?: string,
                              now: () => number = Date.now): ListenerProof {
  if (platform !== "linux" && platform !== "darwin") return "unchecked";
  // WHY "unchecked" on a Mac with no lookup installed, as the hook runner does with no lookup file: the lookup is
  // copied with the hook runner, and a Mac with no hooked agent has none; could-not-tell there would turn every
  // OpenClaw call away from the engine. The files live in Blackbox's self-protected home: an agent can not remove them.
  if (platform === "darwin" && !homesFor(home, env).some(lookupInstalled)) return "unchecked";
  const record = recordFor(port, home, env);
  if (record === null) return "could-not-tell";
  return platform === "darwin" ? proveOnMac(port, record, now) : proveOnLinux(port, record, root);
}

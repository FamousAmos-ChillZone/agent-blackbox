/**
 * Whether what listens on the engine's port is the engine (DEC-176's proof, for an agent connection: it holds no key,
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

import * as discovery from "./discovery.ts";
import { listeningOwner, startedAt } from "./platform/linux.ts";
import { listenerOf, lookupInstalled } from "./platform/macos.ts";

export type ListenerProof = "proven" | "not-ours" | "could-not-tell" | "unchecked";
/** How much later than its record the listener may have started (the record is written right after the bind). */
const RECORDED_SLACK_SECONDS = 2;
/** How long a macOS proof is kept (each one starts a Python process, ~50 ms): re-proved after it, or sooner when the
 * record names another listener or that process is gone. A failed proof is never kept. */
export const PROOF_TTL_MS = 30_000;
const kept = new Map<string, { pid: number; start: number; at: number }>();

/** Whether *pid* is a running process of this user (signal 0: nothing is sent). */
function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/** The engine's record for *port*: in *home* when given, else in the first home the SDK's discovery expects
 * (`BLACKBOX_HOME`, then `<HERMES_HOME>/blackbox`) whose record names this port. */
function homesFor(home: string | null, env: NodeJS.ProcessEnv): string[] {
  return home ? [home] : [discovery.homeFrom(undefined, env), ...discovery.expectedHomes(env)].filter((each): each is string => !!each);
}

function recordFor(port: number, home: string | null, env: NodeJS.ProcessEnv): { pid: number; port: number; startedAt: number; home: string } | null {
  const homes = homesFor(home, env);
  for (const candidate of homes) {
    try {
      const record = discovery.readRecord(candidate);
      if (record.port === port) return { ...record, home: candidate };
    } catch {
      // no engine recorded there
    }
  }
  return null;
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
  if (platform === "darwin") {
    if (!lookupInstalled(record.home)) return "could-not-tell";   // the engine's own home has no lookup to ask
    // WHY kept, and keyed so: while the recorded listener runs it holds the port, so nothing else can take it; a
    // new record (another pid or start), the process gone or 30 s passed each prove it again.
    const key = `${record.home}\0${port}`;
    const last = kept.get(key);
    if (last && last.pid === record.pid && last.start === record.startedAt && now() - last.at < PROOF_TTL_MS
        && alive(record.pid)) return "proven";
    kept.delete(key);
    const found = listenerOf(port, record.home);
    if (found === null) return "could-not-tell";
    if (found.pid !== record.pid) return "not-ours";
    if (found.start > record.startedAt + RECORDED_SLACK_SECONDS) return "not-ours";
    kept.set(key, { pid: record.pid, start: record.startedAt, at: now() });
    return "proven";
  }
  const owner = listeningOwner(port, root);
  if (owner === null) return "could-not-tell";
  if (owner !== record.pid) return "not-ours";
  const started = startedAt(owner, root);
  if (started === null) return "could-not-tell";
  return started <= record.startedAt + RECORDED_SLACK_SECONDS ? "proven" : "not-ours";
}

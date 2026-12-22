/**
 * Whether what listens on the engine's port is the engine (DEC-176's proof, for an agent connection: it holds no key,
 * so it can not ask for the signed nonce an owner connection checks). Node only.
 *
 *   proveListener(9700, home)   // -> "proven" | "not-ours" | "could-not-tell" | "unchecked"
 *
 * "proven": the one process listening on the port is the one the engine recorded in its home (`engine.json`: its pid),
 * and it started no later than the record was written (a reused pid never passes). "not-ours": another process holds
 * the port. "could-not-tell": no record, no listener found, two owners, another user's listener. "unchecked": this OS has
 * no lookup (macOS, Windows: the hook runner does not check there either, and says so). The OS code is in `platform/`.
 */

import * as discovery from "./discovery.ts";
import { listeningOwner, startedAt } from "./platform/linux.ts";

export type ListenerProof = "proven" | "not-ours" | "could-not-tell" | "unchecked";
/** How much later than its record the listener may have started (the record is written right after the bind). */
const RECORDED_SLACK_SECONDS = 2;

/** The engine's record for *port*: in *home* when given, else in the first home the SDK's discovery expects
 * (`BLACKBOX_HOME`, then `<HERMES_HOME>/blackbox`) whose record names this port. */
function recordFor(port: number, home: string | null, env: NodeJS.ProcessEnv): { pid: number; port: number; startedAt: number } | null {
  const homes = home ? [home] : [discovery.homeFrom(undefined, env), ...discovery.expectedHomes(env)].filter((each): each is string => !!each);
  for (const candidate of homes) {
    try {
      const record = discovery.readRecord(candidate);
      if (record.port === port) return record;
    } catch {
      // no engine recorded there
    }
  }
  return null;
}

export function proveListener(port: number, home: string | null = null, platform: string = process.platform,
                              env: NodeJS.ProcessEnv = process.env, root?: string): ListenerProof {
  if (platform !== "linux") return "unchecked";
  const record = recordFor(port, home, env);
  if (record === null) return "could-not-tell";
  const owner = listeningOwner(port, root);
  if (owner === null) return "could-not-tell";
  if (owner !== record.pid) return "not-ours";
  const started = startedAt(owner, root);
  if (started === null) return "could-not-tell";
  return started <= record.startedAt + RECORDED_SLACK_SECONDS ? "proven" : "not-ours";
}

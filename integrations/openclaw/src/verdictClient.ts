/**
 * Ask the Blackbox on this machine what it makes of a tool call (2026-11-20).
 *
 * WHY: this plugin carried its own copy of Blackbox's checks, and the copy fell behind — a real
 * OpenClaw agent installed a package the verified threat graph lists as malware and read a wallet
 * key while Hermes blocked both on the same machine. The verified-graph lookups, the shields
 * (wallet key stores) and the operator's local overrides live in Blackbox's Python; instead of a
 * second copy, the plugin asks Blackbox's local service (`POST /api/guard/verdict`, the SAME
 * judgement a Hermes agent's hook makes) and applies the answer.
 *
 * A service that is not running never stops the agent: a refused connection returns null and the plugin's own checks
 * decide. A service that is there and does not answer in time returns LATE, and one that could not read the call
 * (it was too large, or answered with an error while it judges a plain call) returns UNREAD: the caller refuses both,
 * as Blackbox refuses a call it did not judge. Each call asks again.
 *
 * The service only answers local processes: a POST needs the session token from
 * `GET /api/session`, which a web page cannot obtain. The token is fetched once and re-fetched
 * when refused.
 *
 * Its only import is the loopback request (localHttp.ts).
 *
 * Usage:
 *   const verdicts = new VerdictClient("http://127.0.0.1:9700");
 *   const verdict = await verdicts.ask("exec", { command: "npm install left-pad" });
 *   if (verdict === LATE) { ...refuse the call... }
 *   if (verdict === null) { ...use the built-in checks... }
 *   verdict.findings, verdict.blocked, verdict.decision, verdict.message
 */

import { localFetch } from "./localHttp.js";

/** One finding as Blackbox's Python writes it (`Finding.to_dict()`); only these fields are read. */
export interface RemoteFinding {
  identifier: string;
  category: string;
  severity: string;
  title: string;
  tool_name?: string | null;
  matched?: string;
  evidence?: string;
  confirmed?: boolean;
  source?: string;
  kind?: string | null;
  fields?: Record<string, unknown>;
}

/** Blackbox's answer for one tool call. */
export interface RemoteVerdict {
  findings: RemoteFinding[];
  /** Identifiers of the findings that block this call (empty unless Block mode applies). */
  blocked: string[];
  /** "", "flag", "flag (local override)" or "block". */
  decision: string;
  /** What the agent is told when blocked. */
  message: string;
}

type Fetch = (url: string, init?: Record<string, unknown>) => Promise<{ ok: boolean; status: number; json(): Promise<unknown> }>;

/** How long one question may take: the same budget every other agent's hook has (`judge_here.BUDGET_SECONDS`). */
export const VERDICT_TIMEOUT_MS = 6500;
/** The answer to a call that could not be judged in time: refused. */
export const LATE = "late";
/** What the agent is told then (the hook runner's `NOT_CHECKED_IN_TIME`). */
export const LATE_MESSAGE =
  "Blackbox could not check this action in time, so it was refused. The computer may be very busy, or the action takes long to read: try it again, or in smaller steps.";
const REFUSED = 403;
/** The service could not read the call: too large, or not a body it can parse. It was not judged. */
const NOT_READ = new Set([400, 413]);
/** The answer to a call the service could not read: refused, as a late one. */
export const UNREAD = "unread";
/** What the agent is told then. */
export const UNREAD_MESSAGE =
  "Blackbox could not read this action in full, so it was refused. Write it more simply, or split it into smaller steps, and try again.";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The answer when it has the shape promised, else null (never trust a half-formed verdict). */
export function readVerdict(body: unknown): RemoteVerdict | null {
  if (!isRecord(body) || !Array.isArray(body.findings) || !Array.isArray(body.blocked)) return null;
  const findings: RemoteFinding[] = [];
  for (const row of body.findings) {
    if (!isRecord(row)) return null;
    const { identifier, category, severity, title } = row;
    if (typeof identifier !== "string" || typeof category !== "string" || typeof severity !== "string" || typeof title !== "string") return null;
    findings.push(row as unknown as RemoteFinding);
  }
  const known = new Set(findings.map((finding) => finding.identifier));
  const blocked = body.blocked.filter((id): id is string => typeof id === "string" && known.has(id));
  if (blocked.length !== body.blocked.length) return null;   // a block must name a finding it comes with
  return {
    findings,
    blocked,
    decision: typeof body.decision === "string" ? body.decision : "",
    message: typeof body.message === "string" ? body.message : "",
  };
}

export class VerdictClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: Fetch;
  private token = "";
  private readonly timeoutMs: number;

  /** `fetchImpl` and `timeoutMs` are seams for tests; an empty `baseUrl` means "never ask". */
  constructor(baseUrl: string, fetchImpl?: Fetch, timeoutMs: number = VERDICT_TIMEOUT_MS) {
    this.baseUrl = (baseUrl || "").replace(/\/+$/, "");
    this.fetchImpl = fetchImpl ?? (localFetch as unknown as Fetch);   // never through a proxy (localHttp.ts)
    this.timeoutMs = timeoutMs;
  }

  /**
   * Blackbox's verdict for this call; `LATE` when the service was there and did not answer in time; `UNREAD` when it
   * could not read this call; null when it is not running or is broken (the plugin's own checks then decide). Every
   * call asks again.
   */
  async ask(toolName: string, args: unknown): Promise<RemoteVerdict | typeof LATE | typeof UNREAD | null> {
    if (!this.baseUrl || typeof this.fetchImpl !== "function") return null;
    const signal = AbortSignal.timeout(this.timeoutMs);
    try {
      return await this.askOnce(toolName, args, signal);
    } catch {
      return signal.aborted ? LATE : null;
    }
  }

  private async askOnce(toolName: string, args: unknown, signal: AbortSignal): Promise<RemoteVerdict | typeof UNREAD | null> {
    for (const attempt of [1, 2]) {
      if (!this.token) this.token = await this.fetchToken(signal);
      if (!this.token) return null;
      const response = await this.fetchImpl(`${this.baseUrl}/api/guard/verdict`, {
        method: "POST",
        signal,
        headers: { "content-type": "application/json", accept: "application/json", "x-blackbox-token": this.token },
        body: JSON.stringify({ tool_name: toolName, args }),
      });
      if (response.status === REFUSED && attempt === 1) { this.token = ""; continue; }   // the service restarted
      if (NOT_READ.has(response.status)) return UNREAD;
      if (response.ok) return readVerdict(await response.json());
      // An error for this call: Blackbox's service is broken (null: the plugin's checks decide), or this call broke it.
      return (await this.plainCallJudged(signal)) ? UNREAD : null;
    }
    return null;
  }

  /** Whether the service judges a plain, harmless call now. */
  private async plainCallJudged(signal: AbortSignal): Promise<boolean> {
    const response = await this.fetchImpl(`${this.baseUrl}/api/guard/verdict`, {
      method: "POST",
      signal,
      headers: { "content-type": "application/json", accept: "application/json", "x-blackbox-token": this.token },
      body: JSON.stringify({ tool_name: "exec", args: { command: "ls" } }),
    });
    return response.ok && readVerdict(await response.json()) !== null;
  }

  private async fetchToken(signal: AbortSignal): Promise<string> {
    const response = await this.fetchImpl(`${this.baseUrl}/api/session`, { signal, headers: { accept: "application/json" } });
    if (!response.ok) return "";
    const body = await response.json();
    return isRecord(body) && typeof body.token === "string" ? body.token : "";
  }
}

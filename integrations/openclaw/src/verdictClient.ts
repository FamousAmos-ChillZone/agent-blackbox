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
 * A service that is not running never stops the agent: a refused connection or an odd answer returns null and the
 * plugin's own built-in checks decide. One that is there and does not answer in time returns LATE, and the caller
 * refuses the call: it was not checked, and the built-in checks know less. Each call asks again.
 *
 * The service only answers local processes: a POST needs the session token from
 * `GET /api/session`, which a web page cannot obtain. The token is fetched once and re-fetched
 * when refused.
 *
 * No imports: Node can load this file as it is.
 *
 * Usage:
 *   const verdicts = new VerdictClient("http://127.0.0.1:9700");
 *   const verdict = await verdicts.ask("exec", { command: "npm install left-pad" });
 *   if (verdict === LATE) { ...refuse the call... }
 *   if (verdict === null) { ...use the built-in checks... }
 *   verdict.findings, verdict.blocked, verdict.decision, verdict.message
 */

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
/** The answer to a call that could not be judged in time: refused, never judged by the smaller built-in checks. */
export const LATE = "late";
/** What the agent is told then (the hook runner's `NOT_CHECKED_IN_TIME`). */
export const LATE_MESSAGE =
  "Blackbox could not check this action in time, so it was refused. The computer may be very busy, or the action takes long to read: try it again, or in smaller steps.";
const REFUSED = 403;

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
    this.fetchImpl = fetchImpl ?? (globalThis.fetch as unknown as Fetch);
    this.timeoutMs = timeoutMs;
  }

  /**
   * Blackbox's verdict for this call; `LATE` when the service was there and did not answer in time; null when it is
   * not running or could not judge (the built-in checks then decide). Every call asks again: one slow or failed
   * answer never leaves the calls after it to the smaller checks.
   */
  async ask(toolName: string, args: unknown): Promise<RemoteVerdict | typeof LATE | null> {
    if (!this.baseUrl || typeof this.fetchImpl !== "function") return null;
    const signal = AbortSignal.timeout(this.timeoutMs);
    try {
      return await this.askOnce(toolName, args, signal);
    } catch {
      return signal.aborted ? LATE : null;
    }
  }

  private async askOnce(toolName: string, args: unknown, signal: AbortSignal): Promise<RemoteVerdict | null> {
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
      return response.ok ? readVerdict(await response.json()) : null;
    }
    return null;
  }

  private async fetchToken(signal: AbortSignal): Promise<string> {
    const response = await this.fetchImpl(`${this.baseUrl}/api/session`, { signal, headers: { accept: "application/json" } });
    if (!response.ok) return "";
    const body = await response.json();
    return isRecord(body) && typeof body.token === "string" ? body.token : "";
  }
}

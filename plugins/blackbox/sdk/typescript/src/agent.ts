/**
 * `bb.agent(name)`: protect your own agent or bot with the same judgement every coding agent gets — the
 * same as the Python client's `Agent`.
 *
 *   const agent = bb.agent("my-trading-bot");                 // fail-open; { onUnavailable: "block" } fails closed
 *   const runShell = agent.guard((command: string) => exec(command), { tool: "bash" });
 *   await runShell("make rebalance");                          // checked first; throws Blocked when refused
 *   await agent.session("daily-rebalance", async () => { ... });   // every check inside carries the session
 *
 * The guard runs the call on allow and flag, throws `Blocked` on block, and on ask waits up to `askTimeoutMs`
 * for the person (no answer is no). COOPERATIVE, NOT A BOUNDARY (S3): Blackbox's hooks and sandbox guard the
 * rest. Each check carries `custom:<name>`, so a developer's agent never names a catalogue agent.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { Blocked } from "./errors.ts";
import type * as m from "./models.ts";

export const NAME = /^[a-z0-9][a-z0-9-]{0,47}$/;
export const PREFIX = "custom:";
const POLL_MS = 500;

export interface AgentOptions {
  onUnavailable?: "allow" | "block";
  askTimeoutMs?: number;
}

/** What an agent needs from its client. */
export interface AgentHost {
  check(tool: string, args?: Record<string, unknown>, options?: { cwd?: string; timeoutMs?: number;
    onUnavailable?: "allow" | "block"; agent?: string; session?: string }): Promise<m.Verdict>;
  permissions: { requests(): Promise<{ items: readonly m.Ask[] }> };
  /** The proven engine's address, for the help link of a refusal on its verdict ("" before it answered). */
  readonly engineUrl?: string;
}

const sessions = new AsyncLocalStorage<string>();

export class Agent {
  readonly label: string;
  readonly onUnavailable: "allow" | "block";
  readonly askTimeoutMs: number;

  constructor(private readonly host: AgentHost, readonly name: string, options: AgentOptions = {}) {
    if (typeof name !== "string" || !NAME.test(name)) {
      throw new Error("an agent's name is lowercase letters, digits and dashes (at most 48), e.g. 'my-bot'");
    }
    this.label = PREFIX + name;
    this.onUnavailable = options.onUnavailable ?? "allow";
    this.askTimeoutMs = options.askTimeoutMs ?? 0;
  }

  /** Blackbox's verdict on one action of this agent (the client's fail-open policy). */
  check(tool: string, args: Record<string, unknown> = {}, options: { cwd?: string; timeoutMs?: number } = {}): Promise<m.Verdict> {
    return this.host.check(tool, args, { ...options, onUnavailable: this.onUnavailable, agent: this.label,
                                         session: sessions.getStore() });
  }

  /** Run `body` with every check inside it carrying the session `name`. */
  session<T>(name: string, body: () => Promise<T> | T): Promise<T> {
    return Promise.resolve(sessions.run(String(name), body));
  }

  /** `fn`, checked before every call. `describe` turns its arguments into the check's arguments. */
  guard<A extends unknown[], R>(fn: (...args: A) => R | Promise<R>,
      options: { tool?: string; describe?: (...args: A) => Record<string, unknown> } = {}): (...args: A) => Promise<R> {
    const tool = options.tool ?? (fn.name || "call");
    const describe = options.describe ?? ((...args: A) => ({ args }));
    return async (...args: A): Promise<R> => {
      await this.admit(await this.check(tool, describe(...args)));
      return fn(...args);
    };
  }

  private async admit(verdict: m.Verdict): Promise<void> {
    if (verdict.decision === "allow" || verdict.decision === "flag") return;
    if (verdict.decision === "ask" && verdict.ask_id && await this.answeredYes(verdict.ask_id)) return;
    throw new Blocked(verdict.message || verdict.reason || "Blackbox refused this call", verdict,
                      { code: "blocked", baseUrl: this.host.engineUrl });
  }

  private async answeredYes(askId: string): Promise<boolean> {
    const deadline = Date.now() + this.askTimeoutMs;
    for (;;) {
      const state = (await this.host.permissions.requests()).items.find((ask) => ask.id === askId)?.state ?? "";
      if (state === "allowed" || state === "denied" || state === "expired" || Date.now() >= deadline) return state === "allowed";
      await new Promise((done) => setTimeout(done, POLL_MS));
    }
  }
}

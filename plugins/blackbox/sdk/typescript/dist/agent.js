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
import { Blocked } from "./errors.js";
export const NAME = /^[a-z0-9][a-z0-9-]{0,47}$/;
export const PREFIX = "custom:";
const POLL_MS = 500;
const sessions = new AsyncLocalStorage();
export class Agent {
    host;
    name;
    label;
    onUnavailable;
    askTimeoutMs;
    constructor(host, name, options = {}) {
        this.host = host;
        this.name = name;
        if (typeof name !== "string" || !NAME.test(name)) {
            throw new Error("an agent's name is lowercase letters, digits and dashes (at most 48), e.g. 'my-bot'");
        }
        this.label = PREFIX + name;
        this.onUnavailable = options.onUnavailable ?? "allow";
        this.askTimeoutMs = options.askTimeoutMs ?? 0;
    }
    /** Blackbox's verdict on one action of this agent (the client's fail-open policy). */
    check(tool, args = {}, options = {}) {
        return this.host.check(tool, args, { ...options, onUnavailable: this.onUnavailable, agent: this.label,
            session: sessions.getStore() });
    }
    /** Run `body` with every check inside it carrying the session `name`. */
    session(name, body) {
        return Promise.resolve(sessions.run(String(name), body));
    }
    /** `fn`, checked before every call. `describe` turns its arguments into the check's arguments. */
    guard(fn, options = {}) {
        const tool = options.tool ?? (fn.name || "call");
        const describe = options.describe ?? ((...args) => ({ args }));
        return async (...args) => {
            await this.admit(await this.check(tool, describe(...args)));
            return fn(...args);
        };
    }
    async admit(verdict) {
        if (verdict.decision === "allow" || verdict.decision === "flag")
            return;
        if (verdict.decision === "ask" && verdict.ask_id && await this.answeredYes(verdict.ask_id))
            return;
        throw new Blocked(verdict.message || verdict.reason || "Blackbox refused this call", verdict, { code: "blocked", baseUrl: this.host.engineUrl });
    }
    async answeredYes(askId) {
        const deadline = Date.now() + this.askTimeoutMs;
        for (;;) {
            const state = (await this.host.permissions.requests()).items.find((ask) => ask.id === askId)?.state ?? "";
            if (state === "allowed" || state === "denied" || state === "expired" || Date.now() >= deadline)
                return state === "allowed";
            await new Promise((done) => setTimeout(done, POLL_MS));
        }
    }
}

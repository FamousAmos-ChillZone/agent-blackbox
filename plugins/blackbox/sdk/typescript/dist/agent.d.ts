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
import type * as m from "./models.ts";
export declare const NAME: RegExp;
export declare const PREFIX = "custom:";
export interface AgentOptions {
    onUnavailable?: "allow" | "block";
    askTimeoutMs?: number;
}
/** What an agent needs from its client. */
export interface AgentHost {
    check(tool: string, args?: Record<string, unknown>, options?: {
        cwd?: string;
        timeoutMs?: number;
        onUnavailable?: "allow" | "block";
        agent?: string;
        session?: string;
    }): Promise<m.Verdict>;
    permissions: {
        requests(): Promise<{
            items: readonly m.Ask[];
        }>;
    };
    /** The proven engine's address, for the help link of a refusal on its verdict ("" before it answered). */
    readonly engineUrl?: string;
}
export declare class Agent {
    private readonly host;
    readonly name: string;
    readonly label: string;
    readonly onUnavailable: "allow" | "block";
    readonly askTimeoutMs: number;
    constructor(host: AgentHost, name: string, options?: AgentOptions);
    /** Blackbox's verdict on one action of this agent (the client's fail-open policy). */
    check(tool: string, args?: Record<string, unknown>, options?: {
        cwd?: string;
        timeoutMs?: number;
    }): Promise<m.Verdict>;
    /** Run `body` with every check inside it carrying the session `name`. */
    session<T>(name: string, body: () => Promise<T> | T): Promise<T>;
    /** `fn`, checked before every call. `describe` turns its arguments into the check's arguments. */
    guard<A extends unknown[], R>(fn: (...args: A) => R | Promise<R>, options?: {
        tool?: string;
        describe?: (...args: A) => Record<string, unknown>;
    }): (...args: A) => Promise<R>;
    private admit;
    private answeredYes;
}

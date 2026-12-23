/**
 * `FakeEngine`: a test engine for TypeScript developers' tests — no Blackbox install. The same engine as
 * the Python client's `blackbox.testing.FakeEngine`, held to the same contract by the conformance suite
 * (both clients run every scenario against both fakes).
 *
 *   import { FakeEngine } from "@umanitek/blackbox/testing";
 *   const fake = await FakeEngine.start();
 *   fake.scriptCheck({ decision: "block", reason: "verified threat" });
 *   const bb = await fake.connect();                 // owner: the fake writes its own home, record and key
 *   const agent = await fake.connect({ asAgent: true });
 *   fake.holdChanges = true;                         // holdable changes answer 428 until fake.approve(id)
 *   await fake.close();                              // stops it and removes its home
 *
 * It serves the v1 contract on a free loopback port and enforces each route's scopes from the generated
 * route table as the engine does: an agent may never change state (403 `agent_cannot_change`), an
 * unidentified caller (`callersAreUnidentified = true`) reads nothing but health, check and the threat
 * status (401). A route it does not serve answers 501, never a made-up success.
 */
import { type AgentClient, type ConnectOptions } from "./client.ts";
import * as m from "./generated/models.ts";
/** The operations it serves; every other v1 route answers 501. */
export declare const SERVED: readonly ["health.get", "check.run", "events.read", "findings.recent", "findings.get", "approvals.waiting", "approvals.get", "settings.get", "settings.update", "threats.status", "threats.lookup", "permissions.request", "permissions.requests", "shields.list", "agents.list", "agents.instances", "agents.instance", "agents.coverage", "agents.instance_actions", "agents.profiles", "agents.process", "jobs.get"];
/** What `troubleOnCheck` can make a check answer (the client must block on each, security review S3). */
export declare const TROUBLES: readonly ["late", "error", "not-a-verdict", "unknown-decision", "dropped", "cut", "malformed", "garbage"];
export declare class FakeEngine {
    #private;
    readonly home: string;
    private readonly server;
    readonly port: number;
    readonly engineVersion: string;
    readonly instanceId: string;
    key: string;
    callersAreUnidentified: boolean;
    holdChanges: boolean;
    /** Answer every held change at once ("approved" or "denied"), as if the person did. */
    answerHeld: "approved" | "denied" | null;
    /** Answer every ask a check raises at once ("allowed" or "denied"); null leaves it waiting. */
    answerAsks: "allowed" | "denied" | null;
    troubleOnCheck: (typeof TROUBLES)[number] | null;
    readonly calls: [string, string][];
    readonly checked: Record<string, unknown>[];
    /** Every request's `blackbox-client` header ("" none), in order. */
    readonly clients: string[];
    /** Every credential a request carried, in order. */
    readonly tokensSeen: string[];
    /** What an impostor on the port was sent (`swapInImpostor`). */
    readonly impostorTokens: string[];
    shields: m.ShieldStatus[];
    agents: m.Agent[];
    instances: m.AgentInstance[];
    coverage: m.AgentCoverage[];
    actions: Record<string, m.AgentAction[]>;
    profiles: m.AgentProfile[];
    /** The event log, newest last; at most `maxEvents` kept (older ones are gone: a gap). */
    maxEvents: number;
    private constructor();
    /** Start a fake engine with a fresh home of its own. */
    static start(options?: {
        engineVersion?: string;
    }): Promise<FakeEngine>;
    /** A client connected to this fake (owner unless `asAgent`). */
    connect(options?: ConnectOptions): Promise<AgentClient>;
    scriptCheck(verdict: m.Verdict): void;
    addFinding(finding: m.Finding): void;
    /** Append one event to the log (the oldest beyond `maxEvents` are dropped) and wake long-polls. */
    emit(kind: string, ref?: string, summary?: string): m.Event;
    /** The log is lost (as after a reinstall): a new epoch, nothing kept. Cursors from before get a gap. */
    resetEvents(): void;
    private wake;
    /** The next `times` calls of `operation` answer `status` (a 5xx or a 429 is marked retryable), with a `Retry-After`
     * of `retryAfter` seconds when given. */
    /** `jobs.get` of `id` answers `states` one per read, then the last one again: for testing a wait. */
    scriptJob(id: string, states: m.Job[]): void;
    failNext(operation: string, times?: number, status?: number, retryAfter?: number | null): void;
    /** The person said yes: the same change, sent again, applies (as the engine's approvals do). */
    approve(id: string): void;
    deny(id: string): void;
    /** Stop answering, as an engine that went away (its port closes); the home stays until `close()`. */
    stop(): Promise<void>;
    /** Stop, and let another program take the port: it answers like an engine (a proof it can not sign, empty
     * lists) and keeps every credential it is sent. Tests that a client never sends its credential to a listener
     * that did not prove itself on that connection (J13). */
    swapInImpostor(): Promise<void>;
    close(): Promise<void>;
    private close_;
    private scope;
    private admit;
    private holdUnlessApproved;
    private page;
    private check;
    /** What each served operation answers (a table, so adding one is one line). */
    private readonly handlers;
    /** The events after `cursor`: a gap first when its epoch is gone or its place was trimmed; waits up to
     * `wait` seconds (at most 25) for the next when there is none. */
    private eventsAfter;
    private pageAfter;
    private health;
    private findingsPage;
    private updateSettings;
    private newAsk;
    private answer;
    private reply;
    /** A failed request's status and answer: a held change (428) or the error envelope (a Retry-After into `extra`). */
    private failure;
    /** The first answer kept for this key, when it named this same change; another change under it is refused. */
    private replayFor;
    /** As the engine's router: a final answer is kept for its key; a held (428), rate-limited or failed one is not. */
    private keep;
}

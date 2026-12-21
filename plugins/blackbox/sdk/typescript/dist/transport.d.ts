/**
 * The one way the client sends a request: HTTP to loopback, no proxy, no redirect, bounded answers
 * (design §3.2, §4.5). Node's `http` never reads proxy settings, and a host that is not loopback is a
 * programming error (thrown at once), never a request.
 *
 *   const wire = new Transport("127.0.0.1", 9700, 5000);
 *   const answer = await wire.send("GET", "/api/v1/health", { query: { nonce } });
 *
 * `send` throws `EngineNotRunning` when nothing listens (the connection is refused), `EngineTimeout` when the
 * engine was reached and did not answer in time, `EngineConnectionLost` when the connection ended without a
 * whole answer, and the typed error for an error status, except 428 (a change held for the
 * person), which is returned.
 */
export declare const LOOPBACK_HOSTS: ReadonlySet<string>;
export declare const MAX_ANSWER_BYTES: number;
export declare const HELD = 428;
export declare const TOKEN_HEADER = "x-blackbox-token";
export interface Answer {
    status: number;
    body: unknown;
    requestId: string;
}
export interface SendOptions {
    query?: Record<string, string>;
    body?: unknown;
    token?: string;
    timeoutMs?: number;
}
export declare class Transport {
    readonly host: string;
    readonly port: number;
    readonly timeoutMs: number;
    readonly baseUrl: string;
    constructor(host: string, port: number, timeoutMs?: number);
    send(method: string, path: string, options?: SendOptions): Promise<Answer>;
    private engineError;
    private answer;
}

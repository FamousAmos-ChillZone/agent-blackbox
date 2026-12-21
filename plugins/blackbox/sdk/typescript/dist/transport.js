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
import http from "node:http";
import { DOC_PATH, EngineConnectionLost, EngineError, EngineNotRunning, EngineTimeout, fromAnswer } from "./errors.js";
/** Connect errors that mean nothing listens on the port (as good as refused). */
const UNREACHABLE = new Set(["ECONNREFUSED", "EHOSTUNREACH", "ENETUNREACH", "EADDRNOTAVAIL"]);
export const LOOPBACK_HOSTS = new Set(["127.0.0.1", "::1", "localhost"]);
export const MAX_ANSWER_BYTES = 4 * 1024 * 1024;
export const HELD = 428;
export const TOKEN_HEADER = "x-blackbox-token";
export class Transport {
    host;
    port;
    timeoutMs;
    baseUrl;
    constructor(host, port, timeoutMs = 5000) {
        this.host = host;
        this.port = port;
        this.timeoutMs = timeoutMs;
        if (!LOOPBACK_HOSTS.has(host))
            throw new Error(`the engine is reached on loopback only, not ${JSON.stringify(host)}`);
        if (!Number.isInteger(port) || port <= 0 || port >= 65536)
            throw new Error(`not a port: ${port}`);
        this.baseUrl = `http://${host.includes(":") ? `[${host}]` : host}:${port}`;
    }
    send(method, path, options = {}) {
        const search = options.query && Object.keys(options.query).length ? "?" + new URLSearchParams(options.query) : "";
        const data = options.body === undefined ? undefined : Buffer.from(JSON.stringify(options.body), "utf8");
        const headers = { accept: "application/json" };
        if (data) {
            headers["content-type"] = "application/json";
            headers["content-length"] = String(data.length);
        }
        if (options.token)
            headers[TOKEN_HEADER] = options.token;
        const timeoutMs = options.timeoutMs ?? this.timeoutMs;
        return new Promise((resolve, reject) => {
            const request = http.request({ host: this.host, port: this.port, method, path: path + search, headers, agent: false }, (response) => {
                const chunks = [];
                let size = 0;
                response.on("data", (chunk) => {
                    size += chunk.length;
                    if (size > MAX_ANSWER_BYTES) {
                        request.destroy();
                        reject(this.engineError("the engine's answer is larger than the client reads"));
                        return;
                    }
                    chunks.push(chunk);
                });
                // J11: a stream error (the line cut mid-answer) is a lost connection, never an unhandled crash.
                const lost = () => reject(new EngineConnectionLost(`the engine on port ${this.port} cut its answer short`));
                response.on("error", lost);
                response.on("aborted", lost);
                response.on("end", () => {
                    if (response.complete === false) {
                        lost();
                        return;
                    }
                    try {
                        resolve(this.answer(response.statusCode ?? 0, Buffer.concat(chunks), response.headers["x-request-id"]));
                    }
                    catch (error) {
                        reject(error);
                    }
                });
            });
            request.setTimeout(timeoutMs, () => request.destroy(new EngineTimeout(`the engine on port ${this.port} did not answer in time`)));
            request.on("error", (error) => {
                // Only a REFUSED connection (or no route to the host) is "not running"; anything after the engine took
                // the connection — a reset, a hang-up — is lost, and a check() blocks on it (BB-109).
                const code = error.code ?? "";
                if (error instanceof EngineTimeout)
                    reject(error);
                else if (UNREACHABLE.has(code))
                    reject(new EngineNotRunning(`nothing answers on port ${this.port}`));
                else
                    reject(new EngineConnectionLost(`the connection to the engine on port ${this.port} ended without an answer (${code || error.message})`));
            });
            request.end(data);
        });
    }
    engineError(message, status = 0, requestId = "") {
        return new EngineError(message, { status, requestId, docUrl: this.baseUrl + DOC_PATH + "internal" });
    }
    answer(status, raw, rid) {
        const requestId = typeof rid === "string" ? rid : "";
        let body = {};
        const text = raw.toString("utf8").trim();
        if (text) {
            try {
                body = JSON.parse(text);
            }
            catch {
                if (status < 400)
                    throw this.engineError("the engine's answer is not JSON", status, requestId);
            }
        }
        if (status >= 300 && status < 400)
            throw this.engineError(`the engine answered a redirect (${status}); it is never followed`, status, requestId);
        if (status >= 400 && status !== HELD)
            throw fromAnswer(status, body, this.baseUrl, requestId);
        return { status, body, requestId };
    }
}

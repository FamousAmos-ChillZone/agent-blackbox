/**
 * The one way the client sends a request: HTTP to loopback, no proxy, no redirect, bounded answers
 * (design §3.2, §4.5). Node's `http` never reads proxy settings, and a host that is not loopback is a
 * programming error (thrown at once), never a request.
 *
 *   const wire = new Transport("127.0.0.1", 9700, 5000);
 *   const answer = await wire.send("GET", "/api/v1/health", { query: { nonce } });
 *
 * `send` throws `EngineNotRunning` when nothing listens, `EngineTimeout` when the engine was reached and
 * did not answer in time, and the typed error for an error status, except 428 (a change held for the
 * person), which is returned.
 */
import http from "node:http";
import { EngineError, EngineNotRunning, EngineTimeout, DOC_PATH, fromAnswer } from "./errors.js";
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
                response.on("end", () => {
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
                reject(error instanceof EngineTimeout ? error : new EngineNotRunning(`nothing answers on port ${this.port}`));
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

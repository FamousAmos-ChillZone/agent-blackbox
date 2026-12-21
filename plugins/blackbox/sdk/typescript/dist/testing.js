/**
 * `FakeEngine`: a test engine for TypeScript developers' tests — no Blackbox install. The same engine as
 * the Python client's `blackbox_sdk.testing.FakeEngine`, held to the same contract by the conformance suite
 * (both clients run every scenario against both fakes).
 *
 *   import { FakeEngine } from "@umanitek/blackbox-sdk/testing";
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
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { API, MIN_ENGINE_VERSION, connect } from "./client.js";
import { KEY_FILE, RECORD_FILE } from "./discovery.js";
import * as m from "./models.js";
import { sign } from "./proof.js";
/** The operations it serves; every other v1 route answers 501. */
export const SERVED = ["health.get", "check.run", "findings.recent", "findings.get", "approvals.waiting",
    "approvals.get", "settings.get", "settings.update", "threats.status", "threats.lookup", "permissions.request",
    "permissions.requests", "shields.list", "agents.list"];
/** What `troubleOnCheck` can make a check answer (the client must block on each, Sara's S3). */
export const TROUBLES = ["late", "error", "not-a-verdict", "unknown-decision"];
class Refused extends Error {
    status;
    code;
    retryable;
    constructor(status, code, message, retryable = false) {
        super(message);
        this.status = status;
        this.code = code;
        this.retryable = retryable;
    }
}
class Held extends Error {
    approval;
    constructor(approval) {
        super(approval.id);
        this.approval = approval;
    }
}
const ROUTES = m.ROUTES.map((route) => ({
    route, pattern: new RegExp("^" + route.path.replace(/[.*+?^$()|[\]\\]/g, "\\$&").replace("{id}", "([^/]+)") + "$"),
}));
const hex = (bytes) => crypto.randomBytes(bytes).toString("hex");
const missing = () => { throw new Refused(404, "not_found", "no such item"); };
export class FakeEngine {
    home;
    server;
    port;
    engineVersion;
    instanceId = "fake-" + hex(4);
    key = crypto.randomBytes(32).toString("base64url");
    callersAreUnidentified = false;
    holdChanges = false;
    /** Answer every held change at once ("approved" or "denied"), as if the person did. */
    answerHeld = null;
    /** Answer every ask a check raises at once ("allowed" or "denied"); null leaves it waiting. */
    answerAsks = null;
    troubleOnCheck = null;
    calls = [];
    checked = [];
    shields = [{ id: "file-shield", name: "File Shield", enabled: true, blocking: true }];
    agents = [{ id: "claude-code", name: "Claude Code", installed: true, protected: true }];
    #verdict = { decision: "allow", checked: true };
    #findings = [];
    #settings = { mode: "block" };
    #asks = [];
    #held = new Map();
    #resendable = new Set();
    #failures = new Map();
    #late = new Set();
    constructor(home, server, port, engineVersion) {
        this.home = home;
        this.server = server;
        this.port = port;
        this.engineVersion = engineVersion;
    }
    /** Start a fake engine with a fresh home of its own. */
    static async start(options = {}) {
        const home = fs.mkdtempSync(path.join(os.tmpdir(), "blackbox-fake-"));
        let fake;
        const server = http.createServer((request, response) => { void fake.reply(request, response); });
        await new Promise((done) => server.listen(0, "127.0.0.1", done));
        const port = server.address().port;
        fake = new FakeEngine(home, server, port, options.engineVersion ?? MIN_ENGINE_VERSION);
        fs.writeFileSync(path.join(home, RECORD_FILE), JSON.stringify({ api: API, engine_version: fake.engineVersion, port,
            pid: 0, started_at: 0, instance_id: fake.instanceId }), { encoding: "utf8" });
        fs.writeFileSync(path.join(home, KEY_FILE), fake.key + "\n", { encoding: "utf8", mode: 0o600 });
        return fake;
    }
    /** A client connected to this fake (owner unless `asAgent`). */
    connect(options = {}) { return connect({ ...options, home: this.home }); }
    scriptCheck(verdict) { this.#verdict = verdict; }
    addFinding(finding) { this.#findings.push(finding); }
    /** The next `times` calls of `operation` answer `status` (a 5xx is marked retryable). */
    failNext(operation, times = 1, status = 503) {
        this.#failures.set(operation, [...(this.#failures.get(operation) ?? []), ...Array(times).fill(status)]);
    }
    /** The person said yes: the same change, sent again, applies (as the engine's approvals do). */
    approve(id) { this.close_(id, "approved"); }
    deny(id) { this.close_(id, "denied"); }
    /** Stop answering, as an engine that went away (its port closes); the home stays until `close()`. */
    async stop() {
        for (const response of this.#late)
            response.destroy();
        this.server.closeAllConnections();
        await new Promise((done) => this.server.close(() => done()));
    }
    async close() {
        if (this.server.listening)
            await this.stop();
        fs.rmSync(this.home, { recursive: true, force: true });
    }
    close_(id, state) {
        const held = this.#held.get(id);
        if (!held)
            return;
        this.#held.set(id, [{ ...held[0], state }, held[1]]);
        if (state === "approved")
            this.#resendable.add(held[1]);
    }
    scope(token) {
        const given = Buffer.from(token), expected = Buffer.from(this.key);
        if (token && given.length === expected.length && crypto.timingSafeEqual(given, expected))
            return "owner";
        return this.callersAreUnidentified ? "unidentified" : "agent";
    }
    admit(route, scope) {
        if (route.scopes.includes(scope))
            return;
        if (scope === "unidentified")
            throw new Refused(401, "not_authorized", "this route needs a credential");
        if (scope === "agent" && route.changes)
            throw new Refused(403, "agent_cannot_change", "an agent can not change this");
        throw new Refused(403, "scope_refused", "this caller's scope can not use this route");
    }
    holdUnlessApproved(summary, operation, body) {
        const key = operation + JSON.stringify(body);
        if (this.#resendable.delete(key))
            return;
        const approval = { id: "a-" + hex(4), summary, state: "waiting", expires_at: Date.now() / 1000 + 120 };
        this.#held.set(approval.id, [approval, key]);
        if (this.answerHeld)
            this.close_(approval.id, this.answerHeld);
        throw new Held(approval);
    }
    page(items) { return { items, next_cursor: null }; }
    async check(body, response) {
        this.checked.push(body);
        if (this.troubleOnCheck === "late") {
            this.#late.add(response);
            await new Promise((done) => response.on("close", done));
            return undefined;
        }
        if (this.troubleOnCheck === "error")
            throw new Refused(500, "internal", "the fake engine failed on purpose");
        if (this.troubleOnCheck === "not-a-verdict")
            return { hello: "this is not a verdict" };
        if (this.troubleOnCheck === "unknown-decision")
            return { ...this.#verdict, decision: "maybe" };
        if (this.#verdict.decision === "ask") {
            const ask = this.newAsk(String(body.agent ?? "fake-agent"), String(body.tool ?? ""), "", this.answerAsks ?? "waiting");
            return { ...this.#verdict, ask_id: ask.id };
        }
        return this.#verdict;
    }
    /** What each served operation answers (a table, so adding one is one line). */
    handlers = {
        "health.get": ({ query }) => this.health(query.get("nonce") ?? ""),
        "check.run": ({ body, response }) => this.check(body, response),
        "findings.recent": ({ query }) => this.findingsPage(Number(query.get("limit") ?? 20), Number(query.get("cursor") ?? 0)),
        "findings.get": ({ id }) => this.#findings.find((item) => item.id === id) ?? missing(),
        "approvals.waiting": () => this.page([...this.#held.values()].map(([a]) => a).filter((a) => a.state === "waiting")),
        "approvals.get": ({ id }) => this.#held.get(id)?.[0] ?? missing(),
        "settings.get": () => this.#settings,
        "settings.update": ({ body }) => this.updateSettings(body),
        "threats.status": () => ({ state: "synced" }),
        "threats.lookup": ({ query }) => ({ value: query.get("value") ?? "", found: false }),
        "permissions.request": ({ body }) => this.newAsk("fake-agent", String(body.capability ?? ""), String(body.what ?? "")),
        "permissions.requests": () => this.page(this.#asks),
        "shields.list": () => this.page(this.shields),
        "agents.list": () => this.page(this.agents),
    };
    health(nonce) {
        return { state: "on", api: API, engine_version: this.engineVersion, home: this.home, instance_id: this.instanceId,
            proof: nonce ? sign(this.key, nonce, this.port, this.instanceId) : null };
    }
    findingsPage(limit, offset) {
        const more = this.#findings.length > offset + limit;
        return { items: this.#findings.slice(offset, offset + limit), next_cursor: more ? String(offset + limit) : null };
    }
    updateSettings(body) {
        if (this.holdChanges)
            this.holdUnlessApproved("change protection settings", "settings.update", body);
        const change = Object.fromEntries(["mode", "block_severity"]
            .filter((name) => body[name] !== undefined && body[name] !== null).map((name) => [name, body[name]]));
        this.#settings = { ...this.#settings, ...change };
        return this.#settings;
    }
    newAsk(agent, capability, what = "", state = "waiting") {
        const ask = { id: "ask-" + hex(4), agent, capability, what, state, asked_at: Date.now() / 1000 };
        this.#asks.push(ask);
        return ask;
    }
    async answer(method, raw, token, body, response) {
        const url = new URL(raw, "http://127.0.0.1");
        for (const { route, pattern } of ROUTES) {
            const found = pattern.exec(url.pathname);
            if (!found || route.method !== method)
                continue;
            const scope = this.scope(token);
            this.calls.push([route.operation, scope]);
            this.admit(route, scope);
            const status = this.#failures.get(route.operation)?.shift();
            if (status)
                throw new Refused(status, status >= 500 ? "internal" : "invalid_request", `the fake engine answered ${status} on purpose`, status >= 500);
            const handler = this.handlers[route.operation];
            if (!handler)
                throw new Refused(501, "internal", `the fake engine does not serve ${route.operation}`);
            return [200, await handler({ id: found[1] ?? "", query: url.searchParams, body, response })];
        }
        throw new Refused(404, "not_found", `no v1 route ${method} ${url.pathname}`);
    }
    async reply(request, response) {
        const requestId = "fake-" + hex(4);
        const chunks = [];
        for await (const chunk of request)
            chunks.push(chunk);
        let status, answer;
        try {
            const text = Buffer.concat(chunks).toString("utf8");
            const token = request.headers["x-blackbox-token"];
            [status, answer] = await this.answer(request.method ?? "GET", request.url ?? "/", typeof token === "string" ? token : "", text ? JSON.parse(text) : {}, response);
            if (answer === undefined)
                return; // a late answer the test ended
        }
        catch (error) {
            if (error instanceof Held) {
                [status, answer] = [428, { approval: error.approval }];
            }
            else {
                const refused = error instanceof Refused ? error : new Refused(500, "internal", String(error));
                [status, answer] = [refused.status, { error: { code: refused.code, message: refused.message, request_id: requestId,
                            doc_url: `http://127.0.0.1:${this.port}/docs/errors/${refused.code}`, retryable: refused.retryable, details: {} } }];
            }
        }
        const data = Buffer.from(JSON.stringify(answer), "utf8");
        response.writeHead(status, { "content-type": "application/json", "content-length": data.length, "x-request-id": requestId });
        response.end(data);
    }
}

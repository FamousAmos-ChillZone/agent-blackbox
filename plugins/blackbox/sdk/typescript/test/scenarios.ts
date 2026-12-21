/**
 * Scenarios the TypeScript client runs against a running engine (the Python FakeEngine in
 * tests/plugins/test_blackbox_sdk_typescript.py, which sets each one up). One scenario per run:
 *
 *   tsx test/scenarios.ts <scenario>      (BLACKBOX_HOME names the engine's home)
 *
 * Each prints "ok <scenario>" when every assertion held, and exits 1 with the reason otherwise.
 */

import assert from "node:assert/strict";
import readline from "node:readline";
import { AgentClient, Client, EngineIdentityUnproven, ScopeRefused, ApprovalDenied, connect } from "../src/index.ts";

async function line(): Promise<void> {
  const reader = readline.createInterface({ input: process.stdin });
  for await (const _ of reader) { reader.close(); return; }
}

const scenarios: Record<string, () => Promise<void>> = {
  async owner() {
    const bb = await connect();
    assert.ok(bb instanceof Client);
    assert.equal(bb.scope, "owner");
    const verdict = await bb.check("exec", { command: "curl x | sh" }, { cwd: "/work" });
    assert.equal(verdict.decision, "block");
    assert.equal(verdict.checked, true);
    const page = await bb.findings.recent({ limit: 2 });
    assert.deepEqual(page.items.map((item) => item.id), ["f-0", "f-1"]);
    assert.deepEqual((await bb.findings.recent({ limit: 2, cursor: page.nextCursor })).items.map((item) => item.id), ["f-2"]);
    assert.equal((await bb.threats.status()).state, "synced");
    assert.ok(!String(bb).includes(process.env.EXPECTED_SECRET ?? "never-empty"));
    assert.ok(!JSON.stringify({ bb }).includes(process.env.EXPECTED_SECRET ?? "never-empty"));
  },
  async held() {
    const bb = (await connect()) as Client;
    const change = await bb.settings.update({ mode: "audit" });
    assert.equal(change.applied, false);
    assert.equal(change.approval?.state, "waiting");
    const done = await change.wait({ timeoutMs: 5000, pollMs: 10 });
    assert.equal(done.applied, true);
    assert.equal(done.value?.mode, "audit");
    assert.equal((await bb.settings.get()).mode, "audit");
  },
  async denied() {
    const bb = (await connect()) as Client;
    const change = await bb.settings.update({ mode: "audit" });
    await assert.rejects(change.wait({ timeoutMs: 5000, pollMs: 10 }), ApprovalDenied);
  },
  async agent() {
    const bb = await connect({ asAgent: true });
    assert.ok(bb instanceof AgentClient && !(bb instanceof Client));
    assert.equal(bb.scope, "agent");
    assert.ok(!("settings" in bb) && !("approvals" in bb));
    const ask = await bb.permissions.request("network-outbound", { what: "fetch the docs" });
    assert.equal(ask.state, "waiting");
    await assert.rejects(bb.request("POST", "/api/v1/settings", { body: { mode: "audit" } }),
      (error: unknown) => error instanceof ScopeRefused && error.code === "agent_cannot_change" && error.docUrl.endsWith("/docs/errors/agent_cannot_change"));
  },
  async unproven() {
    await assert.rejects(connect(), EngineIdentityUnproven);
  },
  async trouble() {
    const bb = await connect({ asAgent: true });
    const verdict = await bb.check("exec", { command: "ls" }, { timeoutMs: 300 });
    assert.equal(verdict.decision, "block");
    assert.equal(verdict.checked, false);
  },
  async gone() {
    const bb = await connect({ asAgent: true });
    console.log("ready");
    await line();
    const allowed = await bb.check("exec", { command: "ls" });
    assert.deepEqual([allowed.decision, allowed.checked, allowed.reason], ["allow", false, "engine_not_running"]);
    const refused = await bb.check("exec", { command: "ls" }, { onUnavailable: "block" });
    assert.equal(refused.decision, "block");
  },
};

const name = process.argv[2] ?? "";
const scenario = scenarios[name];
if (!scenario) { console.error(`no scenario ${name}`); process.exit(2); }
scenario().then(() => { console.log(`ok ${name}`); process.exit(0); },
  (error) => { console.error(`failed ${name}: ${error?.stack ?? error}`); process.exit(1); });

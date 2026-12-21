/**
 * The TypeScript FakeEngine as an engine target of the conformance suite
 * (tests/plugins/test_blackbox_sdk_conformance.py): it starts a fake, sets it up for one scenario, the
 * same way the suite sets up the Python fake, and is driven over stdin/stdout:
 *
 *   tsx test/serve.ts <scenario>     prints {"home": ..., "key": ...}; then on stdin:
 *     stop    stop answering (the engine went away); prints "stopped"
 *     state   prints {"calls": [[operation, scope], ...], "checked": [body, ...]}
 *     (end)   close the fake and remove its home
 *   tsx test/serve.ts --list         every scenario it can set up, one per line
 */

import readline from "node:readline";
import { FakeEngine, TROUBLES } from "../src/testing.ts";

type Setup = (fake: FakeEngine) => void | Promise<void>;
const block: Setup = (fake) => fake.scriptCheck({ decision: "block", reason: "verified threat", message: "stopped" });
const hold = (answer: "approved" | "denied"): Setup => (fake) => { fake.holdChanges = true; fake.answerHeld = answer; };
const ask = (answer: "allowed" | "denied"): Setup => (fake) => {
  fake.scriptCheck({ decision: "ask", reason: "needs the person" });
  fake.answerAsks = answer;
};
const nothing: Setup = () => {};

const SETUP: Record<string, Setup> = {
  owner_reads(fake) {
    block(fake);
    for (const number of [0, 1, 2]) fake.addFinding({ id: `f-${number}`, category: "dependency", severity: "high" });
  },
  held_approved: hold("approved"),
  held_denied: hold("denied"),
  agent_never_changes: nothing,
  unidentified_reads_nothing(fake) { fake.callersAreUnidentified = true; },
  unproven(fake) { fake.key = "not-the-key-in-the-file"; },
  gone: nothing,
  ...Object.fromEntries(TROUBLES.map((kind) => [`trouble_${kind.replaceAll("-", "_")}`, (fake: FakeEngine) => { fake.troubleOnCheck = kind; }])),
  agent_label_and_session: nothing,
  agent_guard_blocks: block,
  agent_guard_ask_allowed: ask("allowed"),
  agent_guard_ask_denied: ask("denied"),
  agent_fail_open_and_closed: nothing,
  agent_bad_names: nothing,
  connect_while_down: (fake) => fake.stop(),
  reads_retried_checks_never(fake) { fake.failNext("findings.recent", 2, 503); fake.failNext("check.run", 1, 503); },
};

const name = process.argv[2] ?? "";
if (name === "--list") { console.log(Object.keys(SETUP).sort().join("\n")); process.exit(0); }
const setup = SETUP[name];
if (!setup) { console.error(`no scenario ${name}`); process.exit(2); }
const fake = await FakeEngine.start();
await setup(fake);
console.log(JSON.stringify({ home: fake.home, key: fake.key }));
for await (const line of readline.createInterface({ input: process.stdin })) {
  if (line === "stop") { await fake.stop(); console.log("stopped"); }
  if (line === "state") console.log(JSON.stringify({ calls: fake.calls, checked: fake.checked }));
}
await fake.close();
process.exit(0);

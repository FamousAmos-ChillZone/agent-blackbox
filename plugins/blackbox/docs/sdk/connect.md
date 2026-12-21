# Connect

One call connects your program to Blackbox. There is no token to copy and nothing to paste.
Which call you make depends on who runs your code.

| Your code runs… | Call | You get |
|---|---|---|
| as the person's own program (a script, a tool, a companion app) | `connect()` | a `Client`, with **owner** scope |
| inside an agent (code the agent runs, a bot, a plugin) | `connect(as_agent=True)` | an `AgentClient`, with **agent** scope |

## Your own program

<!-- sample: python/connect_owner.py -->
```python
import blackbox_sdk

bb = blackbox_sdk.connect()
print("scope:", bb.scope)
print("protection:", bb.health().state)
```

<!-- sample: typescript/connect_owner.ts -->
```ts
import { connect } from "@umanitek/blackbox-sdk";

const bb = await connect();
console.log("scope:", bb.scope);
console.log("protection:", (await bb.health()).state);
```

<!-- output: connect_owner -->
```text
scope: owner
protection: on
```

The client reads the key file Blackbox wrote for the person's programs. Owner scope can read
everything and change settings. A change that makes protection weaker waits until the person
says yes.

If your program runs inside an agent's sandbox, Blackbox refuses it the key file. You then get
agent scope, even from `connect()`.

## Code an agent runs

<!-- sample: python/connect_agent.py -->
```python
import blackbox_sdk

bb = blackbox_sdk.connect(as_agent=True)
print("scope:", bb.scope)
verdict = bb.check("bash", {"command": "ls"})
print("decision:", verdict.decision)
```

<!-- sample: typescript/connect_agent.ts -->
```ts
import { connect } from "@umanitek/blackbox-sdk";

const bb = await connect({ asAgent: true });
console.log("scope:", bb.scope);
const verdict = await bb.check("bash", { command: "ls" });
console.log("decision:", verdict.decision);
```

<!-- output: connect_agent -->
```text
scope: agent
decision: allow
```

An agent client sends no secret at all. Blackbox works out which agent is asking from the
connection itself. Agent scope may check actions, read its own findings and ask for a
permission. It can never change anything, so an agent cannot loosen its own rules.

## How Blackbox is found

`connect()` looks in this order and stops at the first one that applies:

1. the `home` you pass, for example `connect(home="/path/to/blackbox-home")`;
2. the `BLACKBOX_HOME` environment variable;
3. Blackbox on port 9700, or on `port`, or on `BLACKBOX_PORT`. The client then checks that the
   home this answer names really belongs to that port.

Before an owner client sends its key, Blackbox must prove it is the engine written in that home.
A program that took the port cannot prove that, so it never sees the key.

## When it cannot connect

`connect()` raises an error you can catch. Every connection error is an `EngineUnavailable`.

| Error | What it means | What to do |
|---|---|---|
| `EngineNotRunning` | Blackbox is not running, or nothing answers | Start Blackbox, or carry on unchecked (see [Verdicts and failures](concepts.md)) |
| `EngineIdentityUnproven` | Something on the port could not prove it is Blackbox | Do not trust that port. Check what is running on it |
| `EngineTooOld` | Blackbox is older than this SDK needs | Update Blackbox to 1.10 or newer |
| `EngineTimeout` | Blackbox did not answer in time | Try again, or pass a longer `timeout` |

Each error has a `code`, a `message`, a `doc_url` (`docUrl` in TypeScript) and a `request_id`
(`requestId`). Quote the `request_id` when you report a problem.

When Blackbox restarts, its key changes. The client notices, reads the new key once and retries.

## Options

| Python | TypeScript | Default | What it does |
|---|---|---|---|
| `home` | `home` | found for you | which Blackbox home to use |
| `port` | `port` | 9700 | which port to ask |
| `as_agent` | `asAgent` | `False` | connect as code an agent runs |
| `timeout` (seconds) | `timeoutMs` (milliseconds) | 5 seconds | how long to wait for each answer |

## Async Python

Use `bb = await blackbox_sdk.connect_async()`. Every call then returns something to `await`,
with the same names. The TypeScript client is always async.

## Safety

- The key stays in memory. The client never writes it, logs it or puts it in an error, and
  printing the client does not show it.
- The client only talks to 127.0.0.1.

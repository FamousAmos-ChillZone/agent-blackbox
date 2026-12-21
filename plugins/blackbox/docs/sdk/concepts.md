# Verdicts and failures

## A verdict

Every `check()` returns a verdict. These are the fields you will use most:

| Field | What it holds |
|---|---|
| `decision` | `allow`, `flag`, `ask` or `block` (see below) |
| `checked` | `true` when Blackbox judged the action; `false` when it could not |
| `message` | a sentence for the person about what was found |
| `reason` | a short code for your program, when `checked` is `false` |
| `findings` | what Blackbox found: each has a `severity`, a `title`, a `tier` and `advice` |

## The four decisions

| Decision | What it means | What your program does |
|---|---|---|
| `allow` | Nothing was found | Go ahead |
| `flag` | Something is worth a look, but it is not blocked | Go ahead, and show the `message` |
| `ask` | The person must decide first | Wait. Do not run it now |
| `block` | Blackbox refuses this action | Do not run it. Show the `message` |

Handle `ask` in your code now. The engine will start sending it from `check()` in a later
release.

Each finding has a `tier`. A `verified` finding comes from Umanitek's checked threat graph, and
only verified rules may block. A `community` finding comes from the open community graph and
can only flag.

## When Blackbox cannot judge

Blackbox is built so that if it breaks, the agent keeps working. This is called **fail-open**.
The SDK keeps that promise, but it never pretends an action was checked when it was not.

| What happened | `decision` | `checked` |
|---|---|---|
| Blackbox judged it | its verdict | `true` |
| Blackbox is not running | `allow` (fail-open), or `block` if you pass `on_unavailable="block"` | `false` |
| Blackbox was reached but gave no proper answer (too late, an error, a broken reply) | `block` | `false` |

The last row is on purpose. When Blackbox was asked and did not answer properly, the safe choice
is to refuse.

If you want **fail-closed** (nothing runs unchecked), pass `on_unavailable="block"`
(`onUnavailable: "block"` in TypeScript).

## When Blackbox is not running at the start

`connect()` raises `EngineUnavailable` when there is no Blackbox to connect to. You decide what
that means for your program. This sample carries on (fail-open):

<!-- sample: python/fail_open.py -->
```python
import blackbox_sdk
from blackbox_sdk import errors

try:
    bb = blackbox_sdk.connect(as_agent=True)
except errors.EngineUnavailable as error:
    bb = None
    print("Blackbox is not available:", error.code)

if bb is None:
    print("Carrying on without a check.")
else:
    verdict = bb.check("bash", {"command": "ls"})
    print("decision:", verdict.decision)
```

<!-- sample: typescript/fail_open.ts -->
```ts
import { connect, EngineUnavailable, type AgentClient } from "@umanitek/blackbox-sdk";

let bb: AgentClient | null = null;
try {
  bb = await connect({ asAgent: true });
} catch (error) {
  if (!(error instanceof EngineUnavailable)) throw error;
  console.log("Blackbox is not available:", error.code);
}

if (bb === null) {
  console.log("Carrying on without a check.");
} else {
  const verdict = await bb.check("bash", { command: "ls" });
  console.log("decision:", verdict.decision);
}
```

<!-- output: fail_open -->
```text
Blackbox is not available: engine_not_running
Carrying on without a check.
```

For fail-closed, stop instead of carrying on.

## A check is a promise, not a wall

`check()` protects a program that asks first and then does what the answer says. It is
cooperative. It is not the thing that stops an agent.

- A program that skips the check, or ignores the answer, is not stopped by `check()`.
- What stops an agent is Blackbox itself: its hooks inside each agent and its sandbox around
  them. Those work whether or not anyone calls the SDK.
- So use `check()` to make your own program behave well and to explain decisions to the person.
  Do not build a security boundary on it.

## Who may do what

| Scope | Who has it | May | May never |
|---|---|---|---|
| owner | the person's own programs | read everything; tighten protection; ask for a weaker setting, which waits for the person's yes | skip the person's approval |
| agent | code an agent runs | check; read its own findings; ask for a permission | change anything |

Blackbox decides the scope, not your program. See [Connect](connect.md).

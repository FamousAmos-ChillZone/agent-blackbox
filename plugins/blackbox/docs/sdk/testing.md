# Test your code

The test engine is a small stand-in for Blackbox. It runs inside your test, needs no Blackbox
install, and never touches the real one. It speaks the same API, so code that works against it
works against Blackbox.

- Python: `from blackbox.testing import FakeEngine`
- TypeScript: `import { FakeEngine } from "@umanitek/blackbox/testing"`

## A test engine in action

<!-- sample: python/fake_engine.py -->
```python
from blackbox.models import Verdict
from blackbox.testing import FakeEngine

with FakeEngine() as engine:
    engine.script_check(Verdict(decision="block", message="Blocked by the test engine."))
    bb = engine.connect()
    print("check:", bb.check("bash", {"command": "ls"}).decision)

    engine.hold_changes = True
    engine.answer_held = "approved"
    change = bb.settings.update(mode="audit")
    print("held for the person:", change.approval.state)
    print("after the yes:", change.wait(timeout=5).value.mode)

    engine.fail_next("settings.get")
    print("read, retried once:", bb.settings.get().mode)
```

<!-- sample: typescript/fake_engine.ts -->
```ts
import { FakeEngine } from "@umanitek/blackbox/testing";
import type { Client } from "@umanitek/blackbox";

const engine = await FakeEngine.start();
try {
  engine.scriptCheck({ decision: "block", checked: true, message: "Blocked by the test engine." });
  const bb = (await engine.connect()) as Client;
  console.log("check:", (await bb.check("bash", { command: "ls" })).decision);

  engine.holdChanges = true;
  engine.answerHeld = "approved";
  const change = await bb.settings.update({ mode: "audit" });
  console.log("held for the person:", change.approval?.state);
  console.log("after the yes:", (await change.wait({ timeoutMs: 5000 })).value?.mode);

  engine.failNext("settings.get");
  console.log("read, retried once:", (await bb.settings.get()).mode);
} finally {
  await engine.close();
}
```

<!-- output: fake_engine -->
```text
check: block
held for the person: waiting
after the yes: audit
read, retried once: audit
```

## What you can set

| Python | TypeScript | What it does |
|---|---|---|
| `FakeEngine()` (a `with` block) | `await FakeEngine.start()` … `await engine.close()` | start it with a fresh home of its own, and remove it after |
| `engine.connect()` | `await engine.connect()` | a client connected to it (pass `as_agent=True` / `{ asAgent: true }` for agent scope) |
| `script_check(verdict)` | `scriptCheck(verdict)` | every check answers this verdict |
| `hold_changes = True` | `holdChanges = true` | every change waits for the person, as a weakening change does |
| `answer_held = "approved"` | `answerHeld = "approved"` | answer held changes at once, as if the person did (`"denied"` for no) |
| `fail_next(operation)` | `failNext(operation)` | the next call of that operation fails once, so you can test retries |
| `stop()` | `await stop()` | stop answering, as if Blackbox went away |

## What the test engine does not do

It answers checks with the verdict you script; it does not judge actions. Test your own logic
with it, not Blackbox's rules.

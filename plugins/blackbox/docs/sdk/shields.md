# Shields

A shield is one area of protection: **File Shield** keeps agents away from files and folders
the person protects, and **Network Shield** watches and limits what agents reach over the
network. `bb.shields` reads them, and, for File Shield, changes what is protected.

## List the shields

<!-- sample: python/guides/shields_list.py -->
```python
import blackbox

bb = blackbox.connect()

for shield in bb.shields.list().items:
    state = "on" if shield.enabled else "off"
    action = "blocks" if shield.blocking else "records only"
    print(f"{shield.name}: {state}, {action}")
```

<!-- sample: typescript/guides/shields_list.ts -->
```ts
import * as blackbox from "@umanitek/blackbox";

const bb = (await blackbox.connect()) as blackbox.Client;

for (const shield of (await bb.shields.list()).items) {
  const state = shield.enabled ? "on" : "off";
  const action = shield.blocking ? "blocks" : "records only";
  console.log(`${shield.name}: ${state}, ${action}`);
}
```

<!-- output: shields_list -->
```text
File Shield: on, blocks
```

| Python | TypeScript | What it does |
|---|---|---|
| `bb.shields.list()` | `bb.shields.list()` | every shield, on or off, blocking or recording only |
| `bb.shields.get(id)` | `bb.shields.get(id)` | one shield's card |
| `bb.shields.events(id)` | `bb.shields.events(id)` | a shield's report: what happened and what to do |

## File Shield

| Python | TypeScript | What it does |
|---|---|---|
| `bb.shields.files.protected()` | `bb.shields.files.protected()` | the files and folders protected from agents |
| `bb.shields.files.protect(path)` | `bb.shields.files.protect(path)` | protect one more item; this applies at once |
| `bb.shields.files.unprotect(path)` | `bb.shields.files.unprotect(path)` | stop protecting an item; this waits for the person |
| `bb.shields.files.refusals()` | `bb.shields.files.refusals()` | the latest times an agent was refused a protected item |
| `bb.shields.files.changes()` | `bb.shields.files.changes()` | changes inside protected items and watched folders, a page at a time |
| `bb.shields.files.sandbox()` | `bb.shields.files.sandbox()` | the operating system sandbox agents run in, and its layers |
| `bb.shields.files.open_in_sandbox(app)` | `bb.shields.files.openInSandbox(app)` | open an editor (Cursor or Windsurf) inside the sandbox |

Protecting more is never held: making protection stronger applies straight away. Protecting
less waits for the person, and comes back as a held change (see
[Permissions and approvals](permissions.md#held-changes)).

## Network Shield

| Python | TypeScript | What it does |
|---|---|---|
| `bb.shields.network.ssh()` | `bb.shields.network.ssh()` | SSH access, as Network Shield sees it |
| `bb.shields.network.freeze()` | `bb.shields.network.freeze()` | whether this machine is frozen |

Through the SDK, Network Shield can only be read. Freezing and unfreezing a machine stay with the
person, in Blackbox itself.

Every argument and field is in the [reference](reference/shields.md).

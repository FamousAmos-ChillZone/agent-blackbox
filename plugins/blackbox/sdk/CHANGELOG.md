# Blackbox engine SDK: changelog

Every change to the engine API contract (`openapi.json`) and to the clients (`python/`, `typescript/`), newest
first. Versioning:

- **The API** carries its major version in the path, `/api/v1`. Inside v1, changes are additive only: new
  routes, new optional fields, new event kinds a client ignores when it does not know them. A breaking change
  is `/api/v2`, and v1 stays for at least two engine minor releases.
- **The clients** use semantic versioning. Each release names the oldest engine it works with, and
  `connect()` checks it and says so in plain words.
- **Deprecation** is marked in the spec (`deprecated: true`), as a client warning that names the
  replacement, and here, at least one minor release before anything is removed.

Both packages are not yet published to PyPI or npm.

## 0.1.0 (unreleased)

Needs Blackbox 1.9.1 or newer (API v1): the version of the Blackbox tree it ships in, raised with it at
each release.

- Network Shield, for the companion app's screens: `FreezeStatus.auto_release_at` (when a freeze lifts by itself),
  `RemoteAccess.lock_active` (the remote lock in force now, as the helper measured it), and the automatic block's
  rules in `remote_settings` / `remoteSettings` (`failures`, `window_minutes`, `block_minutes`; a looser rule waits
  for the person). SSH access: the approvals in force (`SshAccessStatus.approved`: `SshApproval` fingerprint, kind,
  users, label, origin), when the keys were read (`keys_read_at`), `SshOrganisation.local_entries_allowed`,
  `SshKey.file`, each session's `remote_port`, `local_port`, `pid`, `started` and `fingerprint`, and a label when
  approving a key (`approve_key(..., label=)` / `approveKey(..., label)`). Remote access: the live `sessions`
  (`RemoteSession`: who, how, the key, the ports, since when, the processes in them), `recent` alerts, the
  per-minute `failed_timeline`, the remote `services` (`RemoteService`: id, label, on), the remote-control `apps`
  and `tunnels` (`RemoteTool`); and two owner changes that apply at once: `end_session(id)` / `endSession(id)` and
  `block_address(ip, minutes)` / `blockAddress(ip, minutes)`. The machine and its traffic: `SystemStatus` gains the
  CPU per core, load and core counts, `memory` (`MemoryUse`, swap included), each disk's sizes, the disks' read and
  write rates, `interfaces` (`NetworkInterface`), the process count and `battery` (`Battery`, null without one);
  `AppTraffic` gains `pid`, `blackbox`, bytes and rates; `AppConnection` gains `protocol`, bytes and rates,
  `dropped` and `cut`; `NetworkTraffic.threats`. The page's top: `overview()` (`NetworkOverview`: the protections in
  force, `blocking`, `helper`, `addons`, `enforcer` as `EnforcerStatus`, `graph` as `GraphState`, `top_blocked` and
  `alerts`) and `blocks(limit)` (the latest refused names, `BlockedName`). Exposure: `exposure()` (`ExposureView`:
  `ExposedListener` and `StartupItem` rows with their risk, why and `ProgramSignature`, and `TamperStatus`). Posture:
  `posture()` (`PostureView`: score, `PostureCheck` rows, fixes wanted and applied), `posture_fix(fix, apply)` /
  `postureFix` (undoing a wanted fix waits for the person), `posture_refresh()` / `postureRefresh`, and
  `tamper_guard(on)` / `tamperGuard` (off waits for the person).
- Jobs say how they are going and can be waited for: `Job.progress` (0 to 1, null when it can not tell) and
  `Job.message`; the engine's threats sync and agent rescan report what they are doing. `bb.jobs.wait(id,
  timeout=, poll_every=, max_poll=, on_progress=)` / `bb.jobs.wait(id, { timeoutMs, pollMs, maxPollMs, onProgress })`
  follows a job with a backoff (doubled up to 5 s), returns it done, raises its typed error when it failed, and returns
  it still running when the time passes; `bb.jobs.watch(...)` yields each new state (an async iterator in
  TypeScript, and from Python's `connect_async()`, each step off the event loop). Both test engines serve scripted jobs (`script_job` / `scriptJob`).
- Idempotency keys on changes: every change (every POST but a check) carries an `Idempotency-Key`, the one set by
  `with bb.idempotency_key(key):` / `bb.withIdempotencyKey(run, key)` or a fresh one. The engine answers a change
  sent again with its key with its FIRST outcome (`Idempotent-Replayed: true`, `Change.replayed`), applying it once.
  It refuses the key with another change (new code `idempotency_key_reused`, `IdempotencyKeyReused`, a kind of
  `InvalidRequest`), and keeps answers 10 minutes in memory: never a held 428, a 429 or a 5xx. An error from a change
  names its key (`idempotency_key` / `idempotencyKey`). Changes are still never retried for you. The spec declares the
  optional header on every change route. Both test engines keep keys the same way.
- Every request names its client: `Blackbox-Client: python/<version>` (`ts/<version>`) and a matching `User-Agent`,
  the connection proof's request included. The engine reads only that exact form and writes it into its audit of a
  conversation read and of an owner key used from an agent's process. The version is in `blackbox.transport` /
  `src/version.ts` (`VERSION`, still exported where it was).
- Reads wait as the engine asks: a retried read waits exactly the engine's `Retry-After`, and one that would wait
  past the new `retry_budget` / `retryBudgetMs` option (10 s) raises at once, with the wait in the error's
  `retry_after` / `retryAfter`. Without a named wait, each pause is a random wait up to the doubled backoff, capped
  at 4 s (full jitter). A `Retry-After` is read strictly: ASCII seconds up to a day, or an HTTP date; anything
  else is ignored, never an error. Both test engines' `fail_next` / `failNext` can send a `Retry-After`.

- The agents screen's instances and coverage (A3): `bb.agents.instances()` — the sessions running now, each followed
  by its sub-agents, or `state="ended"` for the history, newest first —, `bb.agents.instance(id)` and
  `bb.agents.coverage()` (owner only: each coding agent kind and whether Blackbox's hooks are in it). New records
  `AgentInstance` and `AgentCoverage`; neither carries a prompt's text, a process id, a full path or a sandbox
  profile. An agent's own client sees only its own instance and the sub-agents it started. Both test engines serve
  them.
- The agents screen's details: `bb.agents.instances()` takes the history's filters (`agent`, `project`, `since`,
  `until`, `outcome`) and, for the live view, `wait` with the page's `next_cursor` (a long-poll, at most 25 s);
  `bb.agents.actions(id)` is an instance's timeline (never a prompt's text), `bb.agents.profiles()` every agent home and
  what keeps the hooks from running there, `bb.agents.process(pid)` whose session a process is, its signer and its
  sandbox (the last two owner only). New records `AgentAction`, `AgentProfile` / `AgentProblem`, `AgentProcess`.

- Imported as `blackbox`: `import blackbox; bb = blackbox.connect()` in Python,
  `import * as blackbox from "@umanitek/blackbox"` in TypeScript. Install names `agent-blackbox` (PyPI) and
  `@umanitek/blackbox` (npm).

- `connect()` is the one connection rule. It finds the engine's home and, for every owner request, proves the
  connection with a signed challenge before anything secret goes on it; what goes is a bearer derived from the
  owner key, never the key itself. It talks to 127.0.0.1 only, and gives an owner `Client` or an `AgentClient` that holds no
  secret. It never raises because no engine is running: the client reports `running`, and its next call
  connects.
- Namespaces: `check`, `findings`, `settings`, `permissions` (with an agent's own asks), `approvals`
  (waiting, get), `agents`, `shields` (read only, with Network Shield's SSH and freeze views), `threats`,
  `jobs`. A change returns a `Change`, applied or held for the person, with `wait()`.
- `check()` follows the fail-open policy: an engine that is not there allows (or blocks, by choice); an
  engine that was reached and gave no verdict blocks — late, an error, a half-formed answer, or a connection
  that ended without one (`EngineConnectionLost`). It is cooperative, not a boundary.
- `bb.agent(name)`: checks labelled `custom:<name>` and a `guard` for plain and async calls.
- Typed client options (timeout, read retries, backoff, `on_unavailable`). Reads are retried, changes and
  checks never.
- Typed records generated from the engine (Python `models`, TypeScript `models.ts`) and the committed
  OpenAPI spec.
- One error hierarchy with stable codes, `doc_url` and `request_id`.
- A test engine in each language (`blackbox.testing.FakeEngine`, `@umanitek/blackbox/testing`),
  held to one conformance suite with both clients.
- `bb.events`: `read`, `stream` (iterable, resumable by `cursor`, `async for` in Python) and `on(kind, handler)`.
  A trimmed or reset log gives one `gap` event first, never a silent loss. Blackbox serves `/api/v1/events`
  from 1.10; both test engines serve it now.
- Python `AsyncClient`. Packages: `sdk/python/pyproject.toml` and the built `sdk/typescript/dist/`.

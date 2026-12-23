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

- The history export (owner only): `GET /api/v1/settings/history/export` (`settings.export_history`;
  `bb.settings.export_history(limit=, cursor=)` / `bb.settings.exportHistory({ limit, cursor })`) answers a page of
  `ExportedInstance` (at most 10, oldest first, with its `total`): each `instance` (an `AgentInstance`) and its
  `actions` (`AgentAction`, at most 500), as the dashboard's export holds them. It never carries a prompt's text: a
  kept prompt is read by its entry's `entry_id` with `agents.kept_prompt`, behind the person's switch.
- Deleting the kept prompt text (owner only): `POST /api/v1/settings/prompt-text/delete`
  (`settings.delete_prompt_text`; `bb.settings.delete_prompt_text()` / `deletePromptText()`) deletes every kept
  prompt text at once, answering a `PromptTextDeleted` with only `deleted` (how many entries lost their text); the
  state after is read with `agents.prompt_text`. It can not be undone; the timeline entries, the findings and the
  audit trail stay, and the delete writes one audit row there (how many entries, by whom, when; never any text).
- Whether community sharing is on, read only: `Settings.sharing_on` (the switch AND the person's consent in force,
  as the dashboard's Settings toggle reads it; null when the engine could not tell). Sharing is turned on or off only
  by the person: a `settings.update` naming `report`, `sharing`, `sharing_on`, `sharing_consent` or
  `consent` is refused (`invalid_request`, `param` the field) and changes nothing.
- The lookups and community sharing's own options in the settings (owner only): `Settings.discover`,
  `Settings.osv_lookup`, `Settings.community_sandbox` and `Settings.report_min_severity`, each also in
  `settings.update`. Switching `discover` or `osv_lookup` off waits for the person, and so does raising
  `report_min_severity` (it is also the floor built-in heuristic findings are flagged from, so a higher one flags
  less); lowering it applies at once, and sandbox mode applies at once either way (sharing itself stays the person's).
- The protected file paths in the settings (owner only): `Settings.protected_paths` and
  `Settings.default_protected_paths` (what a reset restores; read only). `settings.update` takes `protected_paths`, the
  WHOLE list (at most 100), which replaces the saved one: a list that only adds applies at once, one that drops any
  entry (an empty list included) waits for the person. `bb.settings.update(protected_paths=[...])` in Python.
- The detection categories in the settings (owner only): `Settings.categories` (each a `CategorySetting`: `key`,
  `enabled`, `min_severity`) and `Settings.category_labels` (each category's name on the screen, by key);
  `settings.update` takes `categories` (each a `CategoryChange`: `key` and the fields to change). Turning a category
  off, or raising the severity it flags from, waits for the person; a category there is none of is refused naming
  the field (`categories[0].key`). `bb.settings.update(categories=[...])` in Python; the TypeScript `update` takes it
  as it takes every field.
- `Finding.tool_call_id`: the one tool call a finding was met in ("" when its row names none), the same id
  an `ActivityEntry` names, so a finding can be tied to the entry of the call that set it off.
- An engine that is still starting says so: `engine_starting` (503, retryable, with a `Retry-After`), raised by
  both clients as `EngineStarting`, a kind of `EngineUnavailable`. The engine answers it while its saved settings
  are still being read (`settings.get`, `settings.update`) and when a health check asks for a signed proof before
  the engine has taken its port (for at most a minute after the start); `engine_unavailable` now means only that
  the engine could not do what was asked — a config file that can not be read or parsed, or a port never taken,
  answers it with the problem named.
- The overview (owner only): `GET /api/v1/overview` (`overview.get`; `bb.overview.get()` in both clients) answers an
  `Overview`: `today_checked` (the agent actions checked in the last 24 hours, counted exactly from the activity
  trail), `enforcer` (an `OverviewEnforcer`: `running` only while Network Shield's helper reports now, and its
  `blocked_total` and `firewall_dropped`), `items` (each an `OverviewHealthItem` with `message`, `what_to_do`, `red`
  and `kind`: the health items `blackbox status` prints) and `ruleset_age` (seconds since the threat ruleset was last
  synced; null when it never was).
- The activity trail (owner only): `GET /api/v1/activity` (`activity.recent`; `bb.activity.recent(limit=, cursor=)` /
  `bb.activity.recent({ limit, cursor })`) answers a page of `ActivityEntry`, newest first, with its `total`: `at`,
  `event`, `agent`, `tool`, `tool_call_id`, `decision`, `finding_count` and `findings` (each an `ActivityFinding`
  with its `title`). It reads the same trail as the dashboard's own activity list; texts are redacted on the way
  out, and an entry never holds a prompt, a tool's input or output, a command or a file's contents.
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

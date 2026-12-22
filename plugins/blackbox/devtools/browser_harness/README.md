# Browser harness — SDK security screens

A real-browser (Playwright) harness that drives the Blackbox dashboard's
security screens the way a person's browser does, so the DEC-302 permission
card is checked end to end against the live v1 API.

It is **manual tooling**, run by hand on a **test VM** — never on a person's own
Mac, and never in CI. It is not a pytest file and `scripts/run_tests.sh` does
not pick it up, so it is excluded from the default test run.

Checks map to `misc/sdk-card-browser-check.md`. This harness automates the
**read, routing and at-once (no-dialog) decisions** — steps 2, 3, 5 (Deny), 6,
7 and 8. The macOS **password-confirm** steps stay manual by design (a native
secure dialog): step 4 save, step 5's full "Allow for Claude Code" grant, and
step 7's "Stop it" confirm. The harness reports those as `SKIP` with a note.

## One-time setup (on the test VM)

Node 24 and the dashboard must be running (dashboard on `127.0.0.1:9700`).

```sh
cd plugins/blackbox/devtools/browser_harness
npm install                 # installs playwright (node_modules is git-ignored)
npx playwright install chromium
```

## Pair once, then run

Pairing needs the native macOS password dialog answered **once** at the VM
console (VNC). The session cookie is then kept in the local `.browser-profile/`
and reused by every later run.

```sh
node pair.mjs               # watch the VM console; type the VM password in the dialog
node permission-card.mjs    # runs steps 2,3,5(Deny),6,7,8 and prints pass/fail
node inspect.mjs            # optional: dump the live DOM structure + API paths
```

Failures drop a full-page screenshot in `screenshots/` (git-ignored).

## Pairing constraint (important)

The DEC-302 read-gate **intentionally refuses to pair an automation-driven
browser**. `agent_hooks/observe/asker.py` ties a pairing to the process holding
the connection, requires a signature-verified real browser with no agent in its
ancestry, and refuses any browser run "for a program to drive": `AUTOMATION_FLAGS`
(`--remote-debugging-port`/`-pipe`, `--headless`, `--enable-automation`,
Playwright's `--juggler-pipe`, …), a non-own profile (`PROFILE_FLAGS`, e.g.
`--user-data-dir`), and `AUTOMATION_VARIABLES`. There is no env/flag to allow it.

Playwright always trips this (custom `--user-data-dir` + automation), and so does
CDP/remote-debugging. The pairing prompt shows "a program may be driving it" and
the native password dialog never appears, so every read stays `401`.

**Consequence:** this harness cannot pair through the normal flow as-is. It needs
a *sanctioned* test-pairing affordance in the SDK (e.g. a test-only session-token
path, or a documented way to drive an already-paired real browser). The harness
is written to run every check the moment such a path exists — until then the
read/decision steps report blocked-on-pairing. Do **not** work around the gate by
injecting the session cookie/token: that defeats the very control under test.

## Notes

- `BB_DASH` overrides the dashboard URL (default `http://127.0.0.1:9700`).
- `BB_PROFILE` overrides the browser profile dir.
- Steps 5 and 6 need a **live ask** (an agent action such as `docker ps` in a
  sandboxed agent). With no ask present the harness reports `SKIP`, not `FAIL`.
- Keep screenshots and the profile local — they are not committed and may hold
  session state.

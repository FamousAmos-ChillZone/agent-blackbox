# Browser harness — SDK security screens

A real-browser (Playwright) harness that drives the Blackbox dashboard's
security screens the way a person's browser does, so the DEC-302 permission
card is checked end to end against the live v1 API.

It is **manual tooling, run by hand on a test VM** — never on a person's own
Mac, never in CI, and **never shipped in an install**. It is not a pytest file
and `scripts/run_tests.sh` does not pick it up, so it is excluded from the
default test run.

Checks map to `misc/sdk-card-browser-check.md`. The harness automates the
**read, routing and at-once (no-dialog) decisions** — steps 2, 3, 5 (Deny), 6,
7 and 8 — plus a gate-refusal proof. The macOS **password-confirm** steps stay
manual by design (a native secure dialog): step 4 save, step 5's full "Allow
for Claude Code" grant, and step 7's "Stop it" confirm. The harness reports
those as `SKIP` with a note.

## How it authorizes (DEC-308)

The DEC-302 read-gate **refuses to pair an automation-driven browser** by
design (`agent_hooks/observe/asker.py`: `AUTOMATION_FLAGS` / `PROFILE_FLAGS` /
`AUTOMATION_VARIABLES`), and there is **no product test-pairing path**
(DEC-308). So the harness does not pair. Instead, on the test VM, it reads the
owner change-key file and sends the derived owner bearer as `X-Blackbox-Token`
on the page's `/api` requests — exactly as Blackbox's own CLI does:

- file: `~/.hermes/blackbox/dashboard-change.key` (owner-only; override with
  `BB_CHANGE_KEY`),
- bearer: `HMAC-SHA256(key = <change token, utf-8-sig, stripped>, msg =
  "blackbox-bearer/v1")` (`engine/proof.py` `bearer_token`).

The card UI additionally gates on `/api/session` (the page shows the pairing
prompt while its session token is empty — `browser_pair.js`). A paired owner's
`/api/session` returns exactly that same owner bearer as its token, so the
harness supplies the page that value (derived from the owner key) for
`/api/session` too. This hands the page the **owner's own** credential so the
owner-authorized card renders — it does not weaken the gate (see the proof
below). Because of this, the harness runs **headless** over SSH, no console
needed. Exercising the real pairing UX stays a manual person/VNC step.

`gate-refusal.mjs` proves the control still holds: a browser **without** the
owner key gets an empty `/api/session` token and is refused (`401`). The harness
only ever supplies the owner's *own* bearer (from the key file on the VM) — it
never forges a credential it does not hold, and it never weakens the gate. The
derived bearer is a credential: the harness never logs it; don't either.

## One-time setup (on the test VM)

Node 24 and the dashboard must be running (dashboard on `127.0.0.1:9700`).

```sh
cd plugins/blackbox/devtools/browser_harness
npm install                 # installs playwright (node_modules is git-ignored)
npx playwright install chromium
```

## Run (on the test VM, as the owner)

```sh
node gate-refusal.mjs                 # proves an unpaired automation browser is refused (401)
BB_HEADLESS=1 node permission-card.mjs  # steps 2,3,5(Deny),6,7,8; prints pass/fail
node inspect.mjs                      # optional: dump the live DOM structure + API paths
```

Failures drop a full-page screenshot in `screenshots/` (git-ignored).

## Notes

- `BB_DASH` overrides the dashboard URL (default `http://127.0.0.1:9700`).
- `BB_CHANGE_KEY` overrides the owner key-file path; `BB_PROFILE` the profile
  dir; `BB_HEADLESS=1` runs headless.
- Steps 5 and 6 need a **live ask**, and a sandbox-permission ask is raised only
  when the post_tool_call hook sees a **real, canary-proven, agent-classified
  sandboxed run**'s refusal output (`agent_hooks/protect/sandbox_errors.py`) —
  not a bare `sandbox-exec`, and not a synthetic event. So there is no model-free
  way to raise one from the harness (confirmed; LES-321). Per DEC-308 (c): the
  harness does **not** spend on a model and the product gets **no** test-pairing
  or test-ask affordance — steps 5 and 6 stay `SKIP` unattended, and the harness
  is ready for any live ask. They are proven end to end in the **founder's own
  console session** (Claude Code signed in with their subscription, no key
  spend): a real sandboxed `docker ps` → **Deny** (applies at once) → the
  **held-back** line after repeated denies.
- Keep screenshots and the profile local — they are not committed and may hold
  session state.

# `agent_not_trusted`

Error class: `ScopeRefused` (Python: `blackbox.errors.ScopeRefused`).

Safe to retry as it is: no.

## What it means

The agent name your program used (`custom:<name>`, from `bb.agent(name)`) belongs to a different program, or has not been registered yet. Blackbox does not trust that name for this program.

## What to do

If the name is new, [register it](../protect-your-agent.md#first-register-the-name): your bot's own file makes one check under it with the owner's client, `blackbox.connect()`.

If the name belongs to another program, use a name of your own. If this is your program and it moved, the person can free the name, so that you can register it again, with `blackbox forget-agent` (or `bb.agents.forget(...)` from their own program); that waits for their yes.

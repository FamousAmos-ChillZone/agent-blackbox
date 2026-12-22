# `caller_unverified`

Error class: `ScopeRefused` (Python: `blackbox.errors.ScopeRefused`).

Safe to retry as it is: no.

## What it means

Blackbox could not tell whether the program asking is the person's own or one an agent started, because it could not read where the program came from (its parent processes). So it lets the program read, but not change anything.

## What to do

Run the change from a program the person started themselves, outside any agent's session (for example their terminal). Reads keep working as they are.

# `engine_starting`

Error class: `EngineStarting` (Python: `blackbox.errors.EngineStarting`). It is a kind of `EngineUnavailable`.

Safe to retry as it is: yes.

## What it means

Blackbox is running, but it is still starting: it has not read its saved settings yet, or not taken its port yet.
Nothing is wrong. This is not the same as `engine_unavailable`, which means Blackbox could not do what was asked.

## What to do

Wait the seconds the answer's `Retry-After` names (the error's `retry_after` / `retryAfter`), then ask again. A
screen should say "starting", not "down". The client's own read retries already wait and ask again.

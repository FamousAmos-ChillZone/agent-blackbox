<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# overview

Back to [the reference](README.md).

## `overview.get`

`GET /api/v1/overview`

Is this machine protected right now, and what Blackbox did today: the agent actions checked in the last 24 hours, Network Shield's enforcer (running only while its helper reports now; what it stopped), the health items `blackbox status` prints and how old the threat ruleset is (owner only). The threat graph's sync meter is not here: read it from threats.status.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [Overview](records.md#overview)

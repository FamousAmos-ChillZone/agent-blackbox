<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# check

Back to [the reference](README.md).

## `check.run`

`POST /api/v1/check`

Judge one action before it runs: allow, flag, ask or block.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified)
- **Changes Blackbox:** yes
- **Takes:** [CheckRequest](records.md#checkrequest)
- **Answers:** [Verdict](records.md#verdict)

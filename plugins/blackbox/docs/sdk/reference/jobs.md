<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# jobs

Back to [the reference](README.md).

## `jobs.get`

`GET /api/v1/jobs/{id}`

How a long call is going.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [Job](records.md#job)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

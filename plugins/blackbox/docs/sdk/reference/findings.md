<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# findings

Back to [the reference](README.md).

## `findings.get`

`GET /api/v1/findings/{id}`

One finding.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** [Finding](records.md#finding)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

## `findings.occurrence`

`GET /api/v1/findings/occurrences/{id}`

One finding occurrence; with include=conversation, the conversation around it, while the person's conversation-text switch allows this caller (owner only, every read audited first, never cached).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [FindingConversation](records.md#findingconversation)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `include` | query | no | text | conversation: the conversation text too. |

## `findings.recent`

`GET /api/v1/findings`

What Blackbox found, newest first (an agent sees only its own).

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `limit` | query | no | text | The most items to return (the engine caps it). |
| `cursor` | query | no | text | Where the previous page ended. |

## `findings.watch`

`GET /api/v1/findings/occurrences/{id}/watch`

A watch rule pre-filled from one stored finding (the host or package it names), computed by the engine from what it stored: the page never sends the finding back.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [WatchSuggestion](records.md#watchsuggestion)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

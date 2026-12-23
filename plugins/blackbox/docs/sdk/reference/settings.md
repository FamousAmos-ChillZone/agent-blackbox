<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# settings

Back to [the reference](README.md).

## `settings.delete_prompt_text`

`POST /api/v1/settings/prompt-text/delete`

Delete every kept prompt text now (it can not be undone; the timeline entries, the findings and the audit trail stay, and the delete writes one audit row: how many entries, by whom, when, never any text). The person's own data: it applies at once, as on the dashboard. The answer says only how many entries lost their text; the state after is read with agents.prompt_text.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Answers:** [PromptTextDeleted](records.md#prompttextdeleted)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

## `settings.export_history`

`GET /api/v1/settings/history/export`

The person's agent history to keep, a page at a time (at most 10 instances, oldest first, with total): each instance and its timeline, as the dashboard's export holds them, never a prompt's text (a kept prompt is read by its entry_id, agents.kept_prompt).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `limit` | query | no | text | The most items to return (the engine caps it). |
| `cursor` | query | no | text | Where the previous page ended. |

## `settings.get`

`GET /api/v1/settings`

The protection settings.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [Settings](records.md#settings)

## `settings.update`

`POST /api/v1/settings`

Change protection settings (lowering protection waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [SettingsChange](records.md#settingschange)
- **Answers:** [Settings](records.md#settings)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

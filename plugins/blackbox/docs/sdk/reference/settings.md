<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# settings

Back to [the reference](README.md).

## `settings.get`

`GET /api/v1/settings`

The protection settings.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [Settings](records.md#settings)

Example answer:

```json
{
  "auto_attach": false,
  "block_severity": "info",
  "conversation_text": "off",
  "conversation_text_until": 0,
  "history_days": 0,
  "mode": "audit",
  "notifications": {
    "details": false,
    "digest": false,
    "digest_minutes": 0,
    "enabled": false,
    "lifecycle": false,
    "muted_agents": [
      ""
    ],
    "per_minute": 0,
    "quiet_hours": "",
    "security": false,
    "watched": false
  },
  "record_prompt_text": false
}
```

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

Example answer:

```json
{
  "auto_attach": false,
  "block_severity": "info",
  "conversation_text": "off",
  "conversation_text_until": 0,
  "history_days": 0,
  "mode": "audit",
  "notifications": {
    "details": false,
    "digest": false,
    "digest_minutes": 0,
    "enabled": false,
    "lifecycle": false,
    "muted_agents": [
      ""
    ],
    "per_minute": 0,
    "quiet_hours": "",
    "security": false,
    "watched": false
  },
  "record_prompt_text": false
}
```

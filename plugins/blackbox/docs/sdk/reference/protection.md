<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# protection

Back to [the reference](README.md).

## `protection.get`

`GET /api/v1/protection`

Whether the person stopped Blackbox, and since when.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ProtectionState](records.md#protectionstate)

Example answer:

```json
{
  "since": 0,
  "stopped": false
}
```

## `protection.set`

`POST /api/v1/protection`

Stop Blackbox (that waits for the person) or turn protection back on (at once).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [ProtectionChange](records.md#protectionchange)
- **Answers:** [ProtectionState](records.md#protectionstate)

Example answer:

```json
{
  "since": 0,
  "stopped": false
}
```

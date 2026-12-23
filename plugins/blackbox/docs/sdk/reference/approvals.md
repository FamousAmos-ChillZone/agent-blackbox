<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# approvals

Back to [the reference](README.md).

## `approvals.answer`

`POST /api/v1/approvals/{id}/answer`

A companion app's signed answer to a held change: its paired key's proof, sent by the app the person paired.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [ApprovalAnswer](records.md#approvalanswer)
- **Answers:** [Approval](records.md#approval)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "body_sha256": "",
  "expires_at": 0,
  "id": "",
  "reasons": [
    ""
  ],
  "route": "",
  "state": "waiting",
  "summary": ""
}
```

## `approvals.challenge`

`POST /api/v1/approvals/{id}/challenge`

blackbox approve's first step: a one-time challenge for one held change, proved by root from the person's own terminal.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Answers:** [ApprovalChallenge](records.md#approvalchallenge)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "folder": "",
  "nonce": ""
}
```

## `approvals.confirm`

`POST /api/v1/approvals/{id}/confirm`

Its second step: the held change is approved only when root wrote the challenge.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Answers:** [Approval](records.md#approval)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "body_sha256": "",
  "expires_at": 0,
  "id": "",
  "reasons": [
    ""
  ],
  "route": "",
  "state": "waiting",
  "summary": ""
}
```

## `approvals.get`

`GET /api/v1/approvals/{id}`

One held change.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [Approval](records.md#approval)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "body_sha256": "",
  "expires_at": 0,
  "id": "",
  "reasons": [
    ""
  ],
  "route": "",
  "state": "waiting",
  "summary": ""
}
```

## `approvals.waiting`

`GET /api/v1/approvals`

Changes waiting for the person's confirmation.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "body_sha256": "",
      "expires_at": 0,
      "id": "",
      "reasons": [
        ""
      ],
      "route": "",
      "state": "waiting",
      "summary": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

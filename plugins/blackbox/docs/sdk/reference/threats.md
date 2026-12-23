<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# threats

Back to [the reference](README.md).

## `threats.accept_listing`

`POST /api/v1/threats/accept-listing`

Accept that verified records the DKG node listed before are gone (that waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Answers:** [ListingAccepted](records.md#listingaccepted)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "accepted": 0,
  "still_listed": 0
}
```

## `threats.lookup`

`GET /api/v1/threats/lookup`

What the threat graph says about one exact value.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ThreatMatch](records.md#threatmatch)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `value` | query | yes | text | A domain, an address or a package, exactly. |

Example answer:

```json
{
  "category": "",
  "found": false,
  "severity": "",
  "tier": "",
  "title": "",
  "value": ""
}
```

## `threats.rule`

`GET /api/v1/threats/rules/{id}`

What the verified threat graph says about one rule, by its identifier (a finding's rule id). The owner's only: a rule id would let an agent map the rules to probe them.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ThreatRule](records.md#threatrule)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "arg_shape": "",
  "category": "",
  "contributor": "",
  "danger_shape": "",
  "description": "",
  "ecosystem": "",
  "file_category": "",
  "fixed_version": "",
  "identifier": "",
  "ioc_type": "",
  "kind": "",
  "modified": "",
  "owasp": "",
  "package": "",
  "references": [
    ""
  ],
  "skill": "",
  "skill_version": "",
  "source_id": "",
  "sources": [
    ""
  ],
  "tier": "verified",
  "tool": "",
  "version": ""
}
```

## `threats.status`

`GET /api/v1/threats`

How current the local threat graph is.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ThreatStatus](records.md#threatstatus)

Example answer:

```json
{
  "community_rules": 0,
  "last_sync": 0,
  "state": "synced",
  "verified_rules": 0
}
```

## `threats.sync`

`POST /api/v1/threats/sync`

Bring the local threat graph up to date.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Answers:** [Job](records.md#job)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "error_code": "",
  "finished_at": 0,
  "id": "",
  "kind": "",
  "message": "",
  "progress": 0,
  "started_at": 0,
  "state": "running"
}
```

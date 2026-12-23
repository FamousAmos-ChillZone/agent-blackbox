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

## `threats.community`

`GET /api/v1/threats/community`

The community tier as this node holds it: its threats, those 2 or more reporters corroborate, the new ones of the last day, how many machines contribute, this node's standing with the graph and whether it shares. The owner's only.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [CommunityStats](records.md#communitystats)

## `threats.lookup`

`GET /api/v1/threats/lookup`

What the threat graph says about one exact value.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ThreatMatch](records.md#threatmatch)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `value` | query | yes | text | A domain, an address or a package, exactly. |

## `threats.rule`

`GET /api/v1/threats/rules/{id}`

What the verified threat graph says about one rule, by its identifier (a finding's rule id). The owner's only: a rule id would let an agent map the rules to probe them.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ThreatRule](records.md#threatrule)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

## `threats.status`

`GET /api/v1/threats`

How current the local threat graph is.

- **Who may call it:** the person's own programs (owner), code an agent runs (agent), any local program (unidentified)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ThreatStatus](records.md#threatstatus)

## `threats.sync`

`POST /api/v1/threats/sync`

Bring the local threat graph up to date.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Answers:** [Job](records.md#job)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

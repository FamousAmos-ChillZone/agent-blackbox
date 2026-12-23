<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# shields

Back to [the reference](README.md).

## `shields.addition`

`GET /api/v1/shields/{id}/addition`

Read an add-on's addition (it only reads); other query names are its own.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ShieldAddition](records.md#shieldaddition)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `name` | query | yes | text | Which. |

Example answer:

```json
{
  "data": {},
  "name": "",
  "provider": "",
  "shield": ""
}
```

## `shields.additions`

`GET /api/v1/shields/{id}/additions`

What add-ons serve on this shield, each with its query names and data schema.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "items": [
    {
      "judged": false,
      "method": "",
      "name": "",
      "params": [
        ""
      ],
      "provider": "",
      "schema": {}
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.change_addition`

`POST /api/v1/shields/{id}/addition`

Change through an add-on's addition (held when it weakens).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [AdditionChange](records.md#additionchange)
- **Answers:** [ShieldAddition](records.md#shieldaddition)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "data": {},
  "name": "",
  "provider": "",
  "shield": ""
}
```

## `shields.event`

`GET /api/v1/shields/{id}/event`

One event of a shield's report by its event_id, WHOLE: the person's request (asked) and the story that quotes it, while the person's conversation-text switch allows this caller (owner only, every read audited first, never cached); while sandbox mode is on, a Playground test's too, marked sandbox.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ShieldEvent](records.md#shieldevent)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `event` | query | yes | text | The event's event_id. |

Example answer:

```json
{
  "asked": "",
  "at": 0,
  "command": "",
  "event_id": "",
  "facts": [
    {
      "label": "",
      "mono": false,
      "value": ""
    }
  ],
  "identifier": "",
  "logo": "",
  "outcome": "",
  "sandbox": false,
  "session": {
    "agent": "",
    "end": "",
    "id": "",
    "model": "",
    "start": "",
    "status": "",
    "steps": 0
  },
  "severity": "",
  "story": "",
  "timeline": [
    {
      "at": 0,
      "label": "",
      "result": "",
      "this": false,
      "threat_titles": [
        ""
      ],
      "threats": [
        ""
      ],
      "tool": "",
      "type": ""
    }
  ],
  "title": "",
  "tool": "",
  "what_to_do": [
    ""
  ]
}
```

## `shields.events`

`GET /api/v1/shields/{id}/events`

A shield's local events report, newest first: what happened, what to do, the facts and the session's steps (never the person's request in a list); while sandbox mode is on, the Playground's tests too, merged by time, each marked sandbox (the owner only).

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "items": [
    {
      "asked": "",
      "at": 0,
      "command": "",
      "event_id": "",
      "facts": [
        {
          "label": "",
          "mono": false,
          "value": ""
        }
      ],
      "identifier": "",
      "logo": "",
      "outcome": "",
      "sandbox": false,
      "session": {
        "agent": "",
        "end": "",
        "id": "",
        "model": "",
        "start": "",
        "status": "",
        "steps": 0
      },
      "severity": "",
      "story": "",
      "timeline": [
        {
          "at": 0,
          "label": "",
          "result": "",
          "this": false,
          "threat_titles": [
            ""
          ],
          "threats": [
            ""
          ],
          "tool": "",
          "type": ""
        }
      ],
      "title": "",
      "tool": "",
      "what_to_do": [
        ""
      ]
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.files.changes`

`GET /api/v1/shields/file-shield/changes`

Real-time changes inside protected items and watched folders after a cursor, in order; next_cursor is where to read on.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `cursor` | query | no | text | Where the previous page ended. |

Example answer:

```json
{
  "items": [
    {
      "at": 0,
      "cursor": "",
      "item": "",
      "kind": "created",
      "path": "",
      "program": "",
      "scope": "protected"
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.files.open`

`POST /api/v1/shields/file-shield/sandbox/open`

Relaunch a GUI editor (cursor or windsurf) inside the sandbox.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [OpenInSandbox](records.md#openinsandbox)
- **Answers:** [SandboxOpened](records.md#sandboxopened)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "message": ""
}
```

## `shields.files.protect`

`POST /api/v1/shields/file-shield/protected`

Protect one more file or folder (at once); answers the protected list.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [ProtectRequest](records.md#protectrequest)
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "items": [
    {
      "built_in": false,
      "enforced": false,
      "exists": false,
      "hits": 0,
      "item": "",
      "kind": "file"
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.files.protected`

`GET /api/v1/shields/file-shield/protected`

The files and folders protected from agents: the person's own, then the built-in ones.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "built_in": false,
      "enforced": false,
      "exists": false,
      "hits": 0,
      "item": "",
      "kind": "file"
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.files.refusals`

`GET /api/v1/shields/file-shield/refusals`

The newest times an agent was refused a protected item, newest first.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `limit` | query | no | whole number | How many (at most 200; 50 when not given). |

Example answer:

```json
{
  "items": [
    {
      "agent": "",
      "at": 0,
      "decision": "",
      "instance": "",
      "item": "",
      "kind": "",
      "path": "",
      "route": "",
      "sub_agent": "",
      "tool": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.files.sandbox`

`GET /api/v1/shields/file-shield/sandbox`

The OS sandbox agents run in: its layers, agents, launchers and editors.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [SandboxStatus](records.md#sandboxstatus)

Example answer:

```json
{
  "agents": [
    {
      "commands": [
        ""
      ],
      "id": "",
      "launcher": false,
      "name": "",
      "protection": "sandboxed",
      "protection_note": "",
      "sandboxed": false
    }
  ],
  "apps": [
    {
      "id": "",
      "installed": false,
      "name": "",
      "note": ""
    }
  ],
  "coverage": [
    {
      "covered": false,
      "how": "",
      "launch": ""
    }
  ],
  "layers": [
    {
      "enforced": "yes",
      "layer": "",
      "note": ""
    }
  ],
  "on_path": false,
  "profile": "",
  "restart_note": "",
  "unavailable": ""
}
```

## `shields.files.unprotect`

`POST /api/v1/shields/file-shield/protected/remove`

Stop protecting a file or folder (that waits for the person); answers the protected list.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [ProtectRequest](records.md#protectrequest)
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "items": [
    {
      "built_in": false,
      "enforced": false,
      "exists": false,
      "hits": 0,
      "item": "",
      "kind": "file"
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.get`

`GET /api/v1/shields/{id}`

One shield.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ShieldStatus](records.md#shieldstatus)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "beta": false,
  "blocking": false,
  "claims": [
    ""
  ],
  "enabled": false,
  "id": "",
  "name": "",
  "options": [
    {
      "name": "",
      "values": [
        ""
      ]
    }
  ],
  "page": "",
  "problems": [
    ""
  ],
  "sections": [
    {
      "help": "",
      "rows": [
        {
          "icon": "",
          "logo": "",
          "state": "",
          "sub": "",
          "text": ""
        }
      ],
      "title": ""
    }
  ],
  "tagline": ""
}
```

## `shields.list`

`GET /api/v1/shields`

Every shield and whether it is on.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "beta": false,
      "blocking": false,
      "claims": [
        ""
      ],
      "enabled": false,
      "id": "",
      "name": "",
      "options": [
        {
          "name": "",
          "values": [
            ""
          ]
        }
      ],
      "page": "",
      "problems": [
        ""
      ],
      "sections": [
        {
          "help": "",
          "rows": [
            {
              "icon": "",
              "logo": "",
              "state": "",
              "sub": "",
              "text": ""
            }
          ],
          "title": ""
        }
      ],
      "tagline": ""
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.network.accept_list_size`

`POST /api/v1/shields/network-shield/lists/accept-size`

Accept a public list's new size (that waits for the person); answers every list.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [ListSizeAcceptance](records.md#listsizeacceptance)
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "items": [
    {
      "copy_date": "",
      "id": "",
      "name": "",
      "names": 0,
      "problem": "",
      "refused": false
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.network.approve_key`

`POST /api/v1/shields/network-shield/ssh/keys/approve`

Let a key that can log in here log in over SSH (that waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [SshKeyApproval](records.md#sshkeyapproval)
- **Answers:** [SshAccessStatus](records.md#sshaccessstatus)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "control": {
    "error": "",
    "fresh": false,
    "in_effect": false,
    "supported": false
  },
  "effective_level": "",
  "enabled": false,
  "freeze": {
    "frozen": false,
    "in_effect": false,
    "level": "",
    "organisation": "",
    "reason": "",
    "since": 0
  },
  "keys": [
    {
      "approved": false,
      "cert_authority": false,
      "comment": "",
      "fingerprint": "",
      "key_type": "",
      "user": ""
    }
  ],
  "keys_complete": false,
  "keys_reason": "",
  "keys_waiting": 0,
  "level": "",
  "levels": [
    ""
  ],
  "logins": [
    {
      "approved": false,
      "direction": "",
      "method": "",
      "program": "",
      "remote_ip": "",
      "user": ""
    }
  ],
  "organisation": {
    "level": "",
    "name": ""
  },
  "own_approvals": [
    ""
  ],
  "recent": [
    {
      "at": 0,
      "kind": "",
      "text": ""
    }
  ],
  "refused": "",
  "sessions": 0,
  "unreadable": [
    {
      "shown": "",
      "text": "",
      "why": ""
    }
  ]
}
```

## `shields.network.freeze`

`GET /api/v1/shields/network-shield/freeze`

Whether this machine is frozen.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** [FreezeStatus](records.md#freezestatus)

Example answer:

```json
{
  "frozen": false,
  "in_effect": false,
  "level": "",
  "organisation": "",
  "reason": "",
  "since": 0
}
```

## `shields.network.freeze_machine`

`POST /api/v1/shields/network-shield/freeze`

Freeze this machine now, at the trusted level: only approved SSH keys and the organisation's addresses stay reachable, and the person can lift it.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [Freeze](records.md#freeze)
- **Answers:** [FreezeStatus](records.md#freezestatus)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "frozen": false,
  "in_effect": false,
  "level": "",
  "organisation": "",
  "reason": "",
  "since": 0
}
```

## `shields.network.lists`

`GET /api/v1/shields/network-shield/lists`

The public blocklists Network Shield reads, and whether a new size waits for the person.

- **Who may call it:** the person's own programs (owner), the dashboard's read-only view, with less in each answer (viewer)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

Example answer:

```json
{
  "items": [
    {
      "copy_date": "",
      "id": "",
      "name": "",
      "names": 0,
      "problem": "",
      "refused": false
    }
  ],
  "next_cursor": "",
  "total": 0
}
```

## `shields.network.remote`

`GET /api/v1/shields/network-shield/remote`

Remote access to this machine: its lock, the automatic block, blocked addresses and failed logins.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [RemoteAccess](records.md#remoteaccess)

Example answer:

```json
{
  "auto_block": {
    "because": "",
    "in_force": false
  },
  "blocked": [
    {
      "ip": "",
      "reason": "",
      "until": 0
    }
  ],
  "brute_force": {
    "block_minutes": 0,
    "enabled": false,
    "failures": 0,
    "window_minutes": 0
  },
  "failed_logins": [
    {
      "count": 0,
      "ip": "",
      "last": 0,
      "users": [
        ""
      ]
    }
  ],
  "lock": false,
  "watching": false
}
```

## `shields.network.remote_settings`

`POST /api/v1/shields/network-shield/remote/settings`

Lock or unlock remote access, or switch the automatic block (unlocking and switching it off wait for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [RemoteSettingsChange](records.md#remotesettingschange)
- **Answers:** [RemoteLock](records.md#remotelock)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "blocked": [
    {
      "ip": "",
      "reason": "",
      "until": 0
    }
  ],
  "brute_force": {
    "block_minutes": 0,
    "enabled": false,
    "failures": 0,
    "window_minutes": 0
  },
  "lock": false
}
```

## `shields.network.remove_key`

`POST /api/v1/shields/network-shield/ssh/keys/remove`

Remove a key from one user's authorized-keys file (the system protection helper does it).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [SshKeyRemoval](records.md#sshkeyremoval)
- **Answers:** [SshKeyRemovalRequested](records.md#sshkeyremovalrequested)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "requested": false
}
```

## `shields.network.ssh`

`GET /api/v1/shields/network-shield/ssh`

SSH access as Network Shield sees it.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [SshAccessStatus](records.md#sshaccessstatus)

Example answer:

```json
{
  "control": {
    "error": "",
    "fresh": false,
    "in_effect": false,
    "supported": false
  },
  "effective_level": "",
  "enabled": false,
  "freeze": {
    "frozen": false,
    "in_effect": false,
    "level": "",
    "organisation": "",
    "reason": "",
    "since": 0
  },
  "keys": [
    {
      "approved": false,
      "cert_authority": false,
      "comment": "",
      "fingerprint": "",
      "key_type": "",
      "user": ""
    }
  ],
  "keys_complete": false,
  "keys_reason": "",
  "keys_waiting": 0,
  "level": "",
  "levels": [
    ""
  ],
  "logins": [
    {
      "approved": false,
      "direction": "",
      "method": "",
      "program": "",
      "remote_ip": "",
      "user": ""
    }
  ],
  "organisation": {
    "level": "",
    "name": ""
  },
  "own_approvals": [
    ""
  ],
  "recent": [
    {
      "at": 0,
      "kind": "",
      "text": ""
    }
  ],
  "refused": "",
  "sessions": 0,
  "unreadable": [
    {
      "shown": "",
      "text": "",
      "why": ""
    }
  ]
}
```

## `shields.network.ssh_settings`

`POST /api/v1/shields/network-shield/ssh/settings`

Set SSH access's level (lowering it waits for the person) or remove stored approvals not in force.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [SshSettingsChange](records.md#sshsettingschange)
- **Answers:** [SshAccessStatus](records.md#sshaccessstatus)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "control": {
    "error": "",
    "fresh": false,
    "in_effect": false,
    "supported": false
  },
  "effective_level": "",
  "enabled": false,
  "freeze": {
    "frozen": false,
    "in_effect": false,
    "level": "",
    "organisation": "",
    "reason": "",
    "since": 0
  },
  "keys": [
    {
      "approved": false,
      "cert_authority": false,
      "comment": "",
      "fingerprint": "",
      "key_type": "",
      "user": ""
    }
  ],
  "keys_complete": false,
  "keys_reason": "",
  "keys_waiting": 0,
  "level": "",
  "levels": [
    ""
  ],
  "logins": [
    {
      "approved": false,
      "direction": "",
      "method": "",
      "program": "",
      "remote_ip": "",
      "user": ""
    }
  ],
  "organisation": {
    "level": "",
    "name": ""
  },
  "own_approvals": [
    ""
  ],
  "recent": [
    {
      "at": 0,
      "kind": "",
      "text": ""
    }
  ],
  "refused": "",
  "sessions": 0,
  "unreadable": [
    {
      "shown": "",
      "text": "",
      "why": ""
    }
  ]
}
```

## `shields.network.system`

`GET /api/v1/shields/network-shield/system`

The machine now: CPU, memory, disks and uptime.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [SystemStatus](records.md#systemstatus)

Example answer:

```json
{
  "cpu_percent": 0,
  "disks": [
    {
      "mount": "",
      "percent": 0
    }
  ],
  "memory_percent": 0,
  "taken_at": 0,
  "uptime_seconds": 0
}
```

## `shields.network.traffic`

`GET /api/v1/shields/network-shield/traffic`

Which programs talk to the internet now, and how fast.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [NetworkTraffic](records.md#networktraffic)

Example answer:

```json
{
  "apps": [
    {
      "agent": "",
      "connections": [
        {
          "direction": "out",
          "local": false,
          "remote_ip": "",
          "remote_port": 0,
          "threat": ""
        }
      ],
      "name": ""
    }
  ],
  "available": false,
  "local_rate_in": 0,
  "local_rate_out": 0,
  "rate_in": 0,
  "rate_out": 0,
  "reason": "",
  "taken_at": 0
}
```

## `shields.network.unapprove_key`

`POST /api/v1/shields/network-shield/ssh/keys/unapprove`

Take back the person's own approval of a key (at once).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [SshKeyChoice](records.md#sshkeychoice)
- **Answers:** [SshAccessStatus](records.md#sshaccessstatus)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "control": {
    "error": "",
    "fresh": false,
    "in_effect": false,
    "supported": false
  },
  "effective_level": "",
  "enabled": false,
  "freeze": {
    "frozen": false,
    "in_effect": false,
    "level": "",
    "organisation": "",
    "reason": "",
    "since": 0
  },
  "keys": [
    {
      "approved": false,
      "cert_authority": false,
      "comment": "",
      "fingerprint": "",
      "key_type": "",
      "user": ""
    }
  ],
  "keys_complete": false,
  "keys_reason": "",
  "keys_waiting": 0,
  "level": "",
  "levels": [
    ""
  ],
  "logins": [
    {
      "approved": false,
      "direction": "",
      "method": "",
      "program": "",
      "remote_ip": "",
      "user": ""
    }
  ],
  "organisation": {
    "level": "",
    "name": ""
  },
  "own_approvals": [
    ""
  ],
  "recent": [
    {
      "at": 0,
      "kind": "",
      "text": ""
    }
  ],
  "refused": "",
  "sessions": 0,
  "unreadable": [
    {
      "shown": "",
      "text": "",
      "why": ""
    }
  ]
}
```

## `shields.network.unblock`

`POST /api/v1/shields/network-shield/remote/unblock`

Unblock an address the automatic block blocked (that waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [AddressUnblock](records.md#addressunblock)
- **Answers:** [RemoteLock](records.md#remotelock)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "blocked": [
    {
      "ip": "",
      "reason": "",
      "until": 0
    }
  ],
  "brute_force": {
    "block_minutes": 0,
    "enabled": false,
    "failures": 0,
    "window_minutes": 0
  },
  "lock": false
}
```

## `shields.network.unfreeze`

`POST /api/v1/shields/network-shield/freeze/lift`

Lift this machine's freeze: the person's own yes (that waits for them) or the organisation's release code.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [Unfreeze](records.md#unfreeze)
- **Answers:** [FreezeStatus](records.md#freezestatus)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "frozen": false,
  "in_effect": false,
  "level": "",
  "organisation": "",
  "reason": "",
  "since": 0
}
```

## `shields.settings`

`GET /api/v1/shields/{id}/settings`

One shield's settings form, as Settings draws it, and its saved values.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ShieldSettingsForm](records.md#shieldsettingsform)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

Example answer:

```json
{
  "enabled": false,
  "fields": [
    {
      "guards_key_places": false,
      "help": "",
      "key": "",
      "kind": "toggle",
      "label": "",
      "options": [
        {
          "id": "",
          "logo": "",
          "name": "",
          "note": "",
          "status": ""
        }
      ],
      "pattern": ""
    }
  ],
  "id": "",
  "problems": [
    ""
  ],
  "unreadable": [
    {
      "option": "",
      "shown": "",
      "text": "",
      "why": ""
    }
  ],
  "values": [
    {
      "key": "",
      "values": [
        ""
      ]
    }
  ]
}
```

## `shields.update_settings`

`POST /api/v1/shields/{id}/settings`

Switch a shield on or off and change its settings (turning protection down waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [ShieldSettingsChange](records.md#shieldsettingschange)
- **Answers:** [ShieldSettingsForm](records.md#shieldsettingsform)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

Example answer:

```json
{
  "enabled": false,
  "fields": [
    {
      "guards_key_places": false,
      "help": "",
      "key": "",
      "kind": "toggle",
      "label": "",
      "options": [
        {
          "id": "",
          "logo": "",
          "name": "",
          "note": "",
          "status": ""
        }
      ],
      "pattern": ""
    }
  ],
  "id": "",
  "problems": [
    ""
  ],
  "unreadable": [
    {
      "option": "",
      "shown": "",
      "text": "",
      "why": ""
    }
  ],
  "values": [
    {
      "key": "",
      "values": [
        ""
      ]
    }
  ]
}
```

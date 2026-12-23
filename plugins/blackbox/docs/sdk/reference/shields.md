<!-- Generated from plugins/blackbox/sdk/openapi.json by build.py: do not edit by hand. -->

# shields

Back to [the reference](README.md).

## `shields.event`

`GET /api/v1/shields/{id}/event`

One event of a shield's report by its event_id, WHOLE: the person's request (asked) and the story that quotes it, while the person's conversation-text switch allows this caller (owner only, every read audited first, never cached).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ShieldEvent](records.md#shieldevent)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |
| `event` | query | yes | text | The event's event_id. |

## `shields.events`

`GET /api/v1/shields/{id}/events`

A shield's local events report, newest first: what happened, what to do, the facts and the session's steps (never the person's request in a list).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

## `shields.files.changes`

`GET /api/v1/shields/file-shield/changes`

Real-time changes inside protected items and watched folders after a cursor, in order; next_cursor is where to read on.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `cursor` | query | no | text | Where the previous page ended. |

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

## `shields.files.protected`

`GET /api/v1/shields/file-shield/protected`

The files and folders protected from agents: the person's own, then the built-in ones.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

## `shields.files.refusals`

`GET /api/v1/shields/file-shield/refusals`

The newest times an agent was refused a protected item, newest first.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `limit` | query | no | text | How many (at most 200; 50 when not given). |

## `shields.files.sandbox`

`GET /api/v1/shields/file-shield/sandbox`

The OS sandbox agents run in: its layers, agents, launchers and editors.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [SandboxStatus](records.md#sandboxstatus)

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

## `shields.get`

`GET /api/v1/shields/{id}`

One shield.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ShieldStatus](records.md#shieldstatus)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

## `shields.list`

`GET /api/v1/shields`

Every shield and whether it is on.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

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

## `shields.network.block_address`

`POST /api/v1/shields/network-shield/remote/block`

Refuse an address inbound for some minutes (at once: it only protects more); answers the remote lock.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [AddressBlock](records.md#addressblock)
- **Answers:** [RemoteLock](records.md#remotelock)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

## `shields.network.blocks`

`GET /api/v1/shields/network-shield/blocks`

The latest names the helper refused, newest first.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `limit` | query | no | text | How many (at most 300; 100 when not given). |

## `shields.network.end_session`

`POST /api/v1/shields/network-shield/remote/sessions/end`

End a live remote session (the system protection helper ends it; at once: it only protects more).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Takes:** [SessionEnd](records.md#sessionend)
- **Answers:** [SessionEndRequested](records.md#sessionendrequested)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

## `shields.network.exposure`

`GET /api/v1/shields/network-shield/exposure`

What is exposed on this machine: what listens for connections, what starts by itself, and the tamper look.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ExposureView](records.md#exposureview)

## `shields.network.freeze`

`GET /api/v1/shields/network-shield/freeze`

Whether this machine is frozen.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [FreezeStatus](records.md#freezestatus)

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

## `shields.network.lists`

`GET /api/v1/shields/network-shield/lists`

The public blocklists Network Shield reads, and whether a new size waits for the person.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** object

## `shields.network.overview`

`GET /api/v1/shields/network-shield/overview`

The page's top: the protections in force, the system protection helper's report, the threat graph's state, the busiest refused names and the shield's alerts.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [NetworkOverview](records.md#networkoverview)

## `shields.network.posture`

`GET /api/v1/shields/network-shield/posture`

How well this machine is set up: the score, each check and the fixes wanted and applied.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [PostureView](records.md#postureview)

## `shields.network.posture_fix`

`POST /api/v1/shields/network-shield/posture/fix`

Ask for a one-click fix (at once) or its undo (undoing a wanted fix waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [PostureFix](records.md#posturefix)
- **Answers:** [PostureFixes](records.md#posturefixes)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

## `shields.network.posture_refresh`

`POST /api/v1/shields/network-shield/posture/refresh`

Ask the system protection helper for a fresh posture look (at once).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes
- **Answers:** [PostureRefreshRequested](records.md#posturerefreshrequested)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

## `shields.network.remote`

`GET /api/v1/shields/network-shield/remote`

Remote access to this machine: its lock, the automatic block, blocked addresses and failed logins.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [RemoteAccess](records.md#remoteaccess)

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

## `shields.network.ssh`

`GET /api/v1/shields/network-shield/ssh`

SSH access as Network Shield sees it.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [SshAccessStatus](records.md#sshaccessstatus)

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

## `shields.network.system`

`GET /api/v1/shields/network-shield/system`

The machine now: CPU, memory, disks and uptime.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [SystemStatus](records.md#systemstatus)

## `shields.network.tamper_guard`

`POST /api/v1/shields/network-shield/tamper-guard`

Switch the tamper guard on (at once) or off (while it is on, that waits for the person).

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** yes; it may be held until the person says yes (answer 428)
- **Takes:** [TamperGuardChange](records.md#tamperguardchange)
- **Answers:** [TamperGuardState](records.md#tamperguardstate)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `Idempotency-Key` | header | no | text | Sent again with the same key, the same change answers its first outcome (marked Idempotent-Replayed: true) and is applied once; kept 10 minutes. |

## `shields.network.traffic`

`GET /api/v1/shields/network-shield/traffic`

Which programs talk to the internet now, and how fast.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [NetworkTraffic](records.md#networktraffic)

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

## `shields.settings`

`GET /api/v1/shields/{id}/settings`

One shield's settings form, as Settings draws it, and its saved values.

- **Who may call it:** the person's own programs (owner)
- **Changes Blackbox:** no, it only reads
- **Answers:** [ShieldSettingsForm](records.md#shieldsettingsform)

| Parameter | In | Required | Type | What it is |
|---|---|---|---|---|
| `id` | path | yes | text |  |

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

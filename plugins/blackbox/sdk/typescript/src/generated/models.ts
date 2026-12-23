// The engine SDK's records and route scopes, as the TypeScript client receives them.
//
// GENERATED from the engine's public records and route table (plugins/blackbox/engine) by
// `python -m plugins.blackbox.engine.contract`. Do not edit: change the source and regenerate.

/** The engine's coarse health, readable by any local program: on, degraded or off, what it serves and where its home is. ``proof`` answers a ``nonce`` (the client's check that it is the recorded engine). */
export interface Health {
  /** on when the engine answered; off when the client found no engine answering; degraded is in the contract but never sent today. */ state: "on" | "degraded" | "off" | (string & {});
  /** The API version the engine serves, such as v1. */ api?: string;
  /** The Blackbox engine's version number. */ engine_version?: string;
  /** The path of the Blackbox home folder this engine serves. */ home?: string;
  /** A random id for this run of the engine; it changes every time the engine starts. */ instance_id?: string;
  /** Hex HMAC-SHA256 over the proof context, your nonce, the engine's port and instance_id, under a key derived from the owner key; null with no nonce. */ proof?: string | null;
}

/** One thing Blackbox found in an action: what kind, how severe, which rule tier, and what to do. */
export interface Finding {
  /** The threat's identifier; every time the same threat is met shares it (see occurrence for one sighting). */ id: string;
  /** What kind of threat it is, such as injection, escalation, dependency, fileaccess or skill. */ category: string;
  /** How serious it is, from least to most: info, low, medium, high or critical. */ severity: "info" | "low" | "medium" | "high" | "critical" | (string & {});
  /** A short human-readable name for what was found. */ title?: string;
  /** Which rules matched: verified (Umanitek's checked graph; may block), community (only flags), heuristic (a built-in guess), custom (a rule on this machine) or local (Blackbox's own checks). */ tier?: "verified" | "community" | "heuristic" | "custom" | "local" | (string & {});
  /** True when the verified threat graph confirms it; only confirmed findings may block. */ confirmed?: boolean;
  /** The name of the agent's tool whose call the finding was met in; empty when none. */ tool?: string;
  /** The threat record's type, such as malware, vulnerability, historical or flag-only; null when unset. */ kind?: string | null;
  /** The id of the graph rule that matched; empty for a built-in check and for any caller but the owner. */ rule?: string;
  /** What the agent can do instead, written by Blackbox for its own rules; empty when there is nothing to add. */ advice?: string;
  /** When it was found, in seconds since 1970 (UTC); null when the record has no time. */ at?: number | null;
  /** The agent that made the call, such as claude-code or hermes. */ agent?: string;
  /** The workspace the finding's row belongs to (for a Hermes row, the Hermes home); the agent's working folder is in folder. */ project?: string;
  /** The exact value that matched, with secrets removed and cut to 512 characters. */ matched?: string;
  /** The line of evidence around the match, with secrets removed and cut to 2,000 characters. */ evidence?: string;
  /** The detector's small extra facts as text pairs, with secrets removed (at most 32). */ fields?: Record<string, string>;
  /** The key a screen groups by: one threat, however many detector rows share it. */ key?: string;
  /** In a verdict, true when this finding is a reason the call is blocked. */ blocking?: boolean;
  /** Which of the rows sharing a key stands for the threat on screen; the highest wins. */ rank?: number;
  /** The hook event it was met in, such as pre_tool_call. */ event?: string;
  /** What the hook decided, block or flag; empty for older records. */ decision?: string;
  /** Where an injection was met: in-fetched-page, in-tool-output, in-user-prompt or in-skill; empty otherwise. */ found_in?: string;
  /** The agent session the call belonged to; empty when unknown. */ session?: string;
  /** The folder the agent was working in; empty when unknown. */ folder?: string;
  /** True when an install that had already happened set it off. */ after_install?: boolean;
  /** This one sighting's id (128 random bits, hex); empty in records written before it existed. */ occurrence?: string;
  /** Where the rule came from: public, community, heuristic, custom, llm (the AI reviewer), secret, engine or helper; empty for any caller but the owner. */ source?: "public" | "community" | "heuristic" | "custom" | "llm" | "secret" | "engine" | "helper" | "" | (string & {});
  /** The named agent inside its host program (agent is the host); empty when none is named. */ host_agent?: string;
  /** The id of the one tool call it was met in; empty when the record names none. */ tool_call_id?: string;
}

/** Blackbox's judgement of one action. ``checked`` is False when the engine could not judge it (the client then applies its fail-open policy); ``ask_id`` names the question put to the person. */
export interface Verdict {
  /** What to do with the action: allow it, flag it (run it but report) or block it; ask is in the contract but not sent yet. */ decision: "allow" | "flag" | "ask" | "block" | (string & {});
  /** False when the engine could not judge the action; your client's fail-open policy then decides. */ checked?: boolean;
  /** Why, in a few words: the first finding's title; empty when nothing was found. */ reason?: string;
  /** The words to show the agent or person about this verdict; empty when there is nothing to say. */ message?: string;
  /** Every finding behind the decision; empty when the action is clean. */ findings?: readonly Finding[];
  /** True when a local override on this machine turned a block into a flag. */ overridden?: boolean;
  /** Reserved for an ask decision: the engine does not send ask yet, so this is always null today. */ ask_id?: string | null;
  /** A help page about this verdict; empty when there is none. */ doc_url?: string;
}

/** An action to judge: the tool and its arguments as the agent would run it. ``args`` is the one free-form object in the contract, because every tool has its own arguments. ``agent`` is the label a developer's own agent gives itself (always ``custom:<name>``; the engine binds it to the calling program on first use and never lets it name a catalogue agent). */
export interface CheckRequest {
  /** The name of the tool the agent wants to call. */ tool: string;
  /** The tool's arguments exactly as the agent would pass them, as a JSON object. */ args?: Record<string, unknown>;
  /** The folder the action would run in; empty when it has none. */ cwd?: string;
  /** Your own agent's label, always custom:<name>; null to be judged as the calling program. */ agent?: string | null;
}

/** One answer a person is offered for an ask, in the words every client shows: ``once``, ``agent`` (this agent type), ``all`` (every agent) or ``deny``. */
export interface AskChoice {
  /** The answer: once (this time only), agent (this agent type), all (every agent) or deny. */ choice: "once" | "agent" | "all" | "deny" | (string & {});
  /** The words to show the person for this answer. */ label?: string;
}

/** An agent asked for a permission it does not have; the person answers it. ``detail`` is text the person must read before answering (empty for most). ``answers`` are the ones to offer, ``default`` the one to suggest, and ``project_choice`` the project a lasting allow (``agent``, ``all``) may be kept to ("" when none). The OWNER's alone ("" for an agent reading or opening its own ask): the permission's ``name`` and what allowing it can ``cost``, the asker's product name (``agent_name``), the ``project`` it asked in and File Shield's sentence for the person (``text``: "Codex in ~/shop wants to use Docker.", the host or item asked for quoted and capped). */
export interface Ask {
  /** The ask's id; send it back with the person's answer. */ id: string;
  /** The agent that asked for the permission. */ agent: string;
  /** The permission the agent wanted but does not have. */ capability: string;
  /** What the agent was doing when it asked; empty when it did not say. */ what?: string;
  /** Where the ask stands: waiting for the person, allowed or denied (expired is in the contract but never set today). */ state?: "waiting" | "allowed" | "denied" | "expired" | (string & {});
  /** When the agent asked, in seconds since 1970 (UTC). */ asked_at?: number;
  /** The sentence the person should read before answering; empty when there is none. */ detail?: string;
  /** The answers to offer the person, each with its words. */ answers?: readonly AskChoice[];
  /** The answer to suggest (once, agent, all or deny); empty when none is suggested. */ default?: string;
  /** The project a lasting allow (agent or all) may be kept to; empty when none. */ project_choice?: string;
  /** The permission's plain name; empty for any caller but the owner. */ name?: string;
  /** What allowing it can cost the person; empty for any caller but the owner. */ cost?: string;
  /** The asking agent's product name; empty for any caller but the owner. */ agent_name?: string;
  /** The project the agent asked in; empty for any caller but the owner. */ project?: string;
  /** The sentence for the person about the ask, the asked item quoted and capped; empty for any caller but the owner. */ text?: string;
}

/** What an agent asks for: one capability, what it is for, and why. */
export interface AskRequest {
  /** The permission the agent asks for. */ capability: string;
  /** What the agent wants it for; empty when it does not say. */ what?: string;
  /** Why the agent needs it, in its own words; empty when it does not say. */ reason?: string;
}

/** The person's answer to an ask: allow this ``once``, for this ``agent`` type, for ``all`` agents, ``always`` (this agent in this project: an older client's answer), or ``deny``. ``project``: keep an ``agent`` or ``all`` allow to the ask's project (``Ask.project_choice``). Every allow waits for the person; deny applies at once. */
export interface AskAnswer {
  /** Allow once, for this agent type, for all agents, always (this agent in this project, older clients), or deny. */ answer: "once" | "agent" | "all" | "always" | "deny" | (string & {});
  /** True to keep an agent or all allow to the ask's project only. */ project?: boolean;
}

/** A change held for the person's confirmation (a weakening change). It applies only once they say yes, and only as it was asked. */
export interface Approval {
  /** The held change's id. */ id: string;
  /** Every reason the change turns protection down, joined into one line. */ summary?: string;
  /** Where it stands: waiting for the person, approved, denied or expired. */ state?: "waiting" | "approved" | "denied" | "expired" | (string & {});
  /** When it expires if nobody answers, in seconds since 1970 (UTC); 0 when unknown. */ expires_at?: number;
  /** Each reason the change turns protection down, as the person is shown them. */ reasons?: readonly string[];
  /** The route the held change was sent to; empty once it is no longer held. */ route?: string;
  /** The SHA-256 (hex) of the exact request body held; a companion app's signed answer covers it. */ body_sha256?: string;
}

/** A companion app's signed answer to a held change (the proof is made with its paired key). */
export interface ApprovalAnswer {
  /** True to approve the held change, false to deny it. */ approve: boolean;
  /** The companion app's HMAC-SHA256 signature of the answer, made with its paired key. */ proof: string;
}

/** ``blackbox approve``'s one-time challenge for one held change: the person confirms it from their own terminal when root writes *nonce* into *folder* (the root-owned folder the engine checks). */
export interface ApprovalChallenge {
  /** A one-time value the person writes, as root, into the folder to confirm the change. */ nonce: string;
  /** The root-owned folder the engine checks for the nonce. */ folder: string;
}

/** Whether a companion app's key is paired, and where the person can confirm a held change: in the system's own dialog (``confirm_here``) or with ``blackbox approve`` in a terminal (``confirm_in_terminal``). */
export interface Pairing {
  /** True when a companion app's key is paired with this engine. */ paired: boolean;
  /** True when the person can confirm a held change in the system's own dialog. */ confirm_here?: boolean;
  /** True when the person can confirm a held change with blackbox approve in a terminal. */ confirm_in_terminal?: boolean;
}

/** A companion app's key to pair (64 hex characters: 32 bytes), with ``proof``, the key in force's signature of the new key (``HMAC-SHA256(current, "pair:<new key hex>")``), when one is paired; without it a key is held for the person. */
export interface PairingRequest {
  /** The companion app's new key: 64 hex characters (32 bytes). */ key: string;
  /** The current key's HMAC-SHA256 of the new key; empty when none is paired, and the key then waits for the person. */ proof?: string;
}

/** One capability's setting for an agent (or every agent) and a project (or every project). */
export interface Permission {
  /** The permission this setting is for. */ capability: string;
  /** What happens when an agent uses it: allow, ask the person, or block. */ mode: "allow" | "ask" | "block" | (string & {});
  /** The agent the setting applies to; null for every agent. */ agent?: string | null;
  /** The project the setting applies to; null for every project. */ project?: string | null;
}

/** Set one capability for some agents: tightening applies at once, loosening waits for the person. ``ports`` (``local-ports`` only, 1-65535, at most 32): the localhost ports still reachable while it is blocked; a port added is a loosening. */
export interface PermissionChange {
  /** The permission to set. */ capability: string;
  /** The new mode: allow, ask or block; a loosening waits for the person, a tightening applies at once. */ mode: "allow" | "ask" | "block" | (string & {});
  /** The agents to set it for; empty for every agent. */ agents?: readonly string[];
  /** The project to set it for; null for every project. */ project?: string | null;
  /** For local-ports only: up to 32 localhost ports (1-65535) still reachable while it is blocked. */ ports?: readonly number[];
}

/** One row of a shield's card: an icon and a state (``ok``, ``warn``, ``off`` …), its words, a second line, a logo (a path on this engine, "" when none). */
export interface ShieldRow {
  /** The row's icon: a short symbol or icon name such as "file" or "folder". */ icon?: string;
  /** How the row stands, as a short word such as "ok", "on", "watch", "warn", "none" or "off". */ state?: string;
  /** The row's main words. */ text?: string;
  /** A smaller second line under the row's words; empty when there is none. */ sub?: string;
  /** A logo's path on this engine (for example a wallet's logo); empty when the row has none. */ logo?: string;
}

/** A titled group of rows on a shield's card ("Found on this machine", "Always watching"). */
export interface ShieldSection {
  /** The section's heading, such as "Found on this machine". */ title?: string;
  /** A sentence explaining what the section shows. */ help?: string;
  /** The section's rows, in the order the card shows them. */ rows?: readonly ShieldRow[];
}

/** One of a shield's chosen options and its values (a personal option — the person's own wallet addresses — never). */
export interface ShieldOption {
  /** The option's name in the shield's settings. */ name: string;
  /** The values chosen for the option; personal options (such as wallet addresses) are never listed. */ values?: readonly string[];
}

/** One shield: whether it is on, and whether Blackbox stops what it finds (block) or records it — and the card the person sees: its tagline, whether it is in beta, the identifier patterns of the findings it claims (its mark on a finding), its chosen options, what is wrong with its settings, and its card's sections. */
export interface ShieldStatus {
  /** The shield's id, such as "trader", "file-shield" or "network-shield". */ id: string;
  /** The shield's name as a person reads it. */ name?: string;
  /** True when the shield is switched on. */ enabled?: boolean;
  /** True when Blackbox is in block mode and stops what it finds; false when it only records and flags. */ blocking?: boolean;
  /** One line saying what the shield protects. */ tagline?: string;
  /** True when the shield is still in beta. */ beta?: boolean;
  /** The finding identifier patterns this shield claims as its own (for example "*:crypto-wallet"). */ claims?: readonly string[];
  /** The shield's chosen options and their values, sorted by name. */ options?: readonly ShieldOption[];
  /** What is wrong with the shield's stored settings, one sentence each; empty when nothing is. */ problems?: readonly string[];
  /** The groups of rows the shield's card shows. */ sections?: readonly ShieldSection[];
  /** The shield's own page on the dashboard, such as "/shields/file-shield"; empty when none. */ page?: string;
}

/** One key that can log in to this machine: whose authorized-keys file it is in (``file``: that file's path, for the owner's screens), its comment and type, its SHA256 fingerprint, whether it is approved, and whether it is a certificate authority (approved by its public key). Never the key's public text. */
export interface SshKey {
  /** The account whose authorized-keys file holds this key. */ user: string;
  /** The key's SHA256 fingerprint, as "SHA256:<base64>"; the key's public text is never given. */ fingerprint: string;
  /** The key's type, such as "ssh-ed25519". */ key_type?: string;
  /** The comment written after the key in its file, shortened when long. */ comment?: string;
  /** True when an approval in force lets this key in for this account. */ approved?: boolean;
  /** True when the line marks a certificate authority rather than a single key. */ cert_authority?: boolean;
  /** The path of the authorized-keys file the key is in. */ file?: string;
}

/** One SSH session now: ``in`` to this machine or ``out`` from it, the remote address and port, this machine's port, the user, the program and its process (``pid``), when it started (unix seconds), how it logged in, the key it used (its SHA256 fingerprint, "" when none or not known), and whether that key is approved (None when it can not be told). */
export interface SshLogin {
  /** "in" for a session into this machine, "out" for one this machine opened to another. */ direction?: string;
  /** The other machine's IP address. */ remote_ip?: string;
  /** The account logged in to on this machine; empty for an outgoing session. */ user?: string;
  /** How the session runs: ssh for one coming in, the SSH client's name for one going out, or tailscale-ssh. */ program?: string;
  /** How the session logged in, such as "publickey" or "password"; empty for an outgoing session. */ method?: string;
  /** True or false: whether the key used is approved; null when it cannot be told (no key, or outgoing). */ approved?: boolean | null;
  /** The other machine's port number. */ remote_port?: number;
  /** This machine's port number. */ local_port?: number;
  /** The process id of the session on this machine. */ pid?: number;
  /** When the session started, in seconds since 1970; for an outgoing session, the time it was read, which changes on each read. */ started?: number;
  /** The SHA256 fingerprint of the key or certificate authority used; empty when none or not known. */ fingerprint?: string;
}

/** One stored approval that is not in force (it can not be read): how it is shown, why, and its stored ``text`` — what a removal names. */
export interface SshUnreadable {
  /** The stored approval as a person should see it, with hidden characters made visible and long text shortened. */ shown: string;
  /** Why the approval is not in force (it could not be read, or the list is over its limit). */ why?: string;
  /** The stored approval exactly as saved; send this text back to remove it. */ text?: string;
}

/** One recent SSH access event: when, what (one line), and its kind. */
export interface SshNote {
  /** When the event happened, in seconds since 1970. */ at: number;
  /** One sentence saying what happened. */ text?: string;
  /** The kind of event, such as "ssh_unapproved_session", "ssh_unapproved_key" or "freeze_started". */ kind?: string;
}

/** Whether the system protection helper enforces SSH access here: ``supported`` on this system, its ``error`` ("" none), whether the setting is ``in_effect`` (None until the helper says), and ``fresh``: the helper reported lately. */
export interface SshControl {
  /** True when the system protection helper can control SSH access on this system. */ supported?: boolean;
  /** Why SSH control is not in force or was refused; empty when there is no error. */ error?: string;
  /** True or false as the helper last measured whether its SSH setting is in force; null when not known. */ in_effect?: boolean | null;
  /** True when the system protection helper has reported in the last few minutes. */ fresh?: boolean;
}

/** The organisation that manages this machine's SSH access, the level it sets (None: it sets none), and whether it lets the person add approvals of their own (``local_entries_allowed``). */
export interface SshOrganisation {
  /** The name of the organisation that manages this machine's SSH access. */ name: string;
  /** The lowest SSH access level the organisation allows ("flag", "strict" or "maximum"); null when it sets none. */ level?: string | null;
  /** True when the organisation lets the person add their own approvals here. */ local_entries_allowed?: boolean;
}

/** One approval in force: the SHA256 fingerprint it lets in, whether it is a ``key`` or a certificate ``authority``, the users it may log in as (none: any), its label, and who gave it (``origin``: ``local``, the person here, or ``organisation``, which the person can not remove). Never the key's public text. */
export interface SshApproval {
  /** The SHA256 fingerprint of the key or certificate authority this approval lets in. */ fingerprint: string;
  /** "key" for a single approved key, "authority" for an approved certificate authority. */ kind?: "key" | "authority" | (string & {});
  /** The accounts it may log in as; empty means any account it is already allowed into. */ users?: readonly string[];
  /** A short name for the approval, such as the key's comment. */ label?: string;
  /** Who gave the approval: "local" is the person here, "organisation" is the managing organisation (not removable here). */ origin?: "local" | "organisation" | (string & {});
}

/** Whether this machine is frozen, since when and why; at which ``level`` (``trusted``: only approved keys and the organisation's addresses), by which ``organisation`` ("" the person's own), whether it is ``in_effect`` now, and when it lifts by itself (``auto_release_at``, unix seconds; None when it does not). The owner freezes at the trusted level (``shields.network.freeze_machine``) and lifts a freeze (``shields.network.unfreeze``). */
export interface FreezeStatus {
  /** True when this machine is frozen. */ frozen?: boolean;
  /** When the freeze started, in seconds since 1970; null when the machine is not frozen. */ since?: number | null;
  /** Why the machine was frozen, in words; empty when it is not frozen. */ reason?: string;
  /** "trusted" (the person can lift it) or "full" (only the organisation can lift it); empty when not frozen. */ level?: string;
  /** The organisation that froze the machine; empty when the person froze it or it is not frozen. */ organisation?: string;
  /** True when the system protection helper has measured the freeze as in force now. */ in_effect?: boolean;
  /** When the freeze lifts by itself, in seconds since 1970; null when it does not. */ auto_release_at?: number | null;
}

/** SSH access as Network Shield sees it. *enabled*: the helper reports SSH control in effect now; *sessions*: live sessions into this machine; *keys_waiting*: keys that can log in and are not approved. The Network Shield page's whole view: the stored and effective level and every level there is, the organisation that manages it, why the level would lock everyone out (``refused``, "" when it would not), the helper's control, the keys that can log in (``keys_complete`` False with ``keys_reason`` when they could not all be read), the fingerprints the person approved here (``own_approvals``), stored approvals not in force, the sessions now, recent events and the freeze. */
export interface SshAccessStatus {
  /** True when the system protection helper has reported on SSH access in the last few minutes. */ enabled?: boolean;
  /** How many live SSH sessions come into this machine now. */ sessions?: number;
  /** How many keys that can log in here are not approved. */ keys_waiting?: number;
  /** The SSH access level the person chose: "flag", "strict" or "maximum". */ level?: string;
  /** The SSH access level in force now; an organisation's level wins over a lower one the person chose. */ effective_level?: string;
  /** Every SSH access level there is, lowest first. */ levels?: readonly string[];
  /** The organisation that manages this machine's SSH access; null when none does. */ organisation?: SshOrganisation | null;
  /** Why the level would lock everyone out, so it is not applied; empty when it would not. */ refused?: string;
  /** Whether the system protection helper enforces SSH access here, as it last reported. */ control?: SshControl;
  /** False when some authorized-keys files could not be read, so the key list may be incomplete. */ keys_complete?: boolean;
  /** Why the key list is incomplete; empty when it is complete. */ keys_reason?: string;
  /** When the keys were last read, in seconds since 1970; null when they have not been read. */ keys_read_at?: number | null;
  /** Every key that can log in to this machine. */ keys?: readonly SshKey[];
  /** The approvals in force, the person's own and the organisation's. */ approved?: readonly SshApproval[];
  /** The SHA256 fingerprints the person approved on this machine. */ own_approvals?: readonly string[];
  /** Stored approvals that are not in force because they cannot be read. */ unreadable?: readonly SshUnreadable[];
  /** The SSH sessions open now, into and out of this machine. */ logins?: readonly SshLogin[];
  /** The latest SSH access events, newest first. */ recent?: readonly SshNote[];
  /** Whether this machine is frozen; null when the freeze state was not given. */ freeze?: FreezeStatus | null;
}

/** Whether the person stopped Blackbox (every agent's hooks then pass everything and record nothing) and since when (``blackbox stop`` / ``start``; the dashboard's Stop). */
export interface ProtectionState {
  /** True when the person stopped Blackbox: agents' hooks then pass everything and record nothing. */ stopped?: boolean;
  /** When the stop was confirmed, in seconds since 1970 (UTC); null when not stopped or the time cannot be read. */ since?: number | null;
}

/** Stop protection (``true``: waits for the person) or turn it back on (``false``: at once). */
export interface ProtectionChange {
  /** True to stop protection (waits for the person), false to turn it back on at once. */ stopped: boolean;
}

/** The person accepted that verified threat records the DKG node listed before are gone: how many were accepted, and how many the node still lists (those stay checked). */
export interface ListingAccepted {
  /** How many verified threat records that the threat-graph node no longer lists the person accepted as gone. */ accepted?: number;
  /** How many of them the node still lists; those stay checked. */ still_listed?: number;
}

/** The notification policy, whole: all notices, security (on by default), an agent starting and ending, a session summary (also every ``digest_minutes`` while it runs), a new file in a watched folder, the finding's own title (``details``), quiet hours ("HH:MM-HH:MM": only critical security notices), the most a minute from each source, the agents never shown. Set by ``NotificationPolicyChange``: notices off or an agent muted waits for the person. */
export interface NotificationPolicy {
  /** Whether Blackbox shows notifications at all; false turns every notice off. */ enabled?: boolean;
  /** Whether security notices are shown: refusals, flags, root use, unprotected agents and shield alerts. */ security?: boolean;
  /** Whether a notice is shown when an agent or sub-agent starts, ends or waits for the person. */ lifecycle?: boolean;
  /** Whether a one-line summary of what a session did is shown when it ends. */ digest?: boolean;
  /** Whether a notice is shown when a new file arrives in a folder File Shield watches. */ watched?: boolean;
  /** Whether notices show their detail (for a finding, its title and evidence); false keeps lock-screen-safe text only. */ details?: boolean;
  /** Quiet hours as "HH:MM-HH:MM" in local time, when only critical security notices show; "" for none. */ quiet_hours?: string;
  /** The most notices shown in one minute from each source (1 to 60); the rest are summed into one. */ per_minute?: number;
  /** The ids of the agents whose notices are never shown. */ muted_agents?: readonly string[];
  /** Minutes between session summaries while a session runs (0 to 720); 0 means only at its end. */ digest_minutes?: number;
}

/** One thing that happened, in order. ``cursor`` resumes after it; ``ref`` names what it is about (a finding, an ask, an approval, a shield). A ``gap`` event says events from ``gap_from`` to ``gap_to`` can no longer be read — never a silent skip. */
export interface Event {
  /** Where this event sits in the log; pass it back to read the events after it. */ cursor: string;
  /** What happened: today the engine sends finding (a new finding) and gap (events were lost); the contract's other kinds are reserved. */ kind: "finding" | "verdict.blocked" | "ask.waiting" | "ask.answered" | "approval.waiting" | "approval.done" | "shield.changed" | "protection.changed" | "health.changed" | "gap" | (string & {});
  /** When it happened, in seconds since 1970 (UTC). */ at?: number;
  /** For a finding, the threat's identifier (as in Finding.id); empty for a gap. */ ref?: string;
  /** A short line saying what happened. */ summary?: string;
  /** For a gap event, the first cursor that can no longer be read; null otherwise. */ gap_from?: string | null;
  /** For a gap event, the last cursor that can no longer be read; null otherwise. */ gap_to?: string | null;
}

/** A long call (a sync, a rescan) running in the engine; ask it again by ``id`` until it is done. *progress*: how far it is, 0 to 1 (None while it can not tell); *message*: what it is doing now, in words ("" none). */
export interface Job {
  /** The job's id; ask for it again by this id until it is done. */ id: string;
  /** What the job does, such as threats.sync or agents.rescan. */ kind?: string;
  /** Where it stands: running, done or failed. */ state?: "running" | "done" | "failed" | (string & {});
  /** When it started, in seconds since 1970 (UTC). */ started_at?: number;
  /** When it ended, in seconds since 1970 (UTC); null while it runs. */ finished_at?: number | null;
  /** Why it failed, as an error code; null unless it failed. */ error_code?: string | null;
  /** How far it is, from 0 to 1; null while it cannot tell. */ progress?: number | null;
  /** What it is doing now, in words (at most 200 characters); empty when it says nothing. */ message?: string;
}

/** The engine's answer to one agent hook event (the hook runner's ``hooks.event``): ``decision`` is ``block`` for an action stopped (``message`` says why, for the agent), ``flag`` or ``allow`` otherwise (empty when the event decides nothing); ``note`` is what an agent is told after a tool ran; ``recorded`` whether the event was recorded as that agent's (only an event from its own hook runner is). */
export interface HookAnswer {
  /** block when the action is stopped, flag or allow otherwise; empty when the event decides nothing. */ decision?: string;
  /** For a block, why, in words for the agent; empty otherwise. */ message?: string;
  /** What the agent is told after a tool ran; empty when there is nothing to tell. */ note?: string;
  /** True when the event was recorded as that agent's, which only its own hook runner can do. */ recorded?: boolean;
}

/** Why a request failed: a stable ``code``, words for people, a help page and the request's id. ``param``: the request field refused, for ``invalid_request`` ("scope.folder", "rules[2]"; "" when no one field is). */
export interface ErrorBody {
  /** A stable error code that says why the request failed; each has its own help page. */ code: "engine_unavailable" | "engine_starting" | "engine_identity_unproven" | "engine_too_old" | "not_authorized" | "scope_refused" | "agent_cannot_change" | "read_only_view" | "caller_unverified" | "agent_not_trusted" | "approval_denied" | "approval_expired" | "not_found" | "invalid_request" | "query_limit" | "too_large" | "rate_limited" | "graph_unavailable" | "internal" | "conversation_text_off" | "idempotency_key_reused" | "addon_unavailable" | (string & {});
  /** Why it failed, in words for people. */ message?: string;
  /** The help page for this error code. */ doc_url?: string;
  /** The request's id, to quote when looking for it in the logs. */ request_id?: string;
  /** True when the same request may succeed if sent again later. */ retryable?: boolean;
  /** Extra facts about the failure as text pairs; empty when there are none. */ details?: Record<string, string>;
  /** For invalid_request, the request field refused (such as rules[2]); empty when no one field is. */ param?: string;
}

/** One detection category's policy: its ``key`` (``injection``, ``escalation``, … — its name on the screen is in ``Settings.category_labels``), whether it is ``enabled`` and the lowest severity it flags (``min_severity``). */
export interface CategorySetting {
  /** The detection category's id, such as injection or escalation; its screen name is in category_labels. */ key: string;
  /** Whether this detection category is checked at all. */ enabled?: boolean;
  /** The lowest severity this category flags: info, low, medium, high or critical. */ min_severity?: "info" | "low" | "medium" | "high" | "critical" | (string & {});
}

/** One detection category to change, by its ``key``; a field left out stays as it is. Turning a category off, or raising the severity it flags from, waits for the person. */
export interface CategoryChange {
  /** The id of the detection category to change. */ key: string;
  /** Turn the category on or off; null leaves it as it is, and off waits for the person's approval. */ enabled?: boolean | null;
  /** The new lowest severity it flags (info to critical); null leaves it, and raising it waits for the person. */ min_severity?: string | null;
}

/** The protection settings a client may read and set (sharing consent is not one: only the person gives it, never a client). */
export interface Settings {
  /** How Blackbox acts on a finding: audit records and flags only, block also refuses it at block_severity or above. */ mode: "audit" | "block" | (string & {});
  /** In block mode, the lowest severity that is refused: info, low, medium, high or critical. */ block_severity?: "info" | "low" | "medium" | "high" | "critical" | (string & {});
  /** The notification policy: which notices are shown, and when. */ notifications?: NotificationPolicy;
  /** Who may read the kept conversation text now: off, this-dashboard (Blackbox's own page only) or on (any own program, 24 hours). */ conversation_text?: "off" | "this-dashboard" | "on" | (string & {});
  /** When "on" for conversation text ends, in seconds since 1970; null when it is not on. */ conversation_text_until?: number | null;
  /** Whether new agents are protected automatically; null when the settings could not be read yet. */ auto_attach?: boolean | null;
  /** Whether the text of the person's prompts is kept, on this machine only and with secrets removed. */ record_prompt_text?: boolean;
  /** How many days the agent history, and any kept text, is kept (1 to 365). */ history_days?: number;
  /** Every detection category's policy, in the engine's order. */ categories?: readonly CategorySetting[];
  /** Each detection category's name on the screen, keyed by the category's id. */ category_labels?: Record<string, string>;
  /** The file path patterns File Access protection guards, such as ~/.ssh/*. */ protected_paths?: readonly string[];
  /** The protected path patterns a reset restores; read only. */ default_protected_paths?: readonly string[];
  /** Whether Blackbox discovers new threats; turning it off waits for the person. */ discover?: boolean;
  /** Whether packages are checked against the open vulnerability database; off waits for the person. */ osv_lookup?: boolean;
  /** Whether community shares go to the graph's sandbox lane, which no rule reads; it shares nothing by itself. */ community_sandbox?: boolean;
  /** The lowest severity a community share is made from: info, low, medium, high or critical. */ report_min_severity?: "info" | "low" | "medium" | "high" | "critical" | (string & {});
  /** Whether community sharing is on now (switch and the person's consent); null when it could not be told. Read only. */ sharing_on?: boolean | null;
}

/** The settings to change; a field left out stays as it is. Lowering protection waits for the person. */
export interface SettingsChange {
  /** The new mode, audit or block; null leaves it, and a change that lowers protection waits for the person. */ mode?: string | null;
  /** The new lowest severity refused in block mode (info to critical); null leaves it as it is. */ block_severity?: string | null;
  /** A change of the notification policy; fields it leaves out stay as they are. */ notifications?: NotificationPolicyChange | null;
  /** Who may read the kept conversation text: off, this-dashboard or on (24 hours); each step up waits for the person. */ conversation_text?: string | null;
  /** Protect new agents automatically; null leaves it, and turning it off waits for the person. */ auto_attach?: boolean | null;
  /** Keep the text of the person's prompts; turning it on waits for the person, off applies at once. */ record_prompt_text?: boolean | null;
  /** How many days the history is kept (1 to 365); null leaves it as it is. */ history_days?: number | null;
  /** The detection categories to change; an empty list leaves them all as they are. */ categories?: readonly CategoryChange[];
  /** The whole new list of protected path patterns (at most 100); removing any entry waits for the person. */ protected_paths?: readonly string[] | null;
  /** Discover new threats or not; null leaves it, and turning it off waits for the person. */ discover?: boolean | null;
  /** Check packages against the vulnerability database or not; turning it off waits for the person. */ osv_lookup?: boolean | null;
  /** Send community shares to the graph's sandbox lane or not; null leaves it as it is. */ community_sandbox?: boolean | null;
  /** The new lowest severity a community share is made from (info to critical); null leaves it. */ report_min_severity?: string | null;
}

/** What deleting the kept prompt text did, and only that: how many timeline entries lost their text (``deleted``). The entries themselves stay, and so do the findings and the audit trail. The state after (how many still hold text, the recording switch) is read with ``agents.prompt_text``, never carried here. */
export interface PromptTextDeleted {
  /** How many timeline entries lost their kept prompt text; the entries, findings and audit trail stay. */ deleted?: number;
}

/** An agent on this machine: whether it is installed and whether Blackbox protects it. */
export interface Agent {
  /** The agent's stable id: its kind alone, its kind plus a hash of its folder, or custom:<name> for a custom agent. */ id: string;
  /** The agent's name as a person reads it (Hermes, OpenClaw, or a custom agent's own name). */ name?: string;
  /** True when the agent was found on this machine (a custom agent: while it is registered). */ installed?: boolean;
  /** True when Blackbox protects this agent now; always false for a custom agent. */ protected?: boolean;
  /** True for a developer's own agent registered by name rather than found on this machine. */ custom?: boolean;
  /** The agent's kind: hermes, openclaw, or custom for a developer's own agent. */ kind?: string;
  /** The agent's home or workspace folder; empty when none was found. */ folder?: string;
  /** When the agent is not installed, why, in plain words for the person; empty otherwise. */ reason?: string;
}

/** Turn protection for one agent on or off (off waits for the person). */
export interface AgentProtection {
  /** True to turn protection on (applies at once); false to turn it off (waits for the person's approval). */ on: boolean;
}

/** One thing an instance did, as its timeline shows it: when, the hook event's ``kind``, the ``tool`` and a short redacted summary of ``what`` it did, Blackbox's ``verdict`` and, for a stop, the ``reason`` the agent was told. ``late``: it arrived after its instance had ended. ``entry_id``: the entry's one id. Never a prompt's text: a prompt the person chose to keep is read by its ``entry_id`` (``agents.kept_prompt``), behind the person's own switch. */
export interface AgentAction {
  /** When Blackbox recorded the event, in seconds since 1970 (only a refusal by the operating system's protection carries its own time). */ at: number;
  /** The hook event: session_start, prompt, pre_tool, turn_end, stop, subagent_start and the like; post_tool only when it came too late or was refused. */ kind?: string;
  /** The tool the agent called; empty for an event that is not a tool call. */ tool?: string;
  /** A short, redacted summary of what it did, such as a command's start or a file's path. */ what?: string;
  /** Blackbox's verdict: allow, flag, block, too-late (decided to stop it, but it ran), or empty for no verdict. */ verdict?: "" | "allow" | "flag" | "block" | "too-late" | (string & {});
  /** For a block, too-late or flag, what the agent was told or why it was flagged; empty otherwise. */ reason?: string;
  /** True when the event arrived after its instance had already ended. */ late?: boolean;
  /** This timeline entry's stable id, used to read a prompt the person chose to keep. */ entry_id?: string;
}

/** One agent session (``kind`` "session") or a sub-agent it started ("sub-agent", its session in ``parent``). ``status`` is live, waiting (for its person: ``waiting_for`` says for what) or ended (``ended``, ``end_reason``). ``protection`` is how it runs: in the OS sandbox, only its shells sandboxed, or with Blackbox's hooks only, said in words in ``protection_label``. The counts are its tool calls Blackbox judged, stopped, flagged, and decided to stop too late (they ran). ``root_note`` says when a program it started runs as root. ``type`` is a sub-agent's type (Explore, …) or an agent's --agent name; ``prompts`` how many prompts it was given; ``latest_action`` its newest timeline entry (``last_action`` the same as one summary line). ``cwd`` (its working folder) and ``profile`` (the config home it ran with, "" = the default) are the owner's only: "" for any other caller; so is ``pid``, its agent process (0 when it could not be found, and for any other caller). ``root``: a program it started runs as root now (false once it ended); ``events`` its hook events so far; ``waiting`` what it waits for (``idle``: the person's next message, ``permission``: an answer, ``attention``; "" once it ended), said in words in ``waiting_for``. */
export interface AgentInstance {
  /** The instance's id, <agent>:<16 hex> (a sub-agent adds /<12 hex>), used to ask for it again. */ id: string;
  /** The id of the agent it belongs to, such as claude-code. */ agent: string;
  /** What it is: session (an agent session) or sub-agent (one a session started). */ kind: "session" | "sub-agent" | (string & {});
  /** live (running), waiting (for its person; see waiting_for) or ended. */ status: "live" | "waiting" | "ended" | (string & {});
  /** When Blackbox received the instance's first hook event, in seconds since 1970. */ started?: number;
  /** When its latest hook event arrived, in seconds since 1970. */ last?: number;
  /** When it ended, in seconds since 1970; null while it is still running. */ ended?: number | null;
  /** Why it ended: the agent's own word, or finished, ended, session-ended, process-exit or quiet. */ end_reason?: string;
  /** For a sub-agent, the id of the session that started it; empty for a session. */ parent?: string;
  /** The ids of the sub-agents this instance started, oldest first. */ sub_agents?: readonly string[];
  /** The name of the project folder it worked in (the name only, never the full path). */ project?: string;
  /** A sub-agent's task title from the call that started it, redacted; never its prompt. */ task?: string;
  /** The model it ran with, when its hooks or command line said; empty when not known. */ model?: string;
  /** How it was started: interactive, headless, sdk, ide, background, maintenance, sub-agent or unknown. */ launch?: string;
  /** How it runs: sandboxed (in the OS sandbox), shells (only its shells sandboxed) or hooks (hooks only). */ protection?: "sandboxed" | "shells" | "hooks" | (string & {});
  /** The protection said in words for the person. */ protection_label?: string;
  /** What it waits for, in words for the person; empty when it is not waiting. */ waiting_for?: string;
  /** How many of its tool calls Blackbox judged. */ checked?: number;
  /** How many of its actions Blackbox stopped in time. */ refused?: number;
  /** How many of its actions Blackbox flagged. */ flagged?: number;
  /** How many actions Blackbox decided to stop but whose answer came too late, so they ran. */ too_late?: number;
  /** Its newest timeline entry as one summary line (the tool and what it did). */ last_action?: string;
  /** A warning when a program it started runs, or just ran, as root; empty otherwise. */ root_note?: string;
  /** A sub-agent's type (such as Explore), or the agent name an agent was started with; empty when none. */ type?: string;
  /** How many prompts it was given. */ prompts?: number;
  /** Its newest timeline entry; null when it has none yet. */ latest_action?: AgentAction | null;
  /** Its working folder's full path; only for the machine's owner, empty for any other caller. */ cwd?: string;
  /** The config home it ran with (empty means the default); only for the owner, empty for other callers. */ profile?: string;
  /** The agent product's name as a person reads it, such as Claude Code or Hermes. */ agent_name?: string;
  /** Its agent process id; 0 when it could not be found, and for any caller other than the owner. */ pid?: number;
  /** True when a program it started is running as root right now; false once it has ended. */ root?: boolean;
  /** How many hook events it has sent so far. */ events?: number;
  /** What it waits for: idle (the person's next message), permission (an answer), attention, or empty. */ waiting?: "" | "idle" | "permission" | "attention" | (string & {});
}

/** One recent session of a coding agent, as its hooks reported it (``agent_hooks.AgentRow.sessions``): its hashed ``id``, when it was ``first`` and ``last`` seen, its hook ``events``, ``tools`` judged, ``blocked`` and ``too_late`` actions, its project ``folder``'s name, whether it ``ended``, and whether it ran in File Shield's sandbox. */
export interface AgentHookSession {
  /** The session's hashed id (never the agent's own session id). */ id: string;
  /** When its first hook event arrived, in seconds since 1970. */ first?: number;
  /** When its latest hook event arrived, in seconds since 1970. */ last?: number;
  /** How many hook events it sent. */ events?: number;
  /** How many of its tool calls Blackbox judged. */ tools?: number;
  /** How many of its actions Blackbox blocked. */ blocked?: number;
  /** How many actions Blackbox decided to stop but whose answer came too late, so they ran. */ too_late?: number;
  /** The name of the project folder it worked in; empty when not known. */ folder?: string;
  /** True when the session has ended. */ ended?: boolean;
  /** True when it was seen running inside File Shield's OS sandbox. */ sandboxed?: boolean;
}

/** One coding agent kind (``agent``, its ``name``): whether Blackbox's hooks are in its config (``state``, said in ``detail``), its last hook event and how many it sent, and how many of its processes run now with no Blackbox session (``unprotected_runs``). ``config`` is its hook config file, ``sessions`` its recent sessions (newest first, at most 20), ``trust_note`` the step the agent asks its person for before hooks run ("" when none), and ``sandboxed`` whether File Shield's sandbox still starts it (a switch of its own, beside the hooks). */
export interface AgentCoverage {
  /** The coding agent's id, such as claude-code. */ agent: string;
  /** The coding agent's name as a person reads it. */ name?: string;
  /** Whether its hooks work: connected, hooked, trust-required, degraded, available (found here, hooks not installed) or off. */ state?: string;
  /** The state explained in a sentence for the person. */ detail?: string;
  /** When its latest hook event arrived, in seconds since 1970; null when none has arrived. */ last_event?: number | null;
  /** How many hook events it has sent in total. */ events?: number;
  /** How many of its processes are running now with no Blackbox session. */ unprotected_runs?: number;
  /** The path of the config file its hooks go in. */ config?: string;
  /** Its recent sessions as its hooks reported them, newest first, at most 20. */ sessions?: readonly AgentHookSession[];
  /** The step the agent asks its person to take before hooks run; empty when there is none. */ trust_note?: string;
  /** True when File Shield's sandbox still starts this agent (a switch separate from the hooks). */ sandboxed?: boolean;
}

/** What turning a coding agent's hooks on or off did (``agents.set_hooks``): the ``agent``, whether its hooks are now ``enabled``, the config file written (``target``), a ``note`` (an install's words, or the trust step the agent still asks for) and whether that trust step is still needed (``trust_required``: hooks written are not hooks run). */
export interface AgentHooksChanged {
  /** The coding agent's id. */ agent: string;
  /** True when its hooks are now on; false when they were removed. */ enabled?: boolean;
  /** The path of the config file that was written. */ target?: string;
  /** An installer message, or the trust step the agent still asks for; empty when none. */ note?: string;
  /** True when the agent still asks its person to trust the hooks before they run. */ trust_required?: boolean;
}

/** What keeps Blackbox's hooks from running in one agent home: its ``kind`` (hooks-off, managed-only, hooks-missing, hook-invalid, unreadable), the ``file`` it is in, in words (``detail``), and whether Blackbox can fix it. */
export interface AgentProblem {
  /** What is wrong: hooks-off, managed-only, hooks-missing, hook-invalid or unreadable. */ kind: string;
  /** The path of the file the problem is in. */ file?: string;
  /** The problem explained in words for the person. */ detail?: string;
  /** True when Blackbox can fix it itself. */ fixable?: boolean;
}

/** One config home of one agent (the owner's: it names folders): its hook config, whether it is the agent's default home, whether Blackbox's hooks are in it, and what keeps them from running there. */
export interface AgentProfile {
  /** The agent's id, such as claude-code. */ agent: string;
  /** The path of the config home folder. */ home: string;
  /** The path of the hook config file (or folder) in this home. */ config?: string;
  /** True when this is the agent's default config home; false for a moved one. */ default?: boolean;
  /** True when Blackbox's hooks are in this home's config. */ hooked?: boolean;
  /** What keeps Blackbox's hooks from running in this home; empty when nothing does. */ problems?: readonly AgentProblem[];
}

/** One process (the owner's): whose it is — the ``agent``, its ``instance`` and ``sub_agent``, the agent process ``agent_pid`` and its project ``folder`` — and what it is: its program ``path``, its code signer (``signer_kind``, ``signer``, ``team``; ``verified`` None when it could not be checked; ``notarised``), whether the kernel runs it in a sandbox and whether its program asks for App Sandbox (None: could not tell). */
export interface AgentProcess {
  /** The process id asked about. */ pid: number;
  /** True when the process was found running or belongs to a known agent session. */ found?: boolean;
  /** The id of the agent it belongs to; empty when it belongs to none. */ agent?: string;
  /** The id of the agent session it belongs to; empty when none. */ instance?: string;
  /** The id of the sub-agent it belongs to; empty when none or not known. */ sub_agent?: string;
  /** The process id of the agent it belongs to; 0 when not known. */ agent_pid?: number;
  /** The name of the project folder of the session it belongs to; empty when none. */ folder?: string;
  /** The program file the process runs, as the kernel reports it; empty when gone or unreadable. */ path?: string;
  /** Who signed the program: apple, app_store, developer_id, development, adhoc, unsigned, invalid, script or unknown. */ signer_kind?: string;
  /** The signer's name as the signature gives it; empty when none. */ signer?: string;
  /** The signer's team id; empty when none. */ team?: string;
  /** True when the signature verified, false when it did not; null when it could not be checked. */ verified?: boolean | null;
  /** True when the program carries a notarisation ticket. */ notarised?: boolean;
  /** True when the kernel runs the process in a sandbox; null when that could not be asked. */ sandboxed?: boolean | null;
  /** True when the program asks for App Sandbox; null when that could not be read. */ app_sandbox?: boolean | null;
}

/** One agent a history view can be narrowed to: its id and its display name. */
export interface AgentFacet {
  /** The agent's id, used as a history filter. */ id: string;
  /** The agent's name as a person reads it. */ name?: string;
}

/** What a history view offers to narrow by (``agents.history_facets``): the agents and the project folder names among every ended instance of one kind. */
export interface AgentHistoryFacets {
  /** The agents found among the ended instances, which a history view can be narrowed to. */ agents?: readonly AgentFacet[];
  /** The project folder names found among the ended instances, sorted. */ projects?: readonly string[];
}

/** One instruction file in effect for a profile (CLAUDE.md, AGENTS.md, a rules file): where (``scope``: user, project, above the project, rules), how big, when changed, and its ``text`` through Blackbox's redactor ("" when larger than the reader's bound or unreadable; ``truncated`` then says so). */
export interface AgentInstructionFile {
  /** The instruction file's full path. */ path: string;
  /** Where it applies: user, project, above the project, or rules. */ scope?: string;
  /** The file's size, in bytes. */ size?: number;
  /** When the file last changed, in seconds since 1970. */ modified?: number;
  /** The file's text with secrets redacted; empty when too large or unreadable (see truncated). */ text?: string;
  /** True when the text was left out because the file was too large or could not be read. */ truncated?: boolean;
}

/** One settings file of a profile (``scope`` user or project): its permission mode, allowed and denied tools, the NAMES of its environment overrides, its model, the hooks in it (Blackbox's and others; ``hooks_off``: all hooks switched off), the settings that skip the person's permission prompts and why Blackbox's hooks would not run as written (``unloadable``). */
export interface AgentScopeSettings {
  /** The settings file's full path. */ path: string;
  /** Whose settings these are: user or project. */ scope?: string;
  /** The permission mode the file sets; empty when it sets none. */ permission_mode?: string;
  /** The tools the file allows without asking. */ allowed?: readonly string[];
  /** The tools the file denies. */ denied?: readonly string[];
  /** The names of the environment variables the file sets (never their values). */ env_names?: readonly string[];
  /** The model the file sets; empty when it sets none. */ model?: string;
  /** How many of Blackbox's hooks the file holds. */ blackbox_hooks?: number;
  /** How many other hooks the file holds. */ other_hooks?: number;
  /** True when the file switches every hook off. */ hooks_off?: boolean;
  /** The settings in the file that skip the person's permission prompts. */ skips_prompts?: readonly string[];
  /** Why the agent would not run Blackbox's hooks as written in this file; empty when it would. */ unloadable?: readonly string[];
}

/** One MCP server a profile configures: its name, the file that configures it and how it starts (its command line or URL, redacted). */
export interface AgentMcpServer {
  /** The MCP server's name. */ name: string;
  /** The path of the file that configures it. */ source?: string;
  /** How it starts: its command line or URL, redacted. */ launch?: string;
}

/** What one agent profile (an ``agent`` and its config ``home``, optionally for a ``project`` one of its sessions ran in) actually runs under, read from the real files (the owner's): the ``program``, its ``version`` and code signer (``signature`` in a sentence; ``signer_kind``, ``signer``, ``team``, ``verified`` — None: could not check — and ``notarised``; ``signature_pending``: being checked, ask again), where its sessions are kept (the path only), the flags of its running processes that skip prompts, its instruction files, settings, MCP servers, sub-agent and skill definitions, and the risks those facts make, in sentences. */
export interface AgentProfileDetail {
  /** The agent's id, such as claude-code. */ agent: string;
  /** The agent's name as a person reads it. */ name?: string;
  /** The path of the config home folder. */ home?: string;
  /** The project folder read with it, when one of its sessions ran there; empty otherwise. */ project?: string;
  /** The path of the agent's program found on this machine; empty when none was found. */ program?: string;
  /** The program's version; empty when not known. */ version?: string;
  /** Who signed the program, in one sentence for the person. */ signature?: string;
  /** Who signed the program: apple, app_store, developer_id, development, adhoc, unsigned, invalid, script or unknown. */ signer_kind?: string;
  /** The signer's name as the signature gives it; empty when none. */ signer?: string;
  /** The signer's team id; empty when none. */ team?: string;
  /** True when the signature verified, false when it did not; null when it could not be checked. */ verified?: boolean | null;
  /** True when the program carries a notarisation ticket. */ notarised?: boolean;
  /** True while the signature is still being checked; ask again for the result. */ signature_pending?: boolean;
  /** Where this home keeps its sessions (the path only; no session is ever opened). */ sessions_path?: string;
  /** True when that sessions folder exists yet. */ sessions_exist?: boolean;
  /** The flags of its running processes in this home that skip the person's permission prompts. */ running_flags?: readonly string[];
  /** The instruction files in effect (such as CLAUDE.md or AGENTS.md), with their redacted text. */ instructions?: readonly AgentInstructionFile[];
  /** Its settings files, per scope. */ settings?: readonly AgentScopeSettings[];
  /** The MCP servers it configures. */ mcp_servers?: readonly AgentMcpServer[];
  /** The paths of its sub-agent, skill and command definitions. */ definitions?: readonly string[];
  /** The risks these facts make, one sentence each for the person. */ risks?: readonly string[];
}

/** One Hermes or OpenClaw agent as the coverage bar names it: its ``kind``, its folder (``target``) and a ``label`` for people ("Hermes · coder", "OpenClaw"); ``seq`` and ``at``: for one the sweep protected by itself, its place in that list (rising by one each time) and when (0 otherwise). */
export interface AttachedAgent {
  /** The agent's kind: hermes or openclaw. */ kind: string;
  /** The agent's home or workspace folder. */ target?: string;
  /** A name for people, such as Hermes · coder or OpenClaw. */ label?: string;
  /** For an agent protected automatically, its place in that list (rising by one each time); 0 otherwise. */ seq?: number;
  /** For an agent protected automatically, when, in seconds since 1970; 0 otherwise. */ at?: number;
}

/** The coverage bar (the owner's): whether new agents are protected automatically (``auto_attach``; None while the settings are not read yet, never "off"), each agent Blackbox does not protect that the person did not switch off, and the recent automatic protections, newest last. */
export interface AgentAttachCoverage {
  /** True when new agents are protected automatically; null while the settings are not read yet. */ auto_attach?: boolean | null;
  /** Each agent found that Blackbox does not protect and the person did not switch off. */ unprotected?: readonly AttachedAgent[];
  /** The agents protected automatically lately, newest last. */ recent?: readonly AttachedAgent[];
}

/** What "protect every agent, now and later" did: how many agents it protected, and every error (empty: all done). */
export interface AgentProtectAll {
  /** How many agents this protected. */ protected?: number;
  /** One message per agent that could not be protected; empty when all were. */ errors?: readonly string[];
}

/** One card of the agents screen's Connected agents strip (the owner's): the agent's ``kind``, its ``folder`` and a ``label`` ("" for a local agent with no protected folder), whether it is ``active`` now, how many ``findings`` it has, whether it is ``local``, and whether it is the Hermes home Blackbox runs in (``blackbox_host``) or the one the dashboard manages. Never the node's wallet address or community counts. */
export interface ConnectedAgent {
  /** The agent's kind, such as hermes or openclaw. */ kind: string;
  /** The agent's protected home or workspace folder; empty when it has none. */ folder?: string;
  /** The folder's name, as the card shows it; empty for a local agent with no protected folder. */ label?: string;
  /** True when Blackbox's local logs hold any activity or finding from this agent (no time limit), or its own backend runs now. */ active?: boolean;
  /** How many rows the local findings log holds for this agent, counted over its newest 50,000 rows. */ findings?: number;
  /** True when the agent runs on this machine. */ local?: boolean;
  /** True for the Hermes home Blackbox itself is loaded in. */ blackbox_host?: boolean;
  /** True for the Hermes profile the dashboard runs and manages. */ dashboard_managed?: boolean;
}

/** One agent process running now with no Blackbox session (the owner's): its ``pid``, ``agent`` and product ``name``, how it was started (``launch``), its config home (``profile``), when it ``started``, its working ``folder``, and why it counts as unprotected (``reason``, plain words). */
export interface AgentUnprotectedRun {
  /** The agent process's id. */ pid: number;
  /** The agent's id, such as claude-code. */ agent: string;
  /** The agent product's name as a person reads it. */ name?: string;
  /** How it was started, such as interactive, headless, sdk or ide; unknown when it could not be told. */ launch?: string;
  /** The moved config home found in its environment; empty for the default one. */ profile?: string;
  /** When the process started, in seconds since 1970. */ started?: number;
  /** The folder it works in; empty when it could not be read. */ folder?: string;
  /** Why it counts as unprotected, in plain words. */ reason?: string;
}

/** One instance of the person's agent history export (``settings.export_history``): the instance as the owner sees it and its timeline, oldest first (at most 500 entries, as the dashboard's export holds). Never a prompt's text: a kept prompt is read by its entry's ``entry_id`` (``agents.kept_prompt``), behind the person's own switch. */
export interface ExportedInstance {
  /** The instance as the machine's owner sees it. */ instance: AgentInstance;
  /** Its timeline, oldest first, at most 500 entries; never a prompt's text. */ actions?: readonly AgentAction[];
}

/** One protection layer (hooks, sandbox, os) or coverage status (tested, covered-untested, not-covered) and the words that explain it. */
export interface AgentMapTerm {
  /** The layer's id (hooks, sandbox, os) or the status's id (tested, covered-untested, not-covered). */ id: string;
  /** The words that explain it. */ words?: string;
}

/** A vendor page the agent's row was written from, and when it was read (YYYY-MM-DD). */
export interface AgentMapSource {
  /** The address of the vendor page the agent's entry was written from. */ url: string;
  /** When the page was read, as YYYY-MM-DD. */ read?: string;
}

/** Where the agent's profiles live on each operating system. */
export interface AgentMapProfiles {
  /** Where the agent's profiles live on macOS. */ macos?: string;
  /** Where the agent's profiles live on Linux. */ linux?: string;
  /** Where the agent's profiles live on Windows. */ windows?: string;
}

/** One config scope of the agent (user, project, managed…): where it is, whether Blackbox's hooks go there, a note. */
export interface AgentMapScope {
  /** The config scope's name, such as user, project or managed. */ scope: string;
  /** Where that scope's config file lives. */ where?: string;
  /** True when Blackbox's hooks go in this scope. */ hooked?: boolean;
  /** A note on the scope; empty when none. */ note?: string;
}

/** One way the agent is started (interactive, headless, sdk…): how, whether hooks run there, a note. */
export interface AgentMapLaunch {
  /** The launch mode's name, such as interactive, headless or sdk. */ mode: string;
  /** The command or way the agent is started in this mode. */ how?: string;
  /** True when the agent runs its hooks in this mode. */ hooks_run?: boolean;
  /** A note on the mode; empty when none. */ note?: string;
}

/** One hook event of the agent: the Blackbox event ``kind`` it maps to ("" none), whether it is hooked and why not. */
export interface AgentMapEvent {
  /** The hook event's name in the agent's own words, such as PreToolUse. */ event: string;
  /** The Blackbox event it is read as, such as pre_tool; empty when it maps to none. */ kind?: string;
  /** True when Blackbox hooks this event. */ hooked?: boolean;
  /** Why the event is not hooked; empty when it is. */ why?: string;
}

/** One OS × launch mode × protection layer: its ``status`` (in ``status_label`` the words the page shows), and for a tested row the run's ``result``, the agent's and the OS's versions, the date, the Blackbox it ran with and how; ``why`` says why a row is not covered. */
export interface AgentMapCoverage {
  /** The operating system: macos, linux or windows. */ os: string;
  /** The launch mode this row covers, such as interactive or headless. */ launch: string;
  /** The protection layer: hooks (the agent's own hooks), sandbox (the agent sandbox) or os (OS-level). */ layer: "hooks" | "sandbox" | "os" | (string & {});
  /** tested (run on a real machine), covered-untested (automated tests only) or not-covered. */ status: "tested" | "covered-untested" | "not-covered" | (string & {});
  /** The status in the words the page shows; a tested row says how its run came out. */ status_label?: string;
  /** For a tested row, how the run came out: pass, partial or fail; empty otherwise. */ result?: "" | "pass" | "partial" | "fail" | (string & {});
  /** For a tested row, the agent's version it ran with; empty when not recorded. */ agent_version?: string;
  /** For a tested row, the operating system's version; empty when not recorded. */ os_version?: string;
  /** For a tested row, when it was run, as YYYY-MM-DD. */ date?: string;
  /** For a tested row, the Blackbox version it ran with. */ blackbox?: string;
  /** For a tested row, how the test was run. */ how?: string;
  /** For a row that is not covered, why not. */ why?: string;
}

/** The agent's program found on this machine and its version ("" when it gave none). */
export interface AgentMapInstalled {
  /** The path of the agent's program found on this machine. */ path: string;
  /** The program's version; empty when it gave none. */ version?: string;
}

/** One coding agent of the map: its id and name, how it starts processes, the environment variable that moves its home, its profiles, how its sub-agents are tracked, what is not covered, its sources, scopes, launch modes, hook events and coverage rows, what is installed here (None: not found) and the "newer than tested" notice. */
export interface AgentMapEntry {
  /** The coding agent's id, such as claude-code. */ id: string;
  /** The coding agent's name as a person reads it. */ name?: string;
  /** How the agent starts processes, in a few sentences. */ processes?: string;
  /** The environment variable that moves the agent's config home; empty when there is none. */ home_env?: string;
  /** Where its profiles live on each operating system. */ profiles?: AgentMapProfiles;
  /** How its sub-agents are tracked, in words. */ sub_agents?: string;
  /** What Blackbox does not cover for this agent, one sentence each. */ not_covered?: readonly string[];
  /** The vendor pages this entry was written from. */ sources?: readonly AgentMapSource[];
  /** Every config scope of the agent. */ scopes?: readonly AgentMapScope[];
  /** Every way the agent can be started. */ launch_modes?: readonly AgentMapLaunch[];
  /** Every hook event of the agent, hooked or not. */ events?: readonly AgentMapEvent[];
  /** One row per operating system, launch mode and protection layer, with its status. */ coverage?: readonly AgentMapCoverage[];
  /** The agent's program found on this machine; null when it was not found. */ installed?: AgentMapInstalled | null;
  /** A notice when the installed version is newer than every tested one, or when no test run recorded a version; empty otherwise. */ version_notice?: string;
}

/** The agents map (module doc): the registry's ``schema``, when its last test was recorded (``updated``) and with which Blackbox (``blackbox``), the engine running here (``engine_version``), the prompt-text statement, the layers' and statuses' words, and every agent in the registry's order. */
export interface AgentMap {
  /** The agents map's format version. */ schema?: number;
  /** When the map's latest test was recorded, as YYYY-MM-DD. */ updated?: string;
  /** The Blackbox version the map's latest test was recorded with (not necessarily the one running). */ blackbox?: string;
  /** The version of the Blackbox engine running here. */ engine_version?: string;
  /** A sentence saying whether Blackbox records the text of prompts. */ prompt_text?: string;
  /** The protection layers and the words that explain each. */ layers?: readonly AgentMapTerm[];
  /** The coverage statuses and the words that explain each. */ statuses?: readonly AgentMapTerm[];
  /** Every coding agent in the map, in the map's order. */ agents?: readonly AgentMapEntry[];
}

/** One turn of the conversation around a finding. */
export interface ConversationTurn {
  /** Who spoke: the user, the assistant, the system or a tool. */ role?: "user" | "assistant" | "system" | "tool" | (string & {});
  /** What was said, with known secrets removed (at most 3,000 characters). */ text?: string;
}

/** One finding occurrence. ``conversation``, ``tool_input`` and ``tool_result`` (what the tool answered) are filled only when asked for (``include=conversation``) and allowed; ``included`` says which it was, and ``truncated`` that the kept text was cut short when it was recorded. */
export interface FindingConversation {
  /** The finding this sighting is of. */ finding?: Finding;
  /** True when the conversation was asked for and allowed, so the fields below are filled. */ included?: boolean;
  /** The turns around the finding; empty unless included. */ conversation?: readonly ConversationTurn[];
  /** The tool call's input, with secrets removed; empty unless included. */ tool_input?: string;
  /** What the tool answered, with secrets removed; empty unless included. */ tool_result?: string;
  /** Always false today: nothing marks kept text as cut short; text cut at its size limit ends with ...[truncated] instead. */ truncated?: boolean;
}

/** A prompt the person chose to keep (``agent_activity.record_prompt_text``), as one entry of an agent instance's timeline: which instance and entry (``AgentAction.entry_id``), when, and its text (secrets removed when kept). */
export interface KeptPrompt {
  /** The agent instance whose timeline holds the prompt. */ instance: string;
  /** The timeline entry's id. */ entry: string;
  /** When the prompt was given, in seconds since 1970 (UTC). */ at?: number;
  /** The prompt's text, with secrets removed when it was kept. */ text?: string;
}

/** Whether the text of the person's prompts is kept (``agent_hooks.prompt_text.status``): ``recording`` (their switch, ``agent_activity.record_prompt_text``), ``days`` (how long history, and so kept text, is kept), ``stored`` (timeline entries that hold text now), ``since`` (when the switch last changed; 0 = never) and the state in one plain ``statement``. Never a prompt's text. */
export interface PromptTextState {
  /** True when the person's switch to keep the text of their prompts is on. */ recording?: boolean;
  /** How many days history, and so any kept text, is kept. */ days?: number;
  /** How many timeline entries hold prompt text now. */ stored?: number;
  /** When the switch last changed, in seconds since 1970 (UTC); 0 when it never did. */ since?: number;
  /** The state in one plain sentence for the person; never a prompt's text. */ statement?: string;
}

/** A watch rule pre-filled from one stored finding (``watch``: a host or a package to watch before blocking): ``suggested`` False when the finding names neither, or is a watch rule's own finding; else its ``kind`` ("host" or "package"), the normalised ``value`` and a ``note`` naming the finding. */
export interface WatchSuggestion {
  /** False when the finding names no host or package to watch, or is a watch rule's own finding. */ suggested?: boolean;
  /** What to watch: host or package; empty when nothing is suggested. */ kind?: string;
  /** The host or package name to watch, normalised; empty when nothing is suggested. */ value?: string;
  /** A note naming the finding the suggestion came from; empty when nothing is suggested. */ note?: string;
}

/** One tier's sync progress: how many rules it holds (``count``), its ``state`` (Blackbox's word, such as ``ready``, ``syncing``, ``empty``, ``unreachable``, ``not-subscribed``, ``paused``) and the ``label`` a page shows for it. */
export interface TierProgress {
  /** How many rules this tier of the threat graph holds on this machine right now. */ count?: number;
  /** Where the tier's sync stands: verified tier ready, syncing, incomplete, empty, unreachable or not-subscribed; community tier ready, paused or not-configured. */ state?: string;
  /** The few words a page shows for this tier's progress. */ label?: string;
}

/** Each tier's sync progress: the verified graph (``public``) and the community's reports (``community``, live on its own: a pulse can change it with no verified sync at all). */
export interface GraphSyncProgress {
  /** The verified threat graph's sync progress; null when it could not be read. */ public?: TierProgress | null;
  /** The community reports' sync progress, which can change without any verified sync; null when unread. */ community?: TierProgress | null;
}

/** Where a verified check's answer comes from right now (the dashboard's verified-sync meter): ``state`` — ``live`` (the store answers), ``loading`` (it answers, but its first download is not complete), ``partial`` (it answers, but some verified assets are not believed: checks flag, clear nothing), ``fallback`` (the store is down and the opt-in local index answers), ``paused`` (the store is down and nothing answers), ``not-live`` (no store yet) or ``unknown`` (the node is not answering); ``label`` the few words beside the mark, ``text`` the sentence. */
export interface LookupSource {
  /** Where verified checks get their answer: live store, loading, partial, local fallback, paused, not-live or unknown. */ state?: "live" | "loading" | "partial" | "fallback" | "paused" | "not-live" | "unknown" | (string & {});
  /** The few words shown beside the verified-sync mark. */ label?: string;
  /** One sentence saying where verified checks get their answer right now. */ text?: string;
}

/** The local copy of the threat graph: how current it is and how many rules it holds. The owner also reads the verified-sync meter (null for anyone else: it says what this machine holds): assets the node downloaded (``downloaded_assets``, with ``downloaded_triples``), turned into rules (``compiled_assets``), the graph's size (``graph_assets``: None while the node has not said it), ``percent_downloaded``, the sync's step as a sentence (``phase_text``, "" when there is nothing to say) and where verified answers come from (``lookups``), each tier's progress (``sync_progress``) and ``community_version`` (it moves when the community tier changes: a page reloads its community view on it). A number nobody could read is None, never 0. */
export interface ThreatStatus {
  /** How current the local threat graph is: synced (last sync finished), syncing, behind, unavailable or unknown. */ state: "synced" | "syncing" | "behind" | "unavailable" | "unknown" | (string & {});
  /** How many verified-graph rules this machine holds (a count). */ verified_rules?: number;
  /** How many community-graph rules this machine holds (a count). */ community_rules?: number;
  /** When the last finished sync ended, in seconds since 1970; null when no sync has finished. */ last_sync?: number | null;
  /** Owner only: how many graph assets the local node has downloaded; null when it could not be read. */ downloaded_assets?: number | null;
  /** Owner only: how many downloaded assets were turned into rules; null when it could not be read. */ compiled_assets?: number | null;
  /** Owner only: how many assets the verified graph holds in all; null while the node has not said. */ graph_assets?: number | null;
  /** Owner only: how many graph statements (triples) the local node has downloaded; null when unread. */ downloaded_triples?: number | null;
  /** Owner only: how much of the graph is downloaded, as a percentage from 0 to 100; null when unread. */ percent_downloaded?: number | null;
  /** Owner only: the sync's current step as a sentence; empty when there is nothing to say, null when unread. */ phase_text?: string | null;
  /** Owner only: where verified checks get their answer right now; null when it could not be read. */ lookups?: LookupSource | null;
  /** Owner only: each graph tier's sync progress; null when it could not be read. */ sync_progress?: GraphSyncProgress | null;
  /** Owner only: a version tag that changes whenever the community tier changes; null when unread. */ community_version?: string | null;
}

/** What the threat graph says about one value (a domain, an address, a package). */
export interface ThreatMatch {
  /** The value that was looked up (a domain, an address, a package and so on). */ value: string;
  /** True when the threat graph lists the value. */ found?: boolean;
  /** Which tier lists it: verified or community; null when the value was not found. */ tier?: string | null;
  /** The matching rule's category, such as dependency or ioc; null when not found. */ category?: string | null;
  /** The matching rule's severity, such as low, medium, high or critical; null when not found. */ severity?: string | null;
  /** The matching rule's title or name; null when not found. */ title?: string | null;
}

/** The community tier as this node holds it: its threats (``community_threats``), those 2 or more reporters corroborate (``corroborated_2plus``), the ones first and last seen in the last day (``new_today``, from this node's own observations, never a reporter's clock), how many machines contribute (``contributing_agents``, distinct verified signers; None with no graph set), this node's standing with the graph as a sentence (``join_text``, ``admission_text``; None with no graph set) and whether it shares its own reports (``sharing_enabled``: read only here; only the person turns sharing on). */
export interface CommunityStats {
  /** How many threats the community tier holds on this machine (a count). */ community_threats?: number;
  /** How many community threats two or more reporters have reported (a count). */ corroborated_2plus?: number;
  /** How many community threats this machine first and last saw within the last 24 hours (a count). */ new_today?: number;
  /** How many distinct verified signers sent reports; null when no threat graph is set up. */ contributing_agents?: number | null;
  /** A sentence on whether this machine is connected to the community graph; null when no graph is set up. */ join_text?: string | null;
  /** A sentence on whether this machine is admitted to the community graph; null when no graph is set up. */ admission_text?: string | null;
  /** True when the person has turned on sharing this machine's own reports; read-only here. */ sharing_enabled?: boolean;
}

/** How many rows of a graph page's whole filtered result have one ``name`` (a category or an ecosystem). */
export interface GraphCount {
  /** The category or ecosystem this count is for. */ name: string;
  /** How many rows of the whole filtered result have this category or ecosystem. */ count?: number;
}

/** One threat of a graph page: its ``identifier``, ``category`` (always from the identifier), ``severity`` and ``name``; a community row also its ``stage`` and ``stage_reason``, its ``enforcement`` and how many reporters (``reporter_count``). Community text is other people's: sanitised and capped. Never a rule's pattern. */
export interface GraphRow {
  /** The threat's identifier, the key that names its rule. */ identifier: string;
  /** The threat's category, taken from its identifier (dependency, ioc, injection and so on). */ category?: string;
  /** The threat's severity, such as low, medium, high or critical. */ severity?: string;
  /** The threat's name as the graph gives it. */ name?: string;
  /** Community rows only: how far its reports went (reported, held, corroborated and so on); empty otherwise. */ stage?: string;
  /** Community rows only: why it is at that stage, in words; empty otherwise. */ stage_reason?: string;
  /** Community rows only: monitor (records only) or flag, as community rules never block; empty for other rows. */ enforcement?: string;
  /** Community rows only: how many reporters reported it; 0 otherwise. */ reporter_count?: number;
}

/** One page of a threat-graph tier (``public`` or ``community``): its ``rows`` from ``offset`` (at most ``limit``), the ``total`` of the whole filtered result, whether more follow (``partial``), and that result's ``category_totals`` and ``ecosystem_totals``. ``live_unavailable`` says why the public tier's live part (its dependency and indicator tiers, read from the node's store) is missing ("" when it answered), and ``total_capped`` that a search stopped counting at its cap (read the total as "this many or more"). */
export interface GraphPage {
  /** Which tier this page is from: public (the verified graph) or community. */ tier?: "public" | "community" | (string & {});
  /** How many rows the whole filtered result holds, across all pages. */ total?: number;
  /** True when more rows follow after this page. */ partial?: boolean;
  /** The position in the whole result of this page's first row, counted from 0. */ offset?: number;
  /** The most rows this page could carry. */ limit?: number;
  /** This page's threats, in order. */ rows?: readonly GraphRow[];
  /** Row counts per category over the whole filtered result. */ category_totals?: readonly GraphCount[];
  /** Row counts per package ecosystem over the whole filtered result. */ ecosystem_totals?: readonly GraphCount[];
  /** Why the public tier's part read live from the node is missing; empty when it answered. */ live_unavailable?: string;
  /** True when a search stopped counting at its cap, so read total as that many or more. */ total_capped?: boolean;
}

/** What the community tier says of one identifier: its ``stage`` (Blackbox's closed word: how far the reports went) and ``stage_reason``, its ``enforcement`` (community rules only flag), how many ``reporters`` it has, and when THIS node first and last saw a report (``first_seen``, ``last_seen``: epoch seconds; None when unknown). The words come from reports other people sent: control characters are stripped and each is capped. */
export interface CommunityStanding {
  /** How far the community's reports went: reported, held, corroborated, deferred, rejected, revoked or expired. */ stage?: string;
  /** Why the identifier is at that stage, in words (from other people's reports, cleaned and capped). */ stage_reason?: string;
  /** What the community rule does: monitor (records only) or flag; community rules never block. */ enforcement?: string;
  /** How many reporters reported this identifier (a count). */ reporters?: number;
  /** When this machine first saw a report of it, in seconds since 1970; null when unknown. */ first_seen?: number | null;
  /** When this machine last saw a report of it, in seconds since 1970; null when unknown. */ last_seen?: number | null;
}

/** One rule of the threat graph, by its ``identifier``: a ``verified`` rule, or a ``community`` one when only the community tier lists it. ``name`` and ``severity`` are the graph's; ``advisory_id`` an advisory it names. ``community`` is what the community tier says of the same identifier (None when it does not list it). ``category`` is the identifier's kind of rule (dependency, injection, escalation, fileaccess, skill, secret, ioc, other); ``kind`` what the graph calls the threat (malware, phishing, vulnerability, …). A package rule names its ``ecosystem``, ``package``, ``version`` and ``fixed_version``; an injection its ``owasp`` category; an escalation its ``tool`` and ``arg_shape``; a file access its ``tool`` and ``file_category``; an indicator its ``ioc_type`` and the feed it came from (``source_id``); a skill its ``skill``, ``skill_version`` and ``danger_shape``. ``references`` are advisories and links (text: a client checks a link before it opens one), ``sources`` the graph's sources, ``modified`` when the graph last changed the rule. A field the graph does not fill is "". */
export interface ThreatRule {
  /** The rule's identifier, the key it was looked up by. */ identifier: string;
  /** Which tier the rule comes from: verified, or community when only the community lists it. */ tier?: "verified" | "community" | (string & {});
  /** The rule's kind, from its identifier: dependency, injection, escalation, fileaccess, skill, secret, ioc or other. */ category?: string;
  /** What the graph calls the threat, such as malware, phishing or vulnerability; empty when not given. */ kind?: string;
  /** The graph's description of the threat; empty when not given. */ description?: string;
  /** Advisories and links about the threat, as text; check a link before opening it. */ references?: readonly string[];
  /** Package rules: the package ecosystem, such as npm or PyPI; empty otherwise. */ ecosystem?: string;
  /** Package rules: the package's name; empty otherwise. */ package?: string;
  /** Package rules: the affected version; empty otherwise. */ version?: string;
  /** Package rules: the first version with the fix; empty when none is known. */ fixed_version?: string;
  /** Injection rules: the OWASP category it falls under; empty otherwise. */ owasp?: string;
  /** Escalation and file-access rules: the agent tool the rule watches; empty otherwise. */ tool?: string;
  /** Escalation rules: the shape of the tool arguments that make the call dangerous; empty otherwise. */ arg_shape?: string;
  /** File-access rules: the kind of file the rule protects; empty otherwise. */ file_category?: string;
  /** Indicator rules: the indicator's type, such as a domain, an address or a URL; empty otherwise. */ ioc_type?: string;
  /** Indicator rules: the feed the indicator came from; empty otherwise. */ source_id?: string;
  /** Skill rules: the agent skill's name; empty otherwise. */ skill?: string;
  /** Skill rules: the affected skill version; empty otherwise. */ skill_version?: string;
  /** Skill rules: what makes the skill dangerous; empty otherwise. */ danger_shape?: string;
  /** The sources the graph names for the rule. */ sources?: readonly string[];
  /** Who the graph credits as the rule's contributor; empty when it names none. */ contributor?: string;
  /** When the graph last changed the rule, as the graph's dateModified text; empty when not given. */ modified?: string;
  /** The rule's name as the graph gives it; empty when not given. */ name?: string;
  /** The rule's severity as the graph gives it, such as low, medium, high or critical; empty when not given. */ severity?: string;
  /** The id of an advisory the rule names; empty when it names none. */ advisory_id?: string;
  /** What the community tier says of the same identifier; null when the community does not list it. */ community?: CommunityStanding | null;
}

/** What an installed add-on serves on a shield: ``shield`` and ``name`` say which, ``provider`` is the add-on's package, ``data`` its record as JSON (the listing's ``schema`` describes it). */
export interface ShieldAddition {
  /** The shield the addition is served on. */ shield: string;
  /** The addition's name on that shield. */ name: string;
  /** The package name of the add-on that serves it. */ provider: string;
  /** The add-on's own record as JSON; the listing's schema describes it. */ data: Record<string, unknown>;
}

/** One addition a shield serves: ``method`` GET (it only reads) or POST (it changes); ``params``, the query names a GET reads; ``schema``, the JSON Schema of its ``data``; ``judged``, a POST that may wait for the person (428). */
export interface ShieldAdditionInfo {
  /** The addition's name on the shield. */ name: string;
  /** GET when it only reads, POST when it changes something. */ method: string;
  /** The package name of the add-on that serves it. */ provider: string;
  /** The query parameter names a GET addition reads; empty when it reads none. */ params: readonly string[];
  /** The JSON Schema of the data the addition answers. */ schema: Record<string, unknown>;
  /** True for a POST that may wait for the person's confirmation (answered with HTTP 428). */ judged?: boolean;
}

/** A change sent to addition ``name`` of a shield: ``body`` is the add-on's own (its JSON object, as it takes it). */
export interface AdditionChange {
  /** The addition on the shield the change is sent to. */ name: string;
  /** The add-on's own JSON object for the change, as the add-on takes it. */ body: Record<string, unknown>;
}

/** One finding of an activity entry: its title (secrets removed). */
export interface ActivityFinding {
  /** The finding's title, with secrets removed. */ title?: string;
}

/** One entry of the activity trail. ``at`` is when (unix seconds; 0 when the row has no time), ``event`` the hook event (``pre_tool_call``, ``session_start``, ``flagged`` for a finding's own row, …), ``agent`` the agent that recorded it (``hermes``, ``claude-code``, …), ``tool`` and ``tool_call_id`` the tool call it is about ("" when none), ``decision`` what the hook decided ("" when it recorded none), ``finding_count`` how many findings the row holds and ``findings`` each one's title (at most ``engine.activity.MAX_FINDINGS``). */
export interface ActivityEntry {
  /** When it happened, in seconds since 1970 (UTC); 0 when the record has no time. */ at?: number;
  /** The hook event, such as pre_tool_call, session_start, or flagged for a finding's own entry. */ event?: string;
  /** The agent that recorded it, such as hermes or claude-code. */ agent?: string;
  /** The tool the call was to; empty when the entry is about no tool call. */ tool?: string;
  /** The id of the tool call it is about; empty when none. */ tool_call_id?: string;
  /** What the hook decided; empty when it recorded no decision. */ decision?: string;
  /** How many findings the entry holds. */ finding_count?: number;
  /** Each finding's title (at most 50). */ findings?: readonly ActivityFinding[];
}

/** Network Shield's enforcer (the system protection helper). ``running`` is true only while the helper is installed and its last report is fresh — measured from the report's age, never a saved flag; ``blocked_total`` is how many lookups it refused and ``firewall_dropped`` how many connections its firewall dropped, since it last started. */
export interface OverviewEnforcer {
  /** True only while the system protection helper is installed and its last report is fresh. */ running?: boolean;
  /** How many name lookups the helper has refused in all, a running total kept in Network Shield's state file. */ blocked_total?: number;
  /** Packets the helper's firewall rules dropped: on Linux since the helper started, on macOS since its rules last loaded; 0 when off. */ firewall_dropped?: number;
}

/** One health item: what is wrong (``message``) and what to do about it (``what_to_do``). ``kind`` is its class: ``action`` (the person should act), ``security`` or ``info`` (nothing to do, protection unchanged); ``red`` says whether a screen may show it red — never for ``info``. */
export interface OverviewHealthItem {
  /** What is wrong, in words for the person. */ message?: string;
  /** What to do about it. */ what_to_do?: string;
  /** True when a screen may show the item in red; never for info. */ red?: boolean;
  /** action (the person should act), security (a protection problem) or info (nothing to do, protection unchanged). */ kind?: "action" | "security" | "info" | (string & {});
}

/** The overview. ``today_checked`` is how many agent actions Blackbox checked in the last 24 hours (a rolling window, counted exactly from the activity trail: a finding's own entry is not an action); ``enforcer`` is Network Shield's enforcer; ``items`` the health items, red ones first; ``ruleset_age`` the seconds since the threat ruleset was last synced (null when it never was). */
export interface Overview {
  /** How many rows the activity trail holds from the last 24 hours, every row but a finding's own (session starts and prompts count). */ today_checked?: number;
  /** Network Shield's enforcer: whether it runs and what it stopped. */ enforcer?: OverviewEnforcer;
  /** The health items, red ones first; empty when all is well. */ items?: readonly OverviewHealthItem[];
  /** Seconds since the threat ruleset was last synced; null when it never was. */ ruleset_age?: number | null;
}

/** One threat a session met. ``identifier`` names the threat (two sessions' rows share it), ``occurrence`` this one meeting (32 hex digits; "" for a row written before occurrences existed, and for a Playground test, which the gated read does not read). ``found_in`` is where an injection was met (a closed word), ``decision`` what the hook decided (``block`` / ``flag``, "" for older rows), ``at`` when (seconds since the epoch). ``sandbox``: a Playground test, served only to the owner while sandbox mode is on. */
export interface LocalThreat {
  /** The threat's identifier; the same threat met in two sessions shares it. */ identifier?: string;
  /** The threat's category, such as dependency or injection; other when the log names none. */ category?: string;
  /** The threat's severity: info, low, medium, high or critical; info when the log names none. */ severity?: string;
  /** The threat's title as the dashboard shows it. */ title?: string;
  /** What found it, such as public (verified graph), community, custom (a local rule), secret, llm or heuristic. */ source?: string;
  /** True when a verified rule found it, false for an unconfirmed (heuristic) finding. */ confirmed?: boolean;
  /** The agent tool the threat was met in; empty when none. */ tool?: string;
  /** When it was met, in seconds since 1970. */ at?: number;
  /** Injections only: where it was met, such as in tool output; empty otherwise. */ found_in?: string;
  /** What Blackbox did: block, flag, flag (local override) or too-late (meant to stop it, but its answer came too late); empty for older rows. */ decision?: string;
  /** The id of this one meeting (32 hex digits) for the gated details read; empty for old rows and tests. */ occurrence?: string;
  /** True when this is a Playground test, shown only to the owner while sandbox mode is on. */ sandbox?: boolean;
}

/** One thing a session did, at ``at``. ``kind`` says which fields it fills: ``api`` its ``model`` and ``provider``; ``tool`` its ``tool``, ``tool_call_id``, ``result_status`` and ``duration_ms`` (0: not known); ``file`` its ``path``, ``mode`` and ``tool``; ``dependency`` its ``ecosystem``, ``package``, ``version`` and ``tool``; ``threat`` a threat met outside a tool call. ``threats`` are the threats this event met. Never the tool's command or input. */
export interface LocalEvent {
  /** What the event is: api (a model request), tool (a tool call), file, dependency (an install) or threat. */ kind?: "api" | "tool" | "file" | "dependency" | "threat" | (string & {});
  /** When it happened, in seconds since 1970. */ at?: number;
  /** The agent tool that did it (tool, file, dependency and threat events); empty otherwise. */ tool?: string;
  /** Model requests only: the model asked; empty otherwise. */ model?: string;
  /** Model requests only: the model provider; empty otherwise. */ provider?: string;
  /** Tool calls only: the agent's id for the call; empty otherwise. */ tool_call_id?: string;
  /** Tool calls only: how the call ended, ok, error or blocked; empty while unknown. */ result_status?: string;
  /** Tool calls only: how long the call took, in milliseconds; 0 when not known. */ duration_ms?: number;
  /** File events only: the file the agent touched; empty otherwise. */ path?: string;
  /** File events only: how the file was touched, such as read or write; empty otherwise. */ mode?: string;
  /** Dependency events only: the package ecosystem, such as npm or PyPI; empty otherwise. */ ecosystem?: string;
  /** Dependency events only: the package installed; empty otherwise. */ package?: string;
  /** Dependency events only: the version installed; empty when not given. */ version?: string;
  /** The threats this event met; never the tool's command or input. */ threats?: readonly LocalThreat[];
}

/** One agent session on this machine. ``id`` is the session's own id ("unattributed" for rows that name none), ``short_id`` its last six characters ("local" for none); ``start`` / ``end`` its first and last event (0: none), ``duration_ms`` between them; ``threat_count`` / ``max_severity`` / ``tool_count`` over its events, which are in time order. ``sandbox``: the Playground's tests (served only to the owner while sandbox mode is on). */
export interface LocalSession {
  /** The session's own id; unattributed for log rows that name no session. */ id?: string;
  /** The last six characters of the session's id; local when it has none. */ short_id?: string;
  /** The agent that ran the session, such as hermes or claude-code. */ agent?: string;
  /** The last model the session asked; empty when it made no model request. */ model?: string;
  /** Where the session stands: active, completed, interrupted (shut down or restarted) or ended. */ status?: "active" | "completed" | "interrupted" | "ended" | (string & {});
  /** True when the log recorded the session's end. */ ended?: boolean;
  /** When its first event happened, in seconds since 1970; 0 when it has none. */ start?: number;
  /** When its last event happened, in seconds since 1970; 0 when it has none. */ end?: number;
  /** The time between its first and last event, in milliseconds; 0 when not known. */ duration_ms?: number;
  /** How many threats its events met (a count). */ threat_count?: number;
  /** The highest severity among its threats; empty when it met none. */ max_severity?: string;
  /** How many tool calls it made (a count). */ tool_count?: number;
  /** True for the Playground's tests, shown only to the owner while sandbox mode is on. */ sandbox?: boolean;
  /** What the session did, in time order. */ events?: readonly LocalEvent[];
}

/** This machine's sessions, newest first (at most the number asked for, of each kind). ``session_count`` and ``threat_count`` are the REAL totals, never a Playground test; ``sandbox`` says the Playground's tests are among the sessions (the owner's read while sandbox mode is on). */
export interface LocalGraph {
  /** This machine's agent sessions, newest first, at most the number asked for (up to twice that in playground mode). */ sessions?: readonly LocalSession[];
  /** How many real sessions the logs hold in all, never counting Playground tests. */ session_count?: number;
  /** How many threats the real sessions met in all, never counting Playground tests. */ threat_count?: number;
  /** True when the Playground's tests are among the sessions (the owner's read in sandbox mode). */ sandbox?: boolean;
}

/** One labelled fact of a shield event; ``mono``: shown in a fixed-width font. */
export interface ShieldEventFact {
  /** The fact's name, such as "Path" or "Agent". */ label: string;
  /** The fact's value. */ value?: string;
  /** True when the value should be shown in a fixed-width font (a path, a command, an address). */ mono?: boolean;
}

/** One step of the session around a shield event (a model call, a tool call, a file read …): the agent's own action, never the person's words; ``this``: the step the event is about. */
export interface ShieldEventStep {
  /** What kind of step it was: "api" (a model call), "tool", "file", "dependency" or "threat". */ type: string;
  /** When the step happened, in seconds since 1970. */ at?: number;
  /** The tool the agent used in this step; empty when none. */ tool?: string;
  /** A short line saying what the agent did in this step. */ label?: string;
  /** How the tool call ended: "ok", "error" or "blocked"; empty when not known. */ result?: string;
  /** What Blackbox did about threats found in this step: "blocked" and/or "flagged". */ threats?: readonly string[];
  /** The titles of the threats found in this step, at most four. */ threat_titles?: readonly string[];
  /** True for the step the event is about. */ this?: boolean;
}

/** The agent session a shield event happened in. */
export interface ShieldEventSession {
  /** A short id of the agent session; empty when the event has no session. */ id?: string;
  /** The agent the session belongs to. */ agent?: string;
  /** The AI model the session used; empty when not known. */ model?: string;
  /** When the session's first step happened, as text of seconds since 1970; empty when not known. */ start?: string;
  /** When the session's latest step happened, as text of seconds since 1970; empty when not known. */ end?: string;
  /** How the session stands: "active", "completed", "interrupted" or "ended"; empty when not known. */ status?: string;
  /** How many steps the session holds. */ steps?: number;
}

/** One event of a shield's local report (the shields screen's events): what happened, what to do, its facts and the session's steps. ``story`` is HTML-safe text with a few bold spans. A LIST never serves the person's request: ``asked`` is always "", and ``story`` is "" for an event whose story would hold the request (Trader Shield's, until its prose is built without it). ``event_id``: the event's one id (``shields.event_id``: derived from the event, never its place); the one-event read takes it. ``sandbox``: a Playground test, read from the sandbox's own logs (the old page's ``"sandbox": true``, its SANDBOX tag) — only to the owner while sandbox mode is on (the list, and the one-event read by the id the list gave); never a real event. */
export interface ShieldEvent {
  /** When the event happened, in seconds since 1970. */ at: number;
  /** The identifier of the rule or finding behind the event, such as "files:file-hit". */ identifier: string;
  /** A one-line title of what happened. */ title?: string;
  /** How serious the event is: "info", "low", "medium", "high" or "critical". */ severity?: string;
  /** What Blackbox did: "blocked" (stopped it), "flagged" (let it run and marked it) or "seen" (only noticed). */ outcome?: string;
  /** The tool or channel the action went through; empty when none. */ tool?: string;
  /** The agent's command or action, with secrets removed; empty when the event has none. */ command?: string;
  /** Always empty in a list; the single-event read gives the person's latest request before the action. */ asked?: string;
  /** A logo's path on this engine (such as a wallet's logo); empty when none. */ logo?: string;
  /** What happened, in sentences of HTML-safe text with a few bold spans; empty in a list when it would hold the request. */ story?: string;
  /** The agent session the event happened in; its fields are empty when there is none. */ session?: ShieldEventSession;
  /** What the person can do about the event, one sentence each, in the order the shield wrote them; empty when nothing. */ what_to_do?: readonly string[];
  /** The event's labelled facts, in the order they are shown. */ facts?: readonly ShieldEventFact[];
  /** The steps of the agent session around the event. */ timeline?: readonly ShieldEventStep[];
  /** The event's stable id (16 hex digits); pass it to the single-event read. */ event_id?: string;
  /** True for a Playground test read from the sandbox's own logs, never a real event. */ sandbox?: boolean;
}

/** One protected item as the person wrote it: a file, a folder or (built in only) a pattern; whether it exists and how many times an agent was refused it lately. ``built_in``: protected from install by the engine's own list (not removable here); ``enforced``: such an item is refused, not only flagged, in Audit mode. */
export interface ProtectedItem {
  /** The protected file, folder or pattern, written as the person or the built-in list wrote it. */ item: string;
  /** "file", "folder", or "pattern" (a name pattern such as "*.pem", built-in items only). */ kind: "file" | "folder" | "pattern" | (string & {});
  /** True when the item is on disk now (always true for a built-in item). */ exists?: boolean;
  /** How many of the latest refusals were for this item (always 0 for a built-in item). */ hits?: number;
  /** True when Blackbox protects the item from install; such an item cannot be removed here. */ built_in?: boolean;
  /** True for every built-in item; built-in items are refused in Block mode and only flagged in Audit mode. */ enforced?: boolean;
}

/** One refusal: when, what kind, the protected ``item`` and the ``path`` asked for, the ``route`` it was reached by, the agent, its tool and the decision, and the agent ``instance`` (and ``sub_agent``) it belongs to ("" unknown). */
export interface FileRefusal {
  /** When the agent was refused, in seconds since 1970. */ at: number;
  /** What was caught: "file-hit", "folder-hit" or "protected-mention" (a prompt named a protected item). */ kind: string;
  /** The protected item the agent reached for, as the person wrote it. */ item: string;
  /** The path the agent asked for; filled for every refusal except a prompt that only named the item. */ path: string;
  /** How the item was reached, such as "read", "copy", "write", "mention" or "sandbox". */ route?: string;
  /** The agent that was refused; empty when not known. */ agent?: string;
  /** The tool the agent called; empty when none. */ tool?: string;
  /** What Blackbox decided: "block" (refused) or "flag" (let through and marked). */ decision?: string;
  /** The running agent instance the refusal belongs to; empty when not known. */ instance?: string;
  /** The sub-agent the refusal belongs to; empty when none or not known. */ sub_agent?: string;
}

/** One change the system protection helper saw: a file ``created``, ``modified``, ``removed``, ``renamed`` or ``changed``, or an access the OS sandbox ``denied``; under which protected ``item`` or watched folder (``scope``). ``cursor`` orders changes: read on from the last one. ``program`` is "" when the OS can not say. */
export interface FileChange {
  /** The change's place in order, as text; pass the last one you read to read on from there. */ cursor: string;
  /** When the change happened, in seconds since 1970. */ at: number;
  /** The absolute path of the file that changed. */ path: string;
  /** The change: "created", "modified", "removed", "renamed", "changed", or "denied" (the sandbox refused an access). */ kind: "created" | "modified" | "removed" | "renamed" | "changed" | "denied" | (string & {});
  /** The protected item or watched folder the change falls under. */ item: string;
  /** "protected" when it is inside a protected item, "watched" when it is inside a watched folder. */ scope: "protected" | "watched" | (string & {});
  /** The program that made the change; empty when the system cannot say (only refusals name it). */ program?: string;
}

/** One layer of the OS sandbox (Linux has several; macOS's one is not listed apart): enforced "yes" or "no", why. */
export interface SandboxLayer {
  /** The name of the sandbox layer, such as "files" or "privileges". */ layer: string;
  /** "yes" when the layer is in force on this machine, "no" when it is not. */ enforced: "yes" | "no" | (string & {});
  /** What the layer does, or why it is not in force. */ note?: string;
}

/** One way of starting an agent, and whether the sandbox's launchers reach it (``how``: the startup file, or why not). */
export interface SandboxLaunch {
  /** A way of starting an agent, in words (such as a kind of terminal window). */ launch: string;
  /** True when Blackbox's sandbox launchers come first on PATH for that way of starting. */ covered?: boolean;
  /** The startup file that puts the launchers first, or why that way is not covered. */ how?: string;
}

/** One coding agent: its commands, whether it is picked for the sandbox and its launchers are in place, and how it is protected (in the sandbox, only its shells, or hooks only), with the note that says why. */
export interface SandboxAgent {
  /** The agent's id, such as "claude-code". */ id: string;
  /** The agent's name as a person reads it. */ name: string;
  /** The commands that start the agent, which Blackbox's launchers stand in for. */ commands?: readonly string[];
  /** True when the person picked this agent to run in the sandbox. */ sandboxed?: boolean;
  /** True when every launcher the agent needs is in place; false for an agent not picked, except Hermes, whose launchers are checked either way. */ launcher?: boolean;
  /** How the agent runs, in the words every screen shows: sandboxed (kernel-enforced), terminal tool sandboxed with execute_code on hooks only, or hooks only. */ protection?: "sandboxed" | "shells" | "hooks" | (string & {});
  /** A sentence saying why the agent has that protection. */ protection_note?: string;
}

/** One GUI editor Blackbox can open inside the sandbox, and whether it is installed. */
export interface SandboxApp {
  /** The editor's id, such as "cursor" or "windsurf". */ id: string;
  /** The editor's name as a person reads it. */ name: string;
  /** True when the editor is installed on this machine. */ installed?: boolean;
  /** What the person should know before opening the editor inside the sandbox. */ note?: string;
}

/** The OS sandbox: ``unavailable`` says why it can not run here ("" when it can); its layers, its profile's place, whether its launchers are first on PATH, the restart note, the agents, which ways of starting one it reaches, and the editors it can open. */
export interface SandboxStatus {
  /** Why the sandbox cannot run on this machine; empty when it can. */ unavailable?: string;
  /** The sandbox's layers and whether each is in force (empty on systems with a single layer, such as macOS). */ layers?: readonly SandboxLayer[];
  /** The path of the sandbox's profile file; empty when it has not been written. */ profile?: string;
  /** True when a shell startup file puts Blackbox's sandbox launchers first on PATH. */ on_path?: boolean;
  /** A reminder that an agent already running keeps its old protection until it restarts. */ restart_note?: string;
  /** Every coding agent the sandbox knows and how each is protected. */ agents?: readonly SandboxAgent[];
  /** Each way of starting an agent and whether the sandbox's launchers reach it. */ coverage?: readonly SandboxLaunch[];
  /** The graphical editors Blackbox can open inside the sandbox. */ apps?: readonly SandboxApp[];
}

/** One file or folder, written from ``~/`` or ``/`` (never the whole disk, the home folder or a system folder). */
export interface ProtectRequest {
  /** The file or folder to protect or stop protecting, starting with "~/" or "/". */ path: string;
}

/** A GUI editor to relaunch inside the sandbox: ``cursor`` or ``windsurf``. */
export interface OpenInSandbox {
  /** The editor to relaunch inside the sandbox: "cursor" or "windsurf". */ app: string;
}

/** What File Shield says about the editor it opened. */
export interface SandboxOpened {
  /** File Shield's sentence about the editor it opened. */ message?: string;
}

/** A permission Blackbox stopped asking an agent instance about after several denials (it refuses them until ``until``): one line for the person, never another question. */
export interface AskHeldBack {
  /** The agent whose requests Blackbox stopped asking about. */ agent?: string;
  /** The agent instance (one running copy of the agent) it stopped asking about. */ instance?: string;
  /** The permission Blackbox stopped asking about for that instance. */ capability?: string;
  /** How many targets the instance has asked for under this permission in all (a count). */ asked?: number;
  /** When Blackbox starts asking again, in seconds since 1970; until then the requests are refused. */ until?: number;
  /** One line for the person saying what was held back, shown instead of more questions. */ text?: string;
}

/** One permission as the card sets it: what it unlocks, what the agent meets while it is blocked, what relaxing it can cost, its strict ``default``, the ``modes`` it may take and the ``mode`` in force for the scope; ``set_here`` when a rule for exactly that scope decides it (the card then offers the wider setting). ``applies`` "now" or "after restart", said in words in ``applies_line``. A permission that is not ``controllable`` yet says why in ``note``. ``ports``: it takes a list of ports (``local-ports``: the localhost ports still reachable while it is blocked, set with ``PermissionChange.ports``). */
export interface CataloguePermission {
  /** The permission's id, the name a rule uses for it. */ id: string;
  /** The permission's name as the person reads it. */ name: string;
  /** What an agent can do when the permission is allowed. */ unlocks?: string;
  /** What the agent meets while the permission is blocked. */ when_blocked?: string;
  /** What allowing the permission can cost the person. */ cost?: string;
  /** The mode the permission has when nobody set one: block, ask or allow. */ default?: "block" | "ask" | "allow" | (string & {});
  /** The modes this permission may take (block, ask, allow). */ modes?: readonly string[];
  /** The mode in force for the scope shown: block (refused), ask (the person answers) or allow. */ mode?: "block" | "ask" | "allow" | (string & {});
  /** True when a rule for exactly this scope decides the mode, so clearing it falls back to the wider setting. */ set_here?: boolean;
  /** When a change takes effect: now, or after restart (the agent must restart). */ applies?: "now" | "after restart" | (string & {});
  /** When a change takes effect, said as a sentence. */ applies_line?: string;
  /** False when the permission can not be set on this machine yet; note says why. */ controllable?: boolean;
  /** Why the permission is not controllable here; empty when it is. */ note?: string;
  /** True when the permission takes a list of local ports that stay reachable while it is blocked. */ ports?: boolean;
}

/** One rule for an agent and/or a project ("" = every one); ``target`` and ``ports`` narrow some permissions. */
export interface PermissionRule {
  /** The id of the permission the rule sets. */ permission: string;
  /** What the rule sets: block (refused), ask (the person answers) or allow. */ mode: "block" | "ask" | "allow" | (string & {});
  /** The agent the rule is for; empty means every agent. */ agent?: string;
  /** The project folder the rule is for; empty means every project. */ project?: string;
  /** The project with any hidden characters written as their code; empty when it holds none. */ project_shown?: string;
  /** The one host or item the rule is narrowed to, for permissions that take one; empty means all. */ target?: string;
  /** The local ports still reachable while blocked, for the permission that takes ports; empty otherwise. */ ports?: readonly number[];
}

/** A folder kept from agents in one scope: ``none`` (no read, no write) or ``read`` (read only). */
export interface FolderRule {
  /** The folder kept from agents. */ path: string;
  /** What agents may do there: none (no read, no write) or read (read only). */ access: "none" | "read" | (string & {});
  /** The agent the rule is for; empty means every agent. */ agent?: string;
  /** The project folder the rule is for; empty means every project. */ project?: string;
  /** The path with any hidden characters written as their code; empty when it holds none. */ path_shown?: string;
  /** The project with any hidden characters written as their code; empty when it holds none. */ project_shown?: string;
}

/** A stored row that can not be read now, so it is not in force; ``id`` takes it out (``list`` says which). */
export interface UnreadRule {
  /** The stored row's id; pass it as row to a clear to take the row out. */ id: string;
  /** Which stored list the row is in: permissions, folders or open_places. */ list: "permissions" | "folders" | "open_places" | (string & {});
  /** The stored row as the person reads it. */ text?: string;
  /** What keeps the row from being read, so it is not in force. */ why?: string;
}

/** A place this machine can not close to agents (Linux): accepted open, or lately not closed (``refused``: the agent was then not started). */
export interface OpenPlace {
  /** A place this machine can not close to agents (Linux). */ path: string;
  /** The path with any hidden characters written as their code; empty when it holds none. */ path_shown?: string;
  /** True when an agent was not started because this place could not be closed. */ refused?: boolean;
}

/** A running agent that still has its old sandbox permissions: stopping it lets it restart with the new ones. ``pid``: its process, when the agent tracker knows it (None when not). */
export interface RestartNeeded {
  /** The running agent instance that still has its old sandbox permissions. */ instance: string;
  /** The agent's id. */ agent?: string;
  /** The agent's name as the person reads it. */ name?: string;
  /** A sentence saying that stopping the agent lets it restart with the new permissions. */ note?: string;
  /** The agent's process id, when the agent tracker knows it; null when not. */ pid?: number | null;
}

/** One entry of a list no setting relaxes (always on, never allowed, not controllable, refused in every mode); ``permission``: the permission that lets an agent outside the sandbox through, when there is one. */
export interface NamedRule {
  /** What the protection covers, as the person reads it. */ name: string;
  /** Why no setting relaxes it, or why it can not be controlled. */ why?: string;
  /** The permission that lets an agent outside the sandbox through, when there is one; empty otherwise. */ permission?: string;
}

/** An agent a rule may name, and whether it runs in the sandbox. */
export interface ScopeAgent {
  /** The agent's id, the name a rule uses for it. */ id: string;
  /** The agent's name as the person reads it. */ name?: string;
  /** True when the agent runs inside the sandbox. */ sandboxed?: boolean;
}

/** The permissions card for one scope (``scope_words``: "every agent", or the agent and/or project it shows). ``hooks_only_note``: what applies to an agent outside the sandbox (only its hooks), as File Shield words it. */
export interface PermissionCatalogue {
  /** The agent this view is for; empty means every agent. */ scope_agent?: string;
  /** The project folder this view is for; empty means every project. */ scope_project?: string;
  /** The scope said in words, such as every AI agent, or an agent in a project folder. */ scope_words?: string;
  /** Why agents can not be sandboxed on this machine; empty when they can. */ sandbox_unavailable?: string;
  /** A sentence saying loosening waits for the person's approval while tightening applies at once. */ loosening_note?: string;
  /** Every permission, with the mode in force for this scope. */ permissions?: readonly CataloguePermission[];
  /** The person's permission rules for agents and projects. */ rules?: readonly PermissionRule[];
  /** The person's folder rules: folders kept from agents. */ folders?: readonly FolderRule[];
  /** Stored rows that can not be read now, so they are not in force. */ unread?: readonly UnreadRule[];
  /** Places the person accepted open: agents may start although this machine could not close them. */ open_places?: readonly OpenPlace[];
  /** Places this machine lately could not close at an agent's start and the person has not accepted. */ not_closed?: readonly OpenPlace[];
  /** Running agents that still have their old permissions and must restart to get the new ones. */ restart_needed?: readonly RestartNeeded[];
  /** Self-protections no setting relaxes, such as changing Blackbox's own settings. */ always_on?: readonly NamedRule[];
  /** Actions refused in every mode, each with the permission that may let an outside agent through. */ always_blocked?: readonly NamedRule[];
  /** What no permission unlocks, such as Blackbox's own files; empty when agents can not be sandboxed here. */ never?: readonly NamedRule[];
  /** What the sandbox can not control on this machine, each with why. */ not_controllable?: readonly NamedRule[];
  /** Every agent a rule may name, and whether each runs in the sandbox. */ scope_agents?: readonly ScopeAgent[];
  /** What still applies to an agent outside the sandbox, which only its hooks reach. */ hooks_only_note?: string;
}

/** Remove one rule — named by its words, or a stored row that can not be read by its ``row`` id. Removing a rule that blocks or asks is a loosening: it waits for the person. */
export interface PermissionClear {
  /** The id of the permission whose rule to remove. */ permission?: string;
  /** The agent of the rule to remove; empty means the every-agent rule. */ agent?: string;
  /** The project folder of the rule to remove; empty means the every-project rule. */ project?: string;
  /** The host or item of the rule to remove; empty for a rule with no target. */ target?: string;
  /** Instead of the fields above, the id of a stored row that can not be read; empty otherwise. */ row?: string;
}

/** Keep a folder from agents in one scope (``agent`` and/or ``project``; "" = every one): ``none`` (no read, no write) or ``read`` (read only). A new rule and a narrowing (read -> none) apply at once; a widening (none -> read) waits for the person. */
export interface FolderSet {
  /** The folder to keep from agents. */ path: string;
  /** What agents may do there: none (no read, no write) or read (read only); widening waits for the person. */ access: "none" | "read" | (string & {});
  /** The agent the rule is for; empty means every agent. */ agent?: string;
  /** The project folder the rule is for; empty means every project. */ project?: string;
}

/** Remove one folder rule — by its path and scope, or a stored row that can not be read by its ``row`` id. */
export interface FolderClear {
  /** The folder of the rule to remove. */ path?: string;
  /** The agent of the rule to remove; empty means the every-agent rule. */ agent?: string;
  /** The project folder of the rule to remove; empty means the every-project rule. */ project?: string;
  /** Instead of the fields above, the id of a stored row that can not be read; empty otherwise. */ row?: string;
}

/** A place to accept open (agents may start with it although this machine could not close it), or to stop accepting; ``row`` names a stored row that can not be read. */
export interface OpenPlaceChange {
  /** The place to accept open, or to stop accepting. */ path?: string;
  /** Instead of path, the id of a stored row that can not be read; empty otherwise. */ row?: string;
}

/** A running agent instance to stop so it restarts with its new permissions (the person confirms it). */
export interface AgentStop {
  /** The running agent instance to stop so it restarts with its new permissions. */ instance: string;
}

/** One mounted disk: where it is mounted, how full it is (percent), and its size, used and free space (bytes). */
export interface DiskUse {
  /** Where the disk is mounted, such as /. */ mount: string;
  /** How full the disk is, in percent. */ percent?: number;
  /** The disk's size, in bytes. */ total?: number;
  /** The space used on the disk, in bytes. */ used?: number;
  /** The space free on the disk, in bytes. */ free?: number;
}

/** Memory in detail (bytes): all of it, what is available, used, wired, active, inactive and free (0 where this system does not say), and swap: its size, what is used and that in percent. */
export interface MemoryUse {
  /** All the machine's memory, in bytes. */ total?: number;
  /** Memory available to programs without swapping, in bytes. */ available?: number;
  /** Memory in use, in bytes. */ used?: number;
  /** Memory wired in place by the system, in bytes; 0 where this system does not say. */ wired?: number;
  /** Memory recently used, in bytes; 0 where this system does not say. */ active?: number;
  /** Memory not recently used, in bytes; 0 where this system does not say. */ inactive?: number;
  /** Memory not used at all, in bytes. */ free?: number;
  /** The size of swap space, in bytes. */ swap_total?: number;
  /** Swap space in use, in bytes. */ swap_used?: number;
  /** Swap space in use, in percent. */ swap_percent?: number;
}

/** One network interface: its name, whether it is up, its speed (Mb/s, 0 unknown), whether it is the loopback, its bytes and packets in and out since boot, errors and drops, and its bytes per second now. */
export interface NetworkInterface {
  /** The interface's system name, such as en0 or lo0. */ name: string;
  /** Whether the interface is up. */ up?: boolean;
  /** The interface's link speed in megabits per second; 0 when unknown. */ speed_mbps?: number;
  /** Whether it is the loopback interface, this machine talking to itself. */ loopback?: boolean;
  /** Bytes received on this interface since the machine started. */ bytes_in?: number;
  /** Bytes sent on this interface since the machine started. */ bytes_out?: number;
  /** Packets received on this interface since the machine started. */ packets_in?: number;
  /** Packets sent on this interface since the machine started. */ packets_out?: number;
  /** Receive and send errors on this interface since the machine started, a count. */ errors?: number;
  /** Packets dropped in and out on this interface since the machine started, a count. */ drops?: number;
  /** Bytes per second received since the previous reading; 0 on the first reading. */ rate_in?: number;
  /** Bytes per second sent since the previous reading; 0 on the first reading. */ rate_out?: number;
}

/** The battery: how full (percent), whether it is plugged in, and the seconds left (None when it can not tell). */
export interface Battery {
  /** How full the battery is, in percent. */ percent?: number;
  /** Whether the machine is plugged in to power. */ plugged?: boolean;
  /** Seconds of battery left; null when the system can not tell (for example while charging). */ seconds_left?: number | null;
}

/** The machine now: CPU use (percent; per core, the load averages, logical and physical cores), memory use (percent, and in detail), its disks, the disks' read and write bytes per second, the network interfaces, how many processes run, the battery (None without one), and how long it has been up (seconds). */
export interface SystemStatus {
  /** When this reading was taken, in seconds since 1970. */ taken_at?: number;
  /** Total CPU use since the previous reading, in percent; 0 on a fresh engine's first reading. */ cpu_percent?: number;
  /** Memory in use, in percent. */ memory_percent?: number;
  /** The mounted disks shown: the system volume and, where there is one, the data volume. */ disks?: readonly DiskUse[];
  /** How long the machine has been up, in seconds. */ uptime_seconds?: number;
  /** Each logical core's use since the previous reading, in percent. */ cpu_cores?: readonly number[];
  /** The system load averages over 1, 5 and 15 minutes; empty when the system does not give them. */ cpu_load?: readonly number[];
  /** How many logical CPU cores the machine has. */ cpu_logical?: number;
  /** How many physical CPU cores the machine has; 0 when unknown. */ cpu_physical?: number;
  /** Memory and swap use in detail. */ memory?: MemoryUse;
  /** Bytes per second read from disk since the previous reading. */ disk_read_rate?: number;
  /** Bytes per second written to disk since the previous reading. */ disk_write_rate?: number;
  /** The network interfaces that are up or have carried traffic, busiest first and loopback last. */ interfaces?: readonly NetworkInterface[];
  /** How many processes are running. */ processes?: number;
  /** The battery; null when the machine has none. */ battery?: Battery | null;
}

/** One open connection of a program: ``local`` for this machine talking to itself (127.0.0.0/8, ::1); the remote address and port; ``in`` when the remote side opened it; ``threat`` names the verified graph's listing of the remote address ("" none); its protocol, bytes and bytes per second; whether the Threat Firewall drops it (``dropped``) and whether the helper cut it in the last ten minutes (``cut``). */
export interface AppConnection {
  /** The address of the other end of the connection. */ remote_ip: string;
  /** The port of the other end of the connection. */ remote_port?: number;
  /** Who opened the connection: out when this machine did, in when the remote side did. */ direction?: "out" | "in" | (string & {});
  /** Whether this is a loopback connection (127.0.0.0/8 or ::1), this machine talking to itself. */ local?: boolean;
  /** The verified threat graph's listing of the remote address; "" when it is not listed. */ threat?: string;
  /** The transport: tcp4, tcp6, udp4, udp6, or quic4 or quic6 for HTTP/3. */ protocol?: string;
  /** Bytes received on this connection so far. */ bytes_in?: number;
  /** Bytes sent on this connection so far. */ bytes_out?: number;
  /** Bytes per second received since the previous reading; 0 for a new connection. */ rate_in?: number;
  /** Bytes per second sent since the previous reading; 0 for a new connection. */ rate_out?: number;
  /** Whether the Threat Firewall is applied and drops traffic to this remote address. */ dropped?: boolean;
  /** Whether the helper cut a connection to this remote address in the last ten minutes. */ cut?: boolean;
}

/** One program with open connections: its name, the AI agent it belongs to ("" none), its process, whether it is Blackbox's own, its bytes and bytes per second (internet; loopback apart), and its connections. */
export interface AppTraffic {
  /** The program's name. */ name: string;
  /** The AI agent the program belongs to, itself or a parent process; "" when none. */ agent?: string;
  /** The program's open connections. */ connections?: readonly AppConnection[];
  /** The program's process id. */ pid?: number;
  /** Whether this is one of Blackbox's own processes. */ blackbox?: boolean;
  /** Internet bytes the program received since it started, loopback traffic left out. */ bytes_in?: number;
  /** Internet bytes the program sent since it started, loopback traffic left out. */ bytes_out?: number;
  /** Internet bytes per second received since the previous reading. */ rate_in?: number;
  /** Internet bytes per second sent since the previous reading. */ rate_out?: number;
  /** Loopback bytes per second received since the previous reading. */ local_rate_in?: number;
  /** Loopback bytes per second sent since the previous reading. */ local_rate_out?: number;
}

/** Which programs talk to the internet now: bytes per second in and out (internet, then loopback), each program, and how many connections reach a listed address (``threats``). ``available`` False with ``reason`` when the system can not be read (then nothing else is filled). */
export interface NetworkTraffic {
  /** When this reading was taken, in seconds since 1970. */ taken_at?: number;
  /** Whether this system's traffic could be read; when false, only reason and taken_at are filled. */ available?: boolean;
  /** Why the traffic could not be read; "" when it could. */ reason?: string;
  /** The whole machine's internet bytes per second received, loopback left out. */ rate_in?: number;
  /** The whole machine's internet bytes per second sent, loopback left out. */ rate_out?: number;
  /** The whole machine's loopback bytes per second received, never added to the internet rates. */ local_rate_in?: number;
  /** The whole machine's loopback bytes per second sent, never added to the internet rates. */ local_rate_out?: number;
  /** Each program with open connections, AI agents' programs first, then the busiest. */ apps?: readonly AppTraffic[];
  /** How many distinct remote addresses listed in the verified threat graph are connected now. */ threats?: number;
}

/** One public blocklist: its id and name, how many names it holds, its ``problem`` ("" none), whether its new size is ``refused`` until the person accepts it, and the date of the copy in use. */
export interface PublicList {
  /** The public blocklist's id, as ListSizeAcceptance and the shield's settings name it. */ id: string;
  /** The blocklist's name as shown to the person. */ name?: string;
  /** How many domain names the copy in use blocks; 0 when no copy is in use. */ names?: number;
  /** Why the list blocks nothing (not downloaded yet, or the download failed); empty when it works. */ problem?: string;
  /** True after any failed download of the list while an older copy stays in use. */ refused?: boolean;
  /** The UTC date (YYYY-MM-DD) the copy in use was downloaded; empty unless a newer download was refused. */ copy_date?: string;
}

/** The automatic block of addresses that fail to log in: on or off, after how many failures within how many minutes, for how many minutes. */
export interface BruteForce {
  /** Whether the automatic block of addresses that keep failing to log in is switched on. */ enabled?: boolean;
  /** How many failed logins from one address, within the window, block that address. */ failures?: number;
  /** How far back, in minutes, failed logins are counted. */ window_minutes?: number;
  /** How long, in minutes, an address the automatic block catches stays blocked. */ block_minutes?: number;
}

/** Whether the automatic block is in force now, and ``because`` of what (``ssh-access``: SSH access's level puts it in force, so it can not be switched off here). */
export interface AutoBlock {
  /** Whether the automatic block acts now, by its own switch or because SSH access requires it. */ in_force?: boolean;
  /** Why it acts: switch (its own switch), ssh-access (SSH access's level, so it can not be switched off), or empty when off. */ because?: string;
}

/** One address blocked from logging in: which, why, and until when (seconds since the epoch; 0: until unblocked). */
export interface BlockedAddress {
  /** The IP address refused inbound. */ ip: string;
  /** Why it is blocked, in words (for example "blocked by you" or "5 failed logins"). */ reason?: string;
  /** When the block ends by itself, in seconds since 1970. */ until?: number;
}

/** One address that failed to log in lately: how many times, as which users, and when last. */
export interface FailedLogin {
  /** The IP address that failed to log in. */ ip: string;
  /** How many failed logins came from it in the last few minutes. */ count?: number;
  /** The user names it tried (at most five). */ users?: readonly string[];
  /** When its latest failed login happened, in seconds since 1970. */ last?: number;
}

/** Who signed a program: how (``apple``, ``app_store``, ``developer_id``, ``development``, ``invalid``, ``unsigned`` …), the signer and team, whether Apple notarised it, and its bundle id, app name and version. */
export interface ProgramSignature {
  /** How the program is signed: apple, app_store, developer_id, development, invalid, unsigned and the like. */ kind: string;
  /** Who signed it, as the signing certificate names them; empty when unsigned. */ signer?: string;
  /** The signer's developer team id; empty when none. */ team?: string;
  /** Whether Apple notarised the program. */ notarised?: boolean;
  /** The app's bundle id; empty when it is not an app bundle. */ bundle_id?: string;
  /** The app's name; empty when not known. */ app_name?: string;
  /** The app's version; empty when not known. */ version?: string;
}

/** A program listening for connections: protocol, address and port, the program and its process, the service the port is known as ("" none), how risky and why, who signed it (None: not read or none), since when (None: not known), whether it is Blackbox's own, and whether it claims to be Blackbox's without being it. */
export interface ExposedListener {
  /** The socket's protocol: tcp4, tcp6, udp4 or udp6. */ protocol?: string;
  /** The local IP address it listens on (a wildcard address means every network). */ address?: string;
  /** The local port it listens on. */ port?: number;
  /** The listening program's path or name. */ program?: string;
  /** The listening program's process id. */ pid?: number;
  /** The service this port is commonly known as (Blackbox (this protection) for Blackbox's dashboard); empty when none. */ service?: string;
  /** How risky it is: critical, high, medium or low; checking while its signature is still being read. */ risk?: "critical" | "high" | "medium" | "checking" | "low" | (string & {});
  /** Why it has that risk, in one sentence. */ why?: string;
  /** Who signed the program; null when not read yet or no signature was found. */ signature?: ProgramSignature | null;
  /** When Blackbox first saw it listening, in seconds since 1970; null when not known. */ first_seen?: number | null;
  /** True only for Blackbox's own dashboard process. */ own?: boolean;
  /** True when it looks like Blackbox's own threat-graph node but Blackbox cannot prove it is. */ claims_own?: boolean;
}

/** Something that starts by itself (a launch agent or daemon, a login item, a profile, a kernel extension …): its kind and that in words, its id and label, the program it runs, how risky and why, who signed it, when it was added (None: not known), whether it is Blackbox's own, and whether it claims to be without being it. */
export interface StartupItem {
  /** What kind of item it is (launch-agent, launch-daemon, login-item, profile, kernel-extension, systemd-unit …). */ kind?: string;
  /** The kind in words, as shown to the person. */ kind_name?: string;
  /** The item's identifier as the system reports it. */ id?: string;
  /** The item's label; when the system gives none, its program's file name or Unnamed item, so it is never empty. */ label?: string;
  /** The program it runs; empty when it names none. */ program?: string;
  /** How risky it is: critical, high, medium or low; checking while its signature is still being read. */ risk?: "critical" | "high" | "medium" | "checking" | "low" | (string & {});
  /** Why it has that risk, in one sentence. */ why?: string;
  /** Who signed the program it runs; null when not read or none. */ signature?: ProgramSignature | null;
  /** When Blackbox first saw the item, in seconds since 1970; null when not known. */ added_at?: number | null;
  /** Whether it is one of Blackbox's own startup items. */ own?: boolean;
  /** True when it looks like one of Blackbox's own startup items but Blackbox cannot prove it is. */ claims_own?: boolean;
}

/** The tamper look: whether it was checked; with DNS Shield on, whether the system still asks Blackbox's resolver (``dns_ok``; None unchecked); the DNS servers in use, proxies set, VPNs up, the firewall's state, and whether the tamper guard is on (None unchecked). */
export interface TamperStatus {
  /** Whether the helper has reported the network settings; when false the other fields are empty. */ checked?: boolean;
  /** Whether DNS Shield is in effect now; null when not checked. */ dns_shield?: boolean | null;
  /** The DNS servers the system uses, in order. */ dns_servers?: readonly string[];
  /** With DNS Shield on, whether the system still asks Blackbox's resolver first; null when not checked. */ dns_ok?: boolean | null;
  /** The kinds of proxy set: http, https, socks, auto-config or auto-discovery; empty when none. */ proxy?: readonly string[];
  /** How many VPN connections are up. */ vpn_count?: number;
  /** The system firewall's state: on, off, block-all or unknown. */ firewall?: string;
  /** Whether the tamper guard, which puts these settings back when changed, is on; null when not checked. */ guard?: boolean | null;
}

/** What is exposed on this machine, from the helper's latest system report: ``watching`` False when there is none (then nothing else is filled), when it was taken, the listeners, the startup items and the tamper look. */
export interface ExposureView {
  /** Whether a fresh report from the system protection helper is in hand; when false nothing else is filled. */ watching?: boolean;
  /** When the helper's report was taken, in seconds since 1970; null when none. */ updated_at?: number | null;
  /** The programs listening for connections, riskiest first. */ listeners?: readonly ExposedListener[];
  /** The things that start by themselves, riskiest first. */ startup?: readonly StartupItem[];
  /** The look at network settings that could be tampered with; always present, never null. */ tamper?: TamperStatus | null;
}

/** One posture check: its id and title, its status, why, the one-click fix that would set it right ("" none), the System Settings link where the person sets it, more detail, and its weight in the score. */
export interface PostureCheck {
  /** The check's id (for example firewall, filevault, remote-login). */ id: string;
  /** The check's name as shown to the person. */ title?: string;
  /** The outcome: ok (set right), warn (partly), bad (needs fixing) or unknown (could not tell). */ status?: "ok" | "warn" | "bad" | "unknown" | (string & {});
  /** Why the setting matters, in one sentence. */ why?: string;
  /** The id of a one-click fix the helper can apply (as PostureFix names it); empty when none. */ fix?: string;
  /** A link that opens the system settings page where the person changes it; empty when none. */ settings?: string;
  /** More detail on what was found; empty when none. */ detail?: string;
  /** How much the check counts towards the score. */ weight?: number;
}

/** How well this machine is set up, from the helper's latest system report: whether it is watched and checked, when, the score out of 100 (None when no check is known), each check, the fixes the person wants and those the helper applied. */
export interface PostureView {
  /** Whether a fresh report from the system protection helper is in hand. */ watching?: boolean;
  /** Whether that report held the facts the posture checks need. */ checked?: boolean;
  /** When the helper's report was taken, in seconds since 1970; null when none. */ updated_at?: number | null;
  /** The weighted share of known checks that pass, 0 to 100 (a warning counts half); null when no check is known. */ score?: number | null;
  /** Each posture check and its outcome. */ checks?: readonly PostureCheck[];
  /** The ids of the one-click fixes the person asked for. */ wanted?: readonly string[];
  /** The ids of the fixes the helper reports it applied. */ applied?: readonly string[];
}

/** Ask for a one-click fix (``apply`` true: at once) or its undo (false: undoing a fix the person wanted waits for the person); the system protection helper applies it. */
export interface PostureFix {
  /** The id of the one-click fix (a PostureCheck's fix). */ fix: string;
  /** True to apply the fix at once; false to undo it, which waits for the person's approval. */ apply?: boolean;
}

/** The fixes the person wants now. */
export interface PostureFixes {
  /** The ids of the one-click fixes the person wants now. */ wanted?: readonly string[];
}

/** The helper was asked for a fresh posture look (``refresh``: the request's counter). */
export interface PostureRefreshRequested {
  /** The request counter after this ask; it goes up by one with each refresh asked for. */ refresh?: number;
}

/** Switch the tamper guard on (at once) or off (while it is on, that waits for the person). */
export interface TamperGuardChange {
  /** True switches the tamper guard on at once; false switches it off, which waits for the person while it is on. */ on: boolean;
}

/** Whether the tamper guard is on. */
export interface TamperGuardState {
  /** Whether the tamper guard is on. */ on?: boolean;
}

/** The system protection helper as it last reported (each protection ``*_active`` only while the person's settings want it AND a fresh report says it is in effect, never a saved flag): installed, running, DNS Shield, the firewall, the cut, SSH lockdown and the remote lock in force; why a protection is not applied (``errors``: protection -> the helper's words); whether pf is really enabled and the resolver answers (None: the helper did not say); connections cut in all; when it reported (None: never); and its counts: DNS queries, firewall drops and names refused in all. */
export interface EnforcerStatus {
  /** Whether the system protection helper is installed. */ installed?: boolean;
  /** Whether the helper is running, by a fresh report. */ running?: boolean;
  /** Whether DNS Shield is wanted and a fresh helper report says it is in effect. */ dns_active?: boolean;
  /** Whether the threat firewall is wanted and a fresh helper report says it is in effect. */ firewall_active?: boolean;
  /** Whether cutting malicious connections is wanted and a fresh helper report says it is in effect. */ cut_active?: boolean;
  /** Whether SSH lockdown is wanted and a fresh helper report says it is in effect. */ ssh_lockdown_active?: boolean;
  /** Whether the remote-access lock is in effect, by a fresh helper report. */ remote_lock_active?: boolean;
  /** Why a wanted protection is not applied: protection name to the helper's words; empty when none. */ errors?: Record<string, string>;
  /** Whether the system packet filter is really enabled; null when the helper did not say. */ pf_enabled?: boolean | null;
  /** Whether Blackbox's DNS resolver answers; null when the helper did not say. */ resolver_ok?: boolean | null;
  /** How many connections have been cut in all. */ cut_total?: number;
  /** When the helper last reported, in seconds since 1970; null when it never has. */ reported_at?: number | null;
  /** How many DNS queries the helper has answered in all. */ queries?: number;
  /** Packets (not connections) the helper's firewall rules dropped, its live counter; 0 while the firewall is off. */ firewall_dropped?: number;
  /** How many domain name lookups have been refused in all. */ blocked_total?: number;
}

/** The threat graph as Network Shield uses it: ``ready`` (lists in hand and the graph answering), ``reachable`` (None: not asked yet), ``loading`` (no lists yet), ``keeping_last_lists`` (the graph does not answer, so the lists last applied stay), ``syncing``, ``complete`` (the whole graph read), and how many domains and addresses it lists. */
export interface GraphState {
  /** Whether blocklists from the threat graph are in hand and the graph is not known to be down. */ ready?: boolean;
  /** Whether the threat graph answers now; null when not asked yet. */ reachable?: boolean | null;
  /** True while no lists have been read from the graph yet. */ loading?: boolean;
  /** True when the graph does not answer, so the lists last applied stay in use. */ keeping_last_lists?: boolean;
  /** True while this machine is still downloading the threat graph. */ syncing?: boolean;
  /** True once the whole graph has been downloaded and read. */ complete?: boolean;
  /** How many domains the threat graph lists. */ domains?: number;
  /** How many IP addresses the threat graph lists. */ ips?: number;
}

/** A name the helper refused: the name, which list refused it (``verified``, the public ``lists``, the person's ``block``), how many times, and when (the latest). */
export interface BlockedName {
  /** The domain name that was refused. */ domain: string;
  /** Which list refused it: verified (the threat graph), lists (a public blocklist) or block (the person's own). */ list?: string;
  /** How many times it was refused (for a recent-blocks row, the count that report gave). */ count?: number;
  /** When it was last refused, in seconds since 1970 (for a recent-blocks row, that report's time). */ at?: number;
}

/** One of the shield's alerts (SSH and login files, remote access, the system watch): its kind, when, how serious, one sentence, and a title ("" none). */
export interface NetworkAlert {
  /** What kind of alert it is. */ kind: string;
  /** When it happened, in seconds since 1970. */ at?: number;
  /** How serious it is: info, low, medium, high or critical. */ severity?: "info" | "low" | "medium" | "high" | "critical" | (string & {});
  /** What happened, in one sentence. */ text?: string;
  /** A short title for the alert; empty when its source gives none (no source sets one today). */ title?: string;
}

/** The Network Shield page's top: the protections in force, whether it blocks, whether the system protection helper is installed and an add-on is registered, the enforcer, the threat graph's state, the busiest refused names and the latest alerts. The shield's settings are ``shields.settings``'s. */
export interface NetworkOverview {
  /** The protections switched on (dns, firewall, lockdown, cut, ssh-lockdown). */ protections?: readonly string[];
  /** Whether Network Shield blocks (true) or only watches and flags (false). */ blocking?: boolean;
  /** Whether the system protection helper is installed. */ helper?: boolean;
  /** Whether an add-on that extends Network Shield is registered. */ addons?: boolean;
  /** The system protection helper as it last reported. */ enforcer?: EnforcerStatus;
  /** The threat graph's state as Network Shield uses it. */ graph?: GraphState;
  /** The most often refused domain names. */ top_blocked?: readonly BlockedName[];
  /** The latest alerts, newest first. */ alerts?: readonly NetworkAlert[];
}

/** Who a remote session comes from: its address, and the names this machine knows for it (its Tailscale name, its host name; "" when none). */
export interface RemoteWho {
  /** The remote IP address the session comes from. */ ip: string;
  /** The Tailscale name this machine knows for that address; empty when none. */ tailscale_name?: string;
  /** The host name this machine knows for that address; empty when none. */ host?: string;
}

/** A process running in a remote session: its process id, its name and its executable's path (never its arguments). */
export interface RemoteProcess {
  /** The process id. */ pid: number;
  /** The process's name. */ name?: string;
  /** The path of the process's executable (never its arguments); empty when not known. */ path?: string;
}

/** One remote session into this machine now: its id (what ``end_session`` names), how it came in (``how``: ssh, tailscale-ssh, screen-sharing, remote-desktop, smb, remote-apple-events) and that in words, how it logged in, the key it used, the user, the remote address and port, this machine's port, the session's process, when it started (unix seconds), how long it has run (seconds), who it is, and the processes in it. */
export interface RemoteSession {
  /** The session's id, which SessionEnd names to end it. */ id: string;
  /** How it came in: ssh, tailscale-ssh, screen-sharing, remote-desktop, smb or remote-apple-events. */ how?: string;
  /** How it came in, in words (for example Screen Sharing). */ how_label?: string;
  /** How it logged in: publickey, password, keyboard-interactive, or empty when not known. */ method?: string;
  /** The SHA256 fingerprint of the key it logged in with; empty when none. */ fingerprint?: string;
  /** The user it logged in as. */ user?: string;
  /** The remote IP address. */ remote_ip?: string;
  /** The remote port. */ remote_port?: number;
  /** This machine's port it connected to. */ local_port?: number;
  /** The process id of the session's process. */ pid?: number;
  /** When the session started, in seconds since 1970. */ started?: number;
  /** How long the session has run, in seconds. */ duration?: number;
  /** Who the remote address is: its IP, with its Tailscale name and host name when this machine knows them; always filled. */ who?: RemoteWho | null;
  /** The processes running in the session. */ processes?: readonly RemoteProcess[];
}

/** One recent remote-access event: its kind, when, how serious, one sentence, and the address it names ("" none). */
export interface RemoteAlert {
  /** What happened (for example remote-session-new, remote-auth-failed, remote-auto-blocked). */ kind: string;
  /** When it happened, in seconds since 1970. */ at?: number;
  /** How serious it is: info, low, medium, high or critical. */ severity?: "info" | "low" | "medium" | "high" | "critical" | (string & {});
  /** What happened, in one sentence. */ text?: string;
  /** The remote IP address the event names; empty when none. */ remote_ip?: string;
}

/** One way into this machine the system can switch on (Remote Login, Screen Sharing …): its id, its name, on or off. */
export interface RemoteService {
  /** The service's id (remote_login, screen_sharing, remote_management, file_sharing, remote_apple_events). */ id: string;
  /** The service's name as shown to the person. */ label?: string;
  /** Whether the service is switched on. */ on?: boolean;
}

/** A remote-control app (TeamViewer, AnyDesk …) or a tunnel (ngrok, an SSH port forward …) found running: its id and name, which it is, its processes, whether it holds a connection or listens now, and the local ports it listens on (a forward's). */
export interface RemoteTool {
  /** The tool's id in Blackbox's catalogue of remote-control apps and tunnels, or ssh-forward-<pid> for an SSH port forward. */ id: string;
  /** The tool's name. */ name?: string;
  /** What it is: app (a remote-control app) or tunnel (a tunnel or port forward). */ kind?: "app" | "tunnel" | (string & {});
  /** The process ids of its running processes. */ pids?: readonly number[];
  /** Whether it holds a connection or listens now. */ active?: boolean;
  /** The local ports it listens on (a forward's); empty when none. */ ports?: readonly number[];
}

/** Remote access to this machine: whether the helper reports it (``watching``), whether remote access is locked (``lock``, the saved setting) and whether that lock is in force now (``lock_active``, as the helper measured it), the automatic block (its settings and whether it is in force), the addresses it blocked and the failed logins; the live sessions, the recent alerts, the failed logins per minute over the last half hour (oldest first), the remote services, and the remote-control apps and tunnels running. */
export interface RemoteAccess {
  /** Whether the system protection helper reports remote access (a fresh report is in hand). */ watching?: boolean;
  /** Whether remote access is set to locked (the saved setting). */ lock?: boolean;
  /** Whether the lock was in effect in the helper's last snapshot, however old; EnforcerStatus.remote_lock_active is the fresh reading. */ lock_active?: boolean;
  /** The automatic block's settings. */ brute_force?: BruteForce;
  /** Whether the automatic block acts now, and why. */ auto_block?: AutoBlock;
  /** The addresses blocked from logging in now. */ blocked?: readonly BlockedAddress[];
  /** The addresses that failed to log in lately, most failures first. */ failed_logins?: readonly FailedLogin[];
  /** The live remote sessions into this machine. */ sessions?: readonly RemoteSession[];
  /** The recent remote-access events, newest first. */ recent?: readonly RemoteAlert[];
  /** Failed logins per minute over the last 30 minutes, oldest first. */ failed_timeline?: readonly number[];
  /** The ways into this machine the system can switch on, and whether each is on. */ services?: readonly RemoteService[];
  /** The remote-control apps found running. */ apps?: readonly RemoteTool[];
  /** The tunnels and port forwards found running. */ tunnels?: readonly RemoteTool[];
}

/** What a remote write answers: the lock, the automatic block's settings and the blocked addresses. */
export interface RemoteLock {
  /** Whether remote access is set to locked. */ lock?: boolean;
  /** The automatic block's settings. */ brute_force?: BruteForce;
  /** The addresses blocked from logging in now. */ blocked?: readonly BlockedAddress[];
}

/** End a live remote session (its ``RemoteSession.id``); the system protection helper ends it. */
export interface SessionEnd {
  /** The id of the live remote session to end (a RemoteSession's id). */ session_id: string;
}

/** The helper was asked to end this session. */
export interface SessionEndRequested {
  /** Whether the system protection helper was asked to end the session. */ requested?: boolean;
  /** The id of the session it was asked to end. */ session_id?: string;
}

/** Refuse an address inbound for *minutes* (5 to 10080; 60 when not given): applies at once (it only protects more). Never this machine's own address. */
export interface AddressBlock {
  /** The IP address to refuse inbound (never this machine's own). */ ip: string;
  /** How long to block it, in minutes (5 to 10080; 60 when not given). */ minutes?: number;
}

/** Set SSH access's ``level`` (lowering it waits for the person) and/or remove stored approvals that are not in force, by their ``text`` (at once). */
export interface SshSettingsChange {
  /** The SSH access level to set: flag, strict or maximum; null leaves it (lowering it waits for the person). */ level?: string | null;
  /** The texts of stored approvals that are not in force, to remove at once; empty removes none. */ remove_unreadable?: readonly string[];
}

/** Approve the key with this fingerprint for these users, with a label the person gives it (that waits for the person; "" lets the shield label it with the key's comment). */
export interface SshKeyApproval {
  /** The SHA256 fingerprint of the key to approve. */ fingerprint: string;
  /** The user names the key is approved for. */ users?: readonly string[];
  /** A label for the key; empty labels it with the key's own comment. */ label?: string;
}

/** One key, by its SHA256 fingerprint (an unapproval applies at once). */
export interface SshKeyChoice {
  /** The SHA256 fingerprint of the key. */ fingerprint: string;
}

/** Remove this key from this user's authorized-keys file (the helper does it). */
export interface SshKeyRemoval {
  /** The user whose authorized-keys file the key is removed from. */ user: string;
  /** The SHA256 fingerprint of the key to remove. */ fingerprint: string;
}

/** A removal was handed to the system protection helper (read SSH access again to see it gone). */
export interface SshKeyRemovalRequested {
  /** Whether the removal was handed to the system protection helper (read SSH access again to see it gone). */ requested?: boolean;
}

/** Accept a public list's new size (that waits for the person); answers every list. */
export interface ListSizeAcceptance {
  /** The id of the public blocklist whose new size to accept (a PublicList's id). */ list: string;
}

/** Lock or unlock remote access, switch the automatic block on or off, and/or set its rules: how many failed logins (``brute_force_failures``, 3 to 50) within how many minutes (``brute_force_window_minutes``, 1 to 120) block an address for how long (``brute_force_block_minutes``, 5 to 10080). Unlocking, switching it off and any looser rule (more failures, a shorter window, a shorter block) wait for the person; the rest apply at once. */
export interface RemoteSettingsChange {
  /** True locks remote access, false unlocks it (that waits for the person); null leaves it. */ lock?: boolean | null;
  /** True switches the automatic block on, false off (that waits for the person); null leaves it. */ brute_force_enabled?: boolean | null;
  /** Failed logins that block an address, 3 to 50 (more waits for the person); null leaves it. */ brute_force_failures?: number | null;
  /** Minutes over which failures count, 1 to 120 (shorter waits for the person); null leaves it. */ brute_force_window_minutes?: number | null;
  /** Minutes an address stays blocked, 5 to 10080 (shorter waits for the person); null leaves it. */ brute_force_block_minutes?: number | null;
}

/** Unblock one address (that waits for the person). */
export interface AddressUnblock {
  /** The IP address to unblock (that waits for the person). */ ip: string;
}

/** Freeze this machine now, at the trusted level: only approved SSH keys and the organisation's addresses stay reachable, and the person can lift it themselves (``shields.network.unfreeze``, which waits for them). *reason* is shown with the freeze ("" says it was frozen by the person); *auto_release_seconds* lifts it by itself after that long (0 never). A full freeze, which only the organisation can lift, is never a client's. */
export interface Freeze {
  /** Why the machine is frozen, shown with the freeze; empty says the person froze it. */ reason?: string;
  /** Seconds after which the freeze lifts by itself; 0 never. */ auto_release_seconds?: number;
}

/** Lift this machine's freeze: ``local`` (the person's own yes), ``code`` with the organisation's ``release_code``, or ``organisation`` with its signed release (``signature_hex``, an ed25519 signature, and the ``command_id``, ``expires_at`` and ``machine_id`` it is bound to). Lifting a freeze in force waits for the person; the held approval never keeps the release code. */
export interface Unfreeze {
  /** How the freeze is lifted: local (the person's yes), code (the organisation's release code) or organisation (its signed release). */ by?: "local" | "code" | "organisation" | (string & {});
  /** The organisation's release code, when by is code; never kept in the held approval. */ release_code?: string;
  /** The organisation's ed25519 signature of the release, in hex, when by is organisation. */ signature_hex?: string;
  /** The id of the organisation's release command the signature is bound to. */ command_id?: string;
  /** When the signed release stops being valid, in seconds since 1970. */ expires_at?: number;
  /** The id of the machine the signed release is bound to. */ machine_id?: string;
}

/** One choice of a multi-pick field: its id, its name, its ``status`` (``supported`` or why it is not, such as ``needs-helper``), a ``logo`` path on this engine ("" none) and ``note``, the sentence that says why when it is not plainly supported. */
export interface ShieldSettingOption {
  /** The choice's id, the value a multi-pick field stores. */ id: string;
  /** The choice's name on the screen. */ name?: string;
  /** Whether the choice works here: supported, or a word saying why not, such as needs-helper. */ status?: string;
  /** A path to the choice's logo on this engine; "" when it has none. */ logo?: string;
  /** A sentence saying why the choice is not plainly supported; "" when it is. */ note?: string;
}

/** One field of a shield's form. *kind*: ``toggle`` (the engage switch, ``ShieldSettingsForm.enabled``), ``multi-pick`` (ids from *options*) or ``lines`` (text typed one per line; each must match *pattern* in full when it has one — the shield still decides). *guards_key_places*: each picked option guards that choice's own key places (a wallet's). */
export interface ShieldSettingField {
  /** The field's key, which its saved values are named by. */ key: string;
  /** The field's kind: toggle (the on/off switch), multi-pick (ids from options) or lines (text, one entry per line). */ kind: "toggle" | "multi-pick" | "lines" | (string & {});
  /** The field's label on the screen. */ label?: string;
  /** The field's help text on the screen. */ help?: string;
  /** The choices of a multi-pick field; empty for other kinds. */ options?: readonly ShieldSettingOption[];
  /** A regular expression each line of a lines field must match in full; "" when there is none. */ pattern?: string;
  /** Whether each picked choice also guards that choice's own key places, such as a wallet's files. */ guards_key_places?: boolean;
}

/** One option's values: a multi-pick field's chosen ids, or a lines field's lines (by the field's *key*). */
export interface ShieldSettingValues {
  /** The key of the field these values belong to. */ key: string;
  /** The field's values: a multi-pick field's chosen ids, or a lines field's lines. */ values?: readonly string[];
}

/** A stored entry the shield keeps out of force (it can not be read, or it is past the list's limit): its option, its text as stored (what a removal names), how Settings shows it, and why. */
export interface ShieldSettingUnread {
  /** The key of the field the stored entry belongs to. */ option: string;
  /** The entry's text as stored, the text a removal names. */ text?: string;
  /** How the entry is shown on the screen. */ shown?: string;
  /** Why the entry is not in force: it can not be read, or it is past the list's limit. */ why?: string;
}

/** One shield's settings as Settings draws them: its *fields* in order, whether it is *enabled*, the saved *values* of its other fields, the *problems* of the saved settings and the stored entries not in force. */
export interface ShieldSettingsForm {
  /** The shield's id. */ id: string;
  /** Whether the shield is switched on. */ enabled?: boolean;
  /** The form's fields in order, the on/off switch first. */ fields?: readonly ShieldSettingField[];
  /** The saved values of the form's fields other than the on/off switch. */ values?: readonly ShieldSettingValues[];
  /** Sentences saying what is wrong with the saved settings; empty when nothing is. */ problems?: readonly string[];
  /** Stored entries the shield keeps out of force. */ unreadable?: readonly ShieldSettingUnread[];
}

/** Switch the shield on or off (*enabled*), replace the *values* of some of its fields, and/or remove stored entries not in force (*remove_unreadable*, by their option and text). Anything not named is kept. Switching it off, picking less, allowing more or listing fewer protected entries waits for the person. */
export interface ShieldSettingsChange {
  /** Switch the shield on or off; null leaves it, and switching it off waits for the person. */ enabled?: boolean | null;
  /** Fields whose values to replace, each whole; fields not named are kept, and weakening ones wait for the person. */ values?: readonly ShieldSettingValues[];
  /** Stored entries not in force to remove, each by its field key and its stored text. */ remove_unreadable?: readonly ShieldSettingValues[];
}

/** A change of the notification policy: each field left out stays as it is. Turning ``enabled`` or ``security`` off, or muting an agent, tells the person less about threats: that waits for the person. ``muted_agents`` is the whole list of agent ids never shown; ``quiet_hours`` "HH:MM-HH:MM" (local time, "" none: only critical security notices are shown then); ``per_minute`` 1 to 60 from each source; ``digest_minutes`` 0 to 720. */
export interface NotificationPolicyChange {
  /** Turn all notices on or off; null leaves it, and off waits for the person. */ enabled?: boolean | null;
  /** Turn security notices on or off; null leaves it, and off waits for the person. */ security?: boolean | null;
  /** Turn agent start, end and waiting notices on or off; null leaves it as it is. */ lifecycle?: boolean | null;
  /** Turn session summaries on or off; null leaves it as it is. */ digest?: boolean | null;
  /** Turn notices of new files in watched folders on or off; null leaves it as it is. */ watched?: boolean | null;
  /** Show each notice's detail (for a finding, its title and evidence) or not; null leaves it as it is. */ details?: boolean | null;
  /** Quiet hours as "HH:MM-HH:MM" in local time, "" for none; null leaves them as they are. */ quiet_hours?: string | null;
  /** The most notices a minute from each source, 1 to 60; null leaves it as it is. */ per_minute?: number | null;
  /** The whole list of agent ids never shown; null leaves it, and muting an agent waits for the person. */ muted_agents?: readonly string[] | null;
  /** Minutes between session summaries while it runs, 0 to 720; null leaves it as it is. */ digest_minutes?: number | null;
}

/** One notification, as Blackbox words it. ``title`` and ``body`` are lock-screen safe (which agent, what it did, Blackbox's verdict — never a path, a command, a prompt or an address); ``detail`` is the finding's own redacted title, for inside an app or when the person turned details on. ``at``: when it happened (unix seconds). ``category``: security, lifecycle, digest or watched; ``level``: info, warning or critical. ``deliver`` is false when the policy holds it back from the screen, ``held`` says why (quiet-hours, muted, rate; "" when it is shown); ``delivery`` is what the plugin's own notifier made of it (delivered, fallback, not-shown; "" when it did not take it). */
export interface Notice {
  /** A stable id for the thing the notice reports; a second sighting of the same thing is not added again. */ id: string;
  /** The notice's place in the feed, counting up from 1. */ seq?: number;
  /** When it happened, in seconds since 1970. */ at?: number;
  /** The notice's category: security, lifecycle, digest or watched. */ category?: string;
  /** What happened in one word, such as flagged, stopped or running-as-root. */ kind?: string;
  /** How serious it is: info, warning or critical. */ level?: string;
  /** The notice's lock-screen-safe title; it never holds a path, command, prompt or address. */ title?: string;
  /** The notice's lock-screen-safe text; it never holds a path, command, prompt or address. */ body?: string;
  /** For a finding, its title and evidence joined by a dash; otherwise a shield alert's detail, an unprotected run's reason or a hooks-off problem. */ detail?: string;
  /** The id of the agent involved, such as claude-code; "" when no agent is involved. */ agent?: string;
  /** The agent's name on the screen; "" when no agent is involved. */ agent_name?: string;
  /** The key of the agent instance a click on the notice opens; "" when none. */ instance?: string;
  /** The name of the project folder the agent worked in; "" when none. */ project?: string;
  /** Whether the policy lets the notice reach the screen; false when it is held back but kept in the history. */ deliver?: boolean;
  /** Why it is held back: quiet-hours, muted or rate; "" when it is shown. */ held?: string;
  /** What the engine's own notifier made of it: delivered, fallback or not-shown; "" when it did not take it. */ delivery?: string;
}

/** The feed after a cursor, oldest first: ``top`` is the newest notice's ``seq``, ``delivered`` the cursor up to which a deliverer showed it, ``holder`` who holds the delivery lease ("" when the plugin's own notifier delivers). */
export interface NotificationFeed {
  /** The newest notice's seq; 0 when the feed is empty. */ top?: number;
  /** The seq up to which a deliverer has shown the feed. */ delivered?: number;
  /** Who holds the delivery lease; "" when the engine's own notifier delivers. */ holder?: string;
  /** The notices after the cursor asked for, oldest first. */ notices?: readonly Notice[];
}

/** *holder* (the app's name, at most 40 characters) shows the notifications for the next *seconds* (at most 120; renew before it runs out; 0 gives the lease up). The plugin's own notifier is silent meanwhile. */
export interface LeaseRequest {
  /** The name of the app that will show the notifications, at most 40 characters. */ holder: string;
  /** How long it will show them, at most 120 seconds; 0 gives the lease up. */ seconds?: number;
}

/** The lease after a claim: who holds it ("" when given up), the seconds granted, when it runs out (unix seconds; none when given up) and the feed's delivered cursor, where the holder starts showing. */
export interface NotificationLease {
  /** Who holds the lease now; "" when it was given up. */ holder?: string;
  /** The seconds granted. */ seconds?: number;
  /** When the lease runs out, in seconds since 1970; null when it was given up. */ until?: number | null;
  /** The feed's delivered cursor, the seq after which the holder starts showing. */ delivered?: number;
}

/** The feed is shown up to *seq*. */
export interface DeliveredMark {
  /** The seq of the last notice shown. */ seq: number;
}

/** Where the delivered cursor is now: it moves forward only, and never past the feed's top. */
export interface DeliveredCursor {
  /** The seq up to which the feed is shown now; it only moves forward and never past the feed's top. */ delivered?: number;
}

/** The plugin's own notifier on this machine. ``kind``: app (Blackbox's notifier app), fallback (the system's script notifier) or none; ``available``: a notice reaches the screen from it; ``permission``: authorized, denied, not-determined or unknown; ``detail``: one plain sentence for the person. ``settings`` / ``settings_label``: the link that opens the system's notification settings for Blackbox and its button's words ("" when there is nothing to change there). ``can_ask``: the system has not asked the person yet and Blackbox may ask now (``allow``, from the person's click). ``screen_hidden``: the screen is shared or mirrored, so a notification waits in the notification centre. */
export interface NotifierState {
  /** The engine's own notifier: app (Blackbox's notifier app), fallback (the system's script notifier) or none. */ kind?: string;
  /** Whether a notice from this notifier reaches the screen. */ available?: boolean;
  /** The system's notification permission: authorized, denied, not-determined or unknown. */ permission?: string;
  /** One plain sentence about the notifier for the person. */ detail?: string;
  /** A link that opens the system's notification settings for Blackbox; "" when there is nothing to change. */ settings?: string;
  /** The words for the button that opens that link; "" when there is no link. */ settings_label?: string;
  /** Whether the system has not asked the person yet and Blackbox may ask now, from the person's click. */ can_ask?: boolean;
  /** Whether the screen is shared or mirrored, so a notification waits in the notification centre. */ screen_hidden?: boolean;
}

/** What became of one notification: ``outcome`` delivered (the system's notification centre took it), fallback (through the system's script notifier) or not-shown; ``detail`` says it in one plain sentence. */
export interface NotificationDelivery {
  /** What became of it: delivered (the notification centre took it), fallback (the script notifier) or not-shown. */ outcome?: string;
  /** One plain sentence saying what became of it. */ detail?: string;
}

/** One harmless notification handed to the system now: ``sent`` only when the system took it, what became of it and the notifier's state after. */
export interface NotificationTest {
  /** Whether the system took the test notification. */ sent?: boolean;
  /** What became of the test notification. */ delivery?: NotificationDelivery;
  /** The engine's own notifier's state after the test. */ notifier?: NotifierState;
}

/** One v1 operation: its method, path and the scopes that may call it. */
export interface Route {
  method: string;
  path: string;
  operation: string;
  scopes: readonly string[];
  changes: boolean;
  mayHold: boolean;
  /** The record it answers with (its decoder: `decode.ts`). */
  response: string;
}

export const ROUTES: readonly Route[] = [
  { method: "GET", path: "/api/v1/health", operation: "health.get", scopes: ["owner", "agent", "unidentified", "viewer"], changes: false, mayHold: false, response: "Health" },
  { method: "POST", path: "/api/v1/check", operation: "check.run", scopes: ["owner", "agent", "unidentified"], changes: false, mayHold: false, response: "Verdict" },
  { method: "GET", path: "/api/v1/findings", operation: "findings.recent", scopes: ["owner", "agent", "viewer"], changes: false, mayHold: false, response: "Finding" },
  { method: "GET", path: "/api/v1/findings/{id}", operation: "findings.get", scopes: ["owner", "agent", "viewer"], changes: false, mayHold: false, response: "Finding" },
  { method: "GET", path: "/api/v1/findings/occurrences/{id}", operation: "findings.occurrence", scopes: ["owner"], changes: false, mayHold: false, response: "FindingConversation" },
  { method: "GET", path: "/api/v1/local-graph", operation: "findings.local_graph", scopes: ["owner"], changes: false, mayHold: false, response: "LocalGraph" },
  { method: "GET", path: "/api/v1/findings/occurrences/{id}/watch", operation: "findings.watch", scopes: ["owner"], changes: false, mayHold: false, response: "WatchSuggestion" },
  { method: "GET", path: "/api/v1/activity", operation: "activity.recent", scopes: ["owner"], changes: false, mayHold: false, response: "ActivityEntry" },
  { method: "GET", path: "/api/v1/overview", operation: "overview.get", scopes: ["owner"], changes: false, mayHold: false, response: "Overview" },
  { method: "GET", path: "/api/v1/events", operation: "events.read", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "Event" },
  { method: "GET", path: "/api/v1/approvals", operation: "approvals.waiting", scopes: ["owner"], changes: false, mayHold: false, response: "Approval" },
  { method: "GET", path: "/api/v1/approvals/{id}", operation: "approvals.get", scopes: ["owner"], changes: false, mayHold: false, response: "Approval" },
  { method: "POST", path: "/api/v1/approvals/{id}/answer", operation: "approvals.answer", scopes: ["owner"], changes: true, mayHold: false, response: "Approval" },
  { method: "POST", path: "/api/v1/approvals/{id}/challenge", operation: "approvals.challenge", scopes: ["owner"], changes: true, mayHold: false, response: "ApprovalChallenge" },
  { method: "POST", path: "/api/v1/approvals/{id}/confirm", operation: "approvals.confirm", scopes: ["owner"], changes: true, mayHold: false, response: "Approval" },
  { method: "GET", path: "/api/v1/pairing", operation: "approvals.pairing", scopes: ["owner"], changes: false, mayHold: false, response: "Pairing" },
  { method: "POST", path: "/api/v1/pairing", operation: "approvals.pair", scopes: ["owner"], changes: true, mayHold: false, response: "Pairing" },
  { method: "GET", path: "/api/v1/permissions", operation: "permissions.list", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "Permission" },
  { method: "POST", path: "/api/v1/permissions", operation: "permissions.set", scopes: ["owner"], changes: true, mayHold: true, response: "Permission" },
  { method: "GET", path: "/api/v1/permissions/catalogue", operation: "permissions.catalogue", scopes: ["owner"], changes: false, mayHold: false, response: "PermissionCatalogue" },
  { method: "POST", path: "/api/v1/permissions/clear", operation: "permissions.clear", scopes: ["owner"], changes: true, mayHold: true, response: "PermissionCatalogue" },
  { method: "POST", path: "/api/v1/permissions/folders", operation: "permissions.folders_set", scopes: ["owner"], changes: true, mayHold: true, response: "PermissionCatalogue" },
  { method: "POST", path: "/api/v1/permissions/folders/clear", operation: "permissions.folders_clear", scopes: ["owner"], changes: true, mayHold: true, response: "PermissionCatalogue" },
  { method: "POST", path: "/api/v1/permissions/open-places", operation: "permissions.open_place_accept", scopes: ["owner"], changes: true, mayHold: true, response: "PermissionCatalogue" },
  { method: "POST", path: "/api/v1/permissions/open-places/clear", operation: "permissions.open_place_clear", scopes: ["owner"], changes: true, mayHold: true, response: "PermissionCatalogue" },
  { method: "POST", path: "/api/v1/permissions/restart-needed/stop", operation: "permissions.stop_for_restart", scopes: ["owner"], changes: true, mayHold: true, response: "PermissionCatalogue" },
  { method: "GET", path: "/api/v1/asks/held-back", operation: "permissions.held_back", scopes: ["owner"], changes: false, mayHold: false, response: "AskHeldBack" },
  { method: "GET", path: "/api/v1/asks", operation: "permissions.requests", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "Ask" },
  { method: "POST", path: "/api/v1/asks", operation: "permissions.request", scopes: ["agent"], changes: true, mayHold: false, response: "Ask" },
  { method: "POST", path: "/api/v1/asks/{id}/answer", operation: "permissions.answer", scopes: ["owner"], changes: true, mayHold: true, response: "Ask" },
  { method: "GET", path: "/api/v1/agents", operation: "agents.list", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "Agent" },
  { method: "GET", path: "/api/v1/agents/instances", operation: "agents.instances", scopes: ["owner", "agent", "viewer"], changes: false, mayHold: false, response: "AgentInstance" },
  { method: "GET", path: "/api/v1/agents/history/facets", operation: "agents.history_facets", scopes: ["owner"], changes: false, mayHold: false, response: "AgentHistoryFacets" },
  { method: "GET", path: "/api/v1/agents/instances/{id}", operation: "agents.instance", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "AgentInstance" },
  { method: "GET", path: "/api/v1/agents/instances/{id}/prompts", operation: "agents.kept_prompt", scopes: ["owner"], changes: false, mayHold: false, response: "KeptPrompt" },
  { method: "GET", path: "/api/v1/agents/instances/{id}/kept-prompts", operation: "agents.kept_prompts", scopes: ["owner"], changes: false, mayHold: false, response: "KeptPrompt" },
  { method: "GET", path: "/api/v1/agents/prompt-text", operation: "agents.prompt_text", scopes: ["owner"], changes: false, mayHold: false, response: "PromptTextState" },
  { method: "GET", path: "/api/v1/agents/instances/{id}/actions", operation: "agents.instance_actions", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "AgentAction" },
  { method: "GET", path: "/api/v1/agents/profiles", operation: "agents.profiles", scopes: ["owner"], changes: false, mayHold: false, response: "AgentProfile" },
  { method: "GET", path: "/api/v1/agents/profiles/detail", operation: "agents.profile", scopes: ["owner"], changes: false, mayHold: false, response: "AgentProfileDetail" },
  { method: "GET", path: "/api/v1/agents/processes/{id}", operation: "agents.process", scopes: ["owner"], changes: false, mayHold: false, response: "AgentProcess" },
  { method: "GET", path: "/api/v1/agents/coverage", operation: "agents.coverage", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "AgentCoverage" },
  { method: "POST", path: "/api/v1/agents/coverage/{id}/hooks", operation: "agents.set_hooks", scopes: ["owner"], changes: true, mayHold: true, response: "AgentHooksChanged" },
  { method: "GET", path: "/api/v1/agents/unprotected", operation: "agents.unprotected", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "AgentUnprotectedRun" },
  { method: "POST", path: "/api/v1/agents/{id}/protection", operation: "agents.protect", scopes: ["owner"], changes: true, mayHold: true, response: "Agent" },
  { method: "POST", path: "/api/v1/agents/{id}/forget", operation: "agents.forget", scopes: ["owner"], changes: true, mayHold: true, response: "Agent" },
  { method: "GET", path: "/api/v1/agents/map", operation: "agents.map", scopes: ["owner"], changes: false, mayHold: false, response: "AgentMap" },
  { method: "GET", path: "/api/v1/agents/connected", operation: "agents.connected", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ConnectedAgent" },
  { method: "GET", path: "/api/v1/agents/attach-coverage", operation: "agents.attach_coverage", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "AgentAttachCoverage" },
  { method: "POST", path: "/api/v1/agents/protect-all", operation: "agents.protect_all", scopes: ["owner"], changes: true, mayHold: false, response: "AgentProtectAll" },
  { method: "POST", path: "/api/v1/agents/rescan", operation: "agents.rescan", scopes: ["owner"], changes: true, mayHold: false, response: "Job" },
  { method: "GET", path: "/api/v1/shields", operation: "shields.list", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ShieldStatus" },
  { method: "GET", path: "/api/v1/shields/{id}", operation: "shields.get", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ShieldStatus" },
  { method: "GET", path: "/api/v1/shields/{id}/events", operation: "shields.events", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ShieldEvent" },
  { method: "GET", path: "/api/v1/shields/{id}/event", operation: "shields.event", scopes: ["owner"], changes: false, mayHold: false, response: "ShieldEvent" },
  { method: "GET", path: "/api/v1/shields/{id}/additions", operation: "shields.additions", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ShieldAdditionInfo" },
  { method: "GET", path: "/api/v1/shields/{id}/addition", operation: "shields.addition", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ShieldAddition" },
  { method: "POST", path: "/api/v1/shields/{id}/addition", operation: "shields.change_addition", scopes: ["owner"], changes: true, mayHold: true, response: "ShieldAddition" },
  { method: "GET", path: "/api/v1/shields/network-shield/ssh", operation: "shields.network.ssh", scopes: ["owner"], changes: false, mayHold: false, response: "SshAccessStatus" },
  { method: "GET", path: "/api/v1/shields/network-shield/freeze", operation: "shields.network.freeze", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "FreezeStatus" },
  { method: "GET", path: "/api/v1/shields/network-shield/system", operation: "shields.network.system", scopes: ["owner"], changes: false, mayHold: false, response: "SystemStatus" },
  { method: "GET", path: "/api/v1/shields/network-shield/traffic", operation: "shields.network.traffic", scopes: ["owner"], changes: false, mayHold: false, response: "NetworkTraffic" },
  { method: "POST", path: "/api/v1/shields/network-shield/ssh/settings", operation: "shields.network.ssh_settings", scopes: ["owner"], changes: true, mayHold: true, response: "SshAccessStatus" },
  { method: "POST", path: "/api/v1/shields/network-shield/ssh/keys/approve", operation: "shields.network.approve_key", scopes: ["owner"], changes: true, mayHold: true, response: "SshAccessStatus" },
  { method: "POST", path: "/api/v1/shields/network-shield/ssh/keys/unapprove", operation: "shields.network.unapprove_key", scopes: ["owner"], changes: true, mayHold: false, response: "SshAccessStatus" },
  { method: "POST", path: "/api/v1/shields/network-shield/ssh/keys/remove", operation: "shields.network.remove_key", scopes: ["owner"], changes: true, mayHold: false, response: "SshKeyRemovalRequested" },
  { method: "POST", path: "/api/v1/shields/network-shield/freeze", operation: "shields.network.freeze_machine", scopes: ["owner"], changes: true, mayHold: false, response: "FreezeStatus" },
  { method: "POST", path: "/api/v1/shields/network-shield/freeze/lift", operation: "shields.network.unfreeze", scopes: ["owner"], changes: true, mayHold: true, response: "FreezeStatus" },
  { method: "GET", path: "/api/v1/shields/network-shield/lists", operation: "shields.network.lists", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "PublicList" },
  { method: "POST", path: "/api/v1/shields/network-shield/lists/accept-size", operation: "shields.network.accept_list_size", scopes: ["owner"], changes: true, mayHold: true, response: "PublicList" },
  { method: "GET", path: "/api/v1/shields/network-shield/remote", operation: "shields.network.remote", scopes: ["owner"], changes: false, mayHold: false, response: "RemoteAccess" },
  { method: "POST", path: "/api/v1/shields/network-shield/remote/settings", operation: "shields.network.remote_settings", scopes: ["owner"], changes: true, mayHold: true, response: "RemoteLock" },
  { method: "GET", path: "/api/v1/shields/network-shield/overview", operation: "shields.network.overview", scopes: ["owner"], changes: false, mayHold: false, response: "NetworkOverview" },
  { method: "GET", path: "/api/v1/shields/network-shield/exposure", operation: "shields.network.exposure", scopes: ["owner"], changes: false, mayHold: false, response: "ExposureView" },
  { method: "GET", path: "/api/v1/shields/network-shield/posture", operation: "shields.network.posture", scopes: ["owner"], changes: false, mayHold: false, response: "PostureView" },
  { method: "POST", path: "/api/v1/shields/network-shield/posture/fix", operation: "shields.network.posture_fix", scopes: ["owner"], changes: true, mayHold: true, response: "PostureFixes" },
  { method: "POST", path: "/api/v1/shields/network-shield/posture/refresh", operation: "shields.network.posture_refresh", scopes: ["owner"], changes: true, mayHold: false, response: "PostureRefreshRequested" },
  { method: "POST", path: "/api/v1/shields/network-shield/tamper-guard", operation: "shields.network.tamper_guard", scopes: ["owner"], changes: true, mayHold: true, response: "TamperGuardState" },
  { method: "GET", path: "/api/v1/shields/network-shield/blocks", operation: "shields.network.blocks", scopes: ["owner"], changes: false, mayHold: false, response: "BlockedName" },
  { method: "POST", path: "/api/v1/shields/network-shield/remote/sessions/end", operation: "shields.network.end_session", scopes: ["owner"], changes: true, mayHold: false, response: "SessionEndRequested" },
  { method: "POST", path: "/api/v1/shields/network-shield/remote/block", operation: "shields.network.block_address", scopes: ["owner"], changes: true, mayHold: false, response: "RemoteLock" },
  { method: "POST", path: "/api/v1/shields/network-shield/remote/unblock", operation: "shields.network.unblock", scopes: ["owner"], changes: true, mayHold: true, response: "RemoteLock" },
  { method: "GET", path: "/api/v1/shields/file-shield/protected", operation: "shields.files.protected", scopes: ["owner"], changes: false, mayHold: false, response: "ProtectedItem" },
  { method: "POST", path: "/api/v1/shields/file-shield/protected", operation: "shields.files.protect", scopes: ["owner"], changes: true, mayHold: false, response: "ProtectedItem" },
  { method: "POST", path: "/api/v1/shields/file-shield/protected/remove", operation: "shields.files.unprotect", scopes: ["owner"], changes: true, mayHold: true, response: "ProtectedItem" },
  { method: "GET", path: "/api/v1/shields/file-shield/refusals", operation: "shields.files.refusals", scopes: ["owner"], changes: false, mayHold: false, response: "FileRefusal" },
  { method: "GET", path: "/api/v1/shields/file-shield/changes", operation: "shields.files.changes", scopes: ["owner"], changes: false, mayHold: false, response: "FileChange" },
  { method: "GET", path: "/api/v1/shields/file-shield/sandbox", operation: "shields.files.sandbox", scopes: ["owner"], changes: false, mayHold: false, response: "SandboxStatus" },
  { method: "POST", path: "/api/v1/shields/file-shield/sandbox/open", operation: "shields.files.open", scopes: ["owner"], changes: true, mayHold: false, response: "SandboxOpened" },
  { method: "GET", path: "/api/v1/threats", operation: "threats.status", scopes: ["owner", "agent", "unidentified", "viewer"], changes: false, mayHold: false, response: "ThreatStatus" },
  { method: "GET", path: "/api/v1/threats/lookup", operation: "threats.lookup", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "ThreatMatch" },
  { method: "GET", path: "/api/v1/threats/rules/{id}", operation: "threats.rule", scopes: ["owner"], changes: false, mayHold: false, response: "ThreatRule" },
  { method: "GET", path: "/api/v1/threats/browse", operation: "threats.browse", scopes: ["owner"], changes: false, mayHold: false, response: "GraphPage" },
  { method: "GET", path: "/api/v1/threats/community", operation: "threats.community", scopes: ["owner"], changes: false, mayHold: false, response: "CommunityStats" },
  { method: "POST", path: "/api/v1/threats/sync", operation: "threats.sync", scopes: ["owner"], changes: true, mayHold: false, response: "Job" },
  { method: "GET", path: "/api/v1/jobs/{id}", operation: "jobs.get", scopes: ["owner"], changes: false, mayHold: false, response: "Job" },
  { method: "POST", path: "/api/v1/hooks/event", operation: "hooks.event", scopes: ["owner", "agent", "unidentified"], changes: false, mayHold: false, response: "HookAnswer" },
  { method: "GET", path: "/api/v1/protection", operation: "protection.get", scopes: ["owner", "viewer"], changes: false, mayHold: false, response: "ProtectionState" },
  { method: "POST", path: "/api/v1/protection", operation: "protection.set", scopes: ["owner"], changes: true, mayHold: true, response: "ProtectionState" },
  { method: "POST", path: "/api/v1/threats/accept-listing", operation: "threats.accept_listing", scopes: ["owner"], changes: true, mayHold: true, response: "ListingAccepted" },
  { method: "GET", path: "/api/v1/settings", operation: "settings.get", scopes: ["owner"], changes: false, mayHold: false, response: "Settings" },
  { method: "GET", path: "/api/v1/shields/{id}/settings", operation: "shields.settings", scopes: ["owner"], changes: false, mayHold: false, response: "ShieldSettingsForm" },
  { method: "POST", path: "/api/v1/shields/{id}/settings", operation: "shields.update_settings", scopes: ["owner"], changes: true, mayHold: true, response: "ShieldSettingsForm" },
  { method: "POST", path: "/api/v1/settings", operation: "settings.update", scopes: ["owner"], changes: true, mayHold: true, response: "Settings" },
  { method: "POST", path: "/api/v1/settings/prompt-text/delete", operation: "settings.delete_prompt_text", scopes: ["owner"], changes: true, mayHold: false, response: "PromptTextDeleted" },
  { method: "GET", path: "/api/v1/settings/history/export", operation: "settings.export_history", scopes: ["owner"], changes: false, mayHold: false, response: "ExportedInstance" },
  { method: "GET", path: "/api/v1/notifications/feed", operation: "notifications.feed", scopes: ["owner"], changes: false, mayHold: false, response: "NotificationFeed" },
  { method: "POST", path: "/api/v1/notifications/lease", operation: "notifications.lease", scopes: ["owner"], changes: true, mayHold: false, response: "NotificationLease" },
  { method: "POST", path: "/api/v1/notifications/delivered", operation: "notifications.delivered", scopes: ["owner"], changes: true, mayHold: false, response: "DeliveredCursor" },
  { method: "GET", path: "/api/v1/notifications/notifier", operation: "notifications.notifier", scopes: ["owner"], changes: false, mayHold: false, response: "NotifierState" },
  { method: "POST", path: "/api/v1/notifications/test", operation: "notifications.test", scopes: ["owner"], changes: true, mayHold: false, response: "NotificationTest" },
  { method: "POST", path: "/api/v1/notifications/allow", operation: "notifications.allow", scopes: ["owner"], changes: true, mayHold: false, response: "NotifierState" },
];

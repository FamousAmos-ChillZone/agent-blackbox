// The engine SDK's records and route scopes, as the TypeScript client receives them.
//
// GENERATED from the engine's public records and route table (plugins/blackbox/engine) by
// `python -m plugins.blackbox.engine.contract`. Do not edit: change the source and regenerate.

/** The engine's coarse health, readable by any local program: on, degraded or off, what it serves and where its home is. ``proof`` answers a ``nonce`` (the client's check that it is the recorded engine). */
export interface Health {
  state: "on" | "degraded" | "off";
  api?: string;
  engine_version?: string;
  home?: string;
  instance_id?: string;
  proof?: string | null;
}

/** One thing Blackbox found in an action: what kind, how severe, which rule tier, and what to do. */
export interface Finding {
  id: string;
  category: string;
  severity: "info" | "low" | "medium" | "high" | "critical";
  title?: string;
  tier?: "verified" | "community" | "heuristic" | "custom" | "local";
  confirmed?: boolean;
  tool?: string;
  kind?: string | null;
  rule?: string;
  advice?: string;
  at?: number | null;
  agent?: string;
  project?: string;
  matched?: string;
  evidence?: string;
  fields?: Record<string, string>;
  key?: string;
  blocking?: boolean;
  rank?: number;
  event?: string;
  decision?: string;
  found_in?: string;
  session?: string;
  folder?: string;
  after_install?: boolean;
  occurrence?: string;
  source?: "public" | "community" | "heuristic" | "custom" | "llm" | "secret" | "engine" | "helper" | "";
  host_agent?: string;
}

/** Blackbox's judgement of one action. ``checked`` is False when the engine could not judge it (the client then applies its fail-open policy); ``ask_id`` names the question put to the person. */
export interface Verdict {
  decision: "allow" | "flag" | "ask" | "block";
  checked?: boolean;
  reason?: string;
  message?: string;
  findings?: readonly Finding[];
  overridden?: boolean;
  ask_id?: string | null;
  doc_url?: string;
}

/** An action to judge: the tool and its arguments as the agent would run it. ``args`` is the one free-form object in the contract, because every tool has its own arguments. ``agent`` is the label a developer's own agent gives itself (always ``custom:<name>``; the engine binds it to the calling program on first use and never lets it name a catalogue agent). */
export interface CheckRequest {
  tool: string;
  args?: Record<string, unknown>;
  cwd?: string;
  agent?: string | null;
}

/** One answer a person is offered for an ask, in the words every client shows: ``once``, ``agent`` (this agent type), ``all`` (every agent) or ``deny``. */
export interface AskChoice {
  choice: "once" | "agent" | "all" | "deny";
  label?: string;
}

/** An agent asked for a permission it does not have; the person answers it. ``detail`` is text the person must read before answering (empty for most). ``answers`` are the ones to offer, ``default`` the one to suggest, and ``project_choice`` the project a lasting allow (``agent``, ``all``) may be kept to ("" when none). The OWNER's alone ("" for an agent reading or opening its own ask): the permission's ``name`` and what allowing it can ``cost``, the asker's product name (``agent_name``), the ``project`` it asked in and File Shield's sentence for the person (``text``: "Codex in ~/shop wants to use Docker.", the host or item asked for quoted and capped). */
export interface Ask {
  id: string;
  agent: string;
  capability: string;
  what?: string;
  state?: "waiting" | "allowed" | "denied" | "expired";
  asked_at?: number;
  detail?: string;
  answers?: readonly AskChoice[];
  default?: string;
  project_choice?: string;
  name?: string;
  cost?: string;
  agent_name?: string;
  project?: string;
  text?: string;
}

/** What an agent asks for: one capability, what it is for, and why. */
export interface AskRequest {
  capability: string;
  what?: string;
  reason?: string;
}

/** The person's answer to an ask: allow this ``once``, for this ``agent`` type, for ``all`` agents, ``always`` (this agent in this project: an older client's answer), or ``deny``. ``project``: keep an ``agent`` or ``all`` allow to the ask's project (``Ask.project_choice``). Every allow waits for the person; deny applies at once. */
export interface AskAnswer {
  answer: "once" | "agent" | "all" | "always" | "deny";
  project?: boolean;
}

/** A change held for the person's confirmation (a weakening change). It applies only once they say yes, and only as it was asked. */
export interface Approval {
  id: string;
  summary?: string;
  state?: "waiting" | "approved" | "denied" | "expired";
  expires_at?: number;
  reasons?: readonly string[];
  route?: string;
  body_sha256?: string;
}

/** A companion app's signed answer to a held change (the proof is made with its paired key). */
export interface ApprovalAnswer {
  approve: boolean;
  proof: string;
}

/** ``blackbox approve``'s one-time challenge for one held change: the person confirms it from their own terminal when root writes *nonce* into *folder* (the root-owned folder the engine checks). */
export interface ApprovalChallenge {
  nonce: string;
  folder: string;
}

/** One capability's setting for an agent (or every agent) and a project (or every project). */
export interface Permission {
  capability: string;
  mode: "allow" | "ask" | "block";
  agent?: string | null;
  project?: string | null;
}

/** Set one capability for some agents: tightening applies at once, loosening waits for the person. ``ports`` (``local-ports`` only, 1-65535, at most 32): the localhost ports still reachable while it is blocked; a port added is a loosening. */
export interface PermissionChange {
  capability: string;
  mode: "allow" | "ask" | "block";
  agents?: readonly string[];
  project?: string | null;
  ports?: readonly number[];
}

/** One row of a shield's card: an icon and a state (``ok``, ``warn``, ``off`` …), its words, a second line, a logo (a path on this engine, "" when none). */
export interface ShieldRow {
  icon?: string;
  state?: string;
  text?: string;
  sub?: string;
  logo?: string;
}

/** A titled group of rows on a shield's card ("Found on this machine", "Always watching"). */
export interface ShieldSection {
  title?: string;
  help?: string;
  rows?: readonly ShieldRow[];
}

/** One of a shield's chosen options and its values (a personal option — the person's own wallet addresses — never). */
export interface ShieldOption {
  name: string;
  values?: readonly string[];
}

/** One shield: whether it is on, and whether Blackbox stops what it finds (block) or records it — and the card the person sees: its tagline, whether it is in beta, the identifier patterns of the findings it claims (its mark on a finding), its chosen options, what is wrong with its settings, and its card's sections. */
export interface ShieldStatus {
  id: string;
  name?: string;
  enabled?: boolean;
  blocking?: boolean;
  tagline?: string;
  beta?: boolean;
  claims?: readonly string[];
  options?: readonly ShieldOption[];
  problems?: readonly string[];
  sections?: readonly ShieldSection[];
  page?: string;
}

/** One key that can log in to this machine: whose authorized-keys file it is in, its comment and type, its SHA256 fingerprint, whether it is approved, and whether it is a certificate authority (approved by its public key). */
export interface SshKey {
  user: string;
  fingerprint: string;
  key_type?: string;
  comment?: string;
  approved?: boolean;
  cert_authority?: boolean;
}

/** One SSH session now: ``in`` to this machine or ``out`` from it, the remote address, the user, the program, how it logged in, and whether its key is approved (None when it can not be told). */
export interface SshLogin {
  direction?: string;
  remote_ip?: string;
  user?: string;
  program?: string;
  method?: string;
  approved?: boolean | null;
}

/** One stored approval that is not in force (it can not be read): how it is shown, why, and its stored ``text`` — what a removal names. */
export interface SshUnreadable {
  shown: string;
  why?: string;
  text?: string;
}

/** One recent SSH access event: when, what (one line), and its kind. */
export interface SshNote {
  at: number;
  text?: string;
  kind?: string;
}

/** Whether the system protection helper enforces SSH access here: ``supported`` on this system, its ``error`` ("" none), whether the setting is ``in_effect`` (None until the helper says), and ``fresh``: the helper reported lately. */
export interface SshControl {
  supported?: boolean;
  error?: string;
  in_effect?: boolean | null;
  fresh?: boolean;
}

/** The organisation that manages this machine's SSH access, and the level it sets (None: it sets none). */
export interface SshOrganisation {
  name: string;
  level?: string | null;
}

/** Whether this machine is frozen, since when and why; at which ``level`` (``trusted``: only approved keys and the organisation's addresses), by which ``organisation`` ("" the person's own), and whether it is ``in_effect`` now. The owner freezes at the trusted level (``shields.network.freeze_machine``) and lifts a freeze (``shields.network.unfreeze``). */
export interface FreezeStatus {
  frozen?: boolean;
  since?: number | null;
  reason?: string;
  level?: string;
  organisation?: string;
  in_effect?: boolean;
}

/** SSH access as Network Shield sees it. *enabled*: the helper reports SSH control in effect now; *sessions*: live sessions into this machine; *keys_waiting*: keys that can log in and are not approved. The Network Shield page's whole view: the stored and effective level and every level there is, the organisation that manages it, why the level would lock everyone out (``refused``, "" when it would not), the helper's control, the keys that can log in (``keys_complete`` False with ``keys_reason`` when they could not all be read), the fingerprints the person approved here (``own_approvals``), stored approvals not in force, the sessions now, recent events and the freeze. */
export interface SshAccessStatus {
  enabled?: boolean;
  sessions?: number;
  keys_waiting?: number;
  level?: string;
  effective_level?: string;
  levels?: readonly string[];
  organisation?: SshOrganisation | null;
  refused?: string;
  control?: SshControl;
  keys_complete?: boolean;
  keys_reason?: string;
  keys?: readonly SshKey[];
  own_approvals?: readonly string[];
  unreadable?: readonly SshUnreadable[];
  logins?: readonly SshLogin[];
  recent?: readonly SshNote[];
  freeze?: FreezeStatus | null;
}

/** Whether the person stopped Blackbox (every agent's hooks then pass everything and record nothing) and since when (``blackbox stop`` / ``start``; the dashboard's Stop). */
export interface ProtectionState {
  stopped?: boolean;
  since?: number | null;
}

/** Stop protection (``true``: waits for the person) or turn it back on (``false``: at once). */
export interface ProtectionChange {
  stopped: boolean;
}

/** The person accepted that verified threat records the DKG node listed before are gone: how many were accepted, and how many the node still lists (those stay checked). */
export interface ListingAccepted {
  accepted?: number;
  still_listed?: number;
}

/** The local copy of the threat graph: how current it is and how many rules it holds. */
export interface ThreatStatus {
  state: "synced" | "syncing" | "behind" | "unavailable" | "unknown";
  verified_rules?: number;
  community_rules?: number;
  last_sync?: number | null;
}

/** What the threat graph says about one value (a domain, an address, a package). */
export interface ThreatMatch {
  value: string;
  found?: boolean;
  tier?: string | null;
  category?: string | null;
  severity?: string | null;
  title?: string | null;
}

/** The notification policy, whole: all notices, security (on by default), an agent starting and ending, a session summary (also every ``digest_minutes`` while it runs), a new file in a watched folder, the finding's own title (``details``), quiet hours ("HH:MM-HH:MM": only critical security notices), the most a minute from each source, the agents never shown. Set by ``NotificationPolicyChange``: notices off or an agent muted waits for the person. */
export interface NotificationPolicy {
  enabled?: boolean;
  security?: boolean;
  lifecycle?: boolean;
  digest?: boolean;
  watched?: boolean;
  details?: boolean;
  quiet_hours?: string;
  per_minute?: number;
  muted_agents?: readonly string[];
  digest_minutes?: number;
}

/** The protection settings a client may read and set (sharing consent is not one: only the person gives it, never a client). */
export interface Settings {
  mode: "audit" | "block";
  block_severity?: "info" | "low" | "medium" | "high" | "critical";
  notifications?: NotificationPolicy;
  conversation_text?: "off" | "this-dashboard" | "on";
  conversation_text_until?: number | null;
  auto_attach?: boolean | null;
  record_prompt_text?: boolean;
  history_days?: number;
}

/** The settings to change; a field left out stays as it is. Lowering protection waits for the person. */
export interface SettingsChange {
  mode?: string | null;
  block_severity?: string | null;
  notifications?: NotificationPolicyChange | null;
  conversation_text?: string | null;
  auto_attach?: boolean | null;
  record_prompt_text?: boolean | null;
  history_days?: number | null;
}

/** One thing that happened, in order. ``cursor`` resumes after it; ``ref`` names what it is about (a finding, an ask, an approval, a shield). A ``gap`` event says events from ``gap_from`` to ``gap_to`` can no longer be read — never a silent skip. */
export interface Event {
  cursor: string;
  kind: "finding" | "verdict.blocked" | "ask.waiting" | "ask.answered" | "approval.waiting" | "approval.done" | "shield.changed" | "protection.changed" | "health.changed" | "gap";
  at?: number;
  ref?: string;
  summary?: string;
  gap_from?: string | null;
  gap_to?: string | null;
}

/** A long call (a sync, a rescan) running in the engine; ask it again by ``id`` until it is done. *progress*: how far it is, 0 to 1 (None while it can not tell); *message*: what it is doing now, in words ("" none). */
export interface Job {
  id: string;
  kind?: string;
  state?: "running" | "done" | "failed";
  started_at?: number;
  finished_at?: number | null;
  error_code?: string | null;
  progress?: number | null;
  message?: string;
}

/** The engine's answer to one agent hook event (the hook runner's ``hooks.event``): ``decision`` is ``block`` for an action stopped (``message`` says why, for the agent), ``flag`` or ``allow`` otherwise (empty when the event decides nothing); ``note`` is what an agent is told after a tool ran; ``recorded`` whether the event was recorded as that agent's (only an event from its own hook runner is). */
export interface HookAnswer {
  decision?: string;
  message?: string;
  note?: string;
  recorded?: boolean;
}

/** Why a request failed: a stable ``code``, words for people, a help page and the request's id. ``param``: the request field refused, for ``invalid_request`` ("scope.folder", "rules[2]"; "" when no one field is). */
export interface ErrorBody {
  code: string;
  message?: string;
  doc_url?: string;
  request_id?: string;
  retryable?: boolean;
  details?: Record<string, string>;
  param?: string;
}

/** An agent on this machine: whether it is installed and whether Blackbox protects it. */
export interface Agent {
  id: string;
  name?: string;
  installed?: boolean;
  protected?: boolean;
  custom?: boolean;
  kind?: string;
  folder?: string;
  reason?: string;
}

/** Turn protection for one agent on or off (off waits for the person). */
export interface AgentProtection {
  on: boolean;
}

/** One thing an instance did, as its timeline shows it: when, the hook event's ``kind``, the ``tool`` and a short redacted summary of ``what`` it did, Blackbox's ``verdict`` and, for a stop, the ``reason`` the agent was told. ``late``: it arrived after its instance had ended. ``entry_id``: the entry's one id. Never a prompt's text: a prompt the person chose to keep is read by its ``entry_id`` (``agents.kept_prompt``), behind the person's own switch. */
export interface AgentAction {
  at: number;
  kind?: string;
  tool?: string;
  what?: string;
  verdict?: "" | "allow" | "flag" | "block" | "too-late";
  reason?: string;
  late?: boolean;
  entry_id?: string;
}

/** One agent session (``kind`` "session") or a sub-agent it started ("sub-agent", its session in ``parent``). ``status`` is live, waiting (for its person: ``waiting_for`` says for what) or ended (``ended``, ``end_reason``). ``protection`` is how it runs: in the OS sandbox, only its shells sandboxed, or with Blackbox's hooks only, said in words in ``protection_label``. The counts are its tool calls Blackbox judged, stopped, flagged, and decided to stop too late (they ran). ``root_note`` says when a program it started runs as root. ``type`` is a sub-agent's type (Explore, …) or an agent's --agent name; ``prompts`` how many prompts it was given; ``latest_action`` its newest timeline entry (``last_action`` the same as one summary line). ``cwd`` (its working folder) and ``profile`` (the config home it ran with, "" = the default) are the owner's only: "" for any other caller; so is ``pid``, its agent process (0 when it could not be found, and for any other caller). ``root``: a program it started runs as root now (false once it ended); ``events`` its hook events so far; ``waiting`` what it waits for (``idle``: the person's next message, ``permission``: an answer, ``attention``; "" once it ended), said in words in ``waiting_for``. */
export interface AgentInstance {
  id: string;
  agent: string;
  kind: "session" | "sub-agent";
  status: "live" | "waiting" | "ended";
  started?: number;
  last?: number;
  ended?: number | null;
  end_reason?: string;
  parent?: string;
  sub_agents?: readonly string[];
  project?: string;
  task?: string;
  model?: string;
  launch?: string;
  protection?: "sandboxed" | "shells" | "hooks";
  protection_label?: string;
  waiting_for?: string;
  checked?: number;
  refused?: number;
  flagged?: number;
  too_late?: number;
  last_action?: string;
  root_note?: string;
  type?: string;
  prompts?: number;
  latest_action?: AgentAction | null;
  cwd?: string;
  profile?: string;
  agent_name?: string;
  pid?: number;
  root?: boolean;
  events?: number;
  waiting?: "" | "idle" | "permission" | "attention";
}

/** One recent session of a coding agent, as its hooks reported it (``agent_hooks.AgentRow.sessions``): its hashed ``id``, when it was ``first`` and ``last`` seen, its hook ``events``, ``tools`` judged, ``blocked`` and ``too_late`` actions, its project ``folder``'s name, whether it ``ended``, and whether it ran in File Shield's sandbox. */
export interface AgentHookSession {
  id: string;
  first?: number;
  last?: number;
  events?: number;
  tools?: number;
  blocked?: number;
  too_late?: number;
  folder?: string;
  ended?: boolean;
  sandboxed?: boolean;
}

/** One coding agent kind (``agent``, its ``name``): whether Blackbox's hooks are in its config (``state``, said in ``detail``), its last hook event and how many it sent, and how many of its processes run now with no Blackbox session (``unprotected_runs``). ``config`` is its hook config file, ``sessions`` its recent sessions (newest first, at most 20), ``trust_note`` the step the agent asks its person for before hooks run ("" when none), and ``sandboxed`` whether File Shield's sandbox still starts it (a switch of its own, beside the hooks). */
export interface AgentCoverage {
  agent: string;
  name?: string;
  state?: string;
  detail?: string;
  last_event?: number | null;
  events?: number;
  unprotected_runs?: number;
  config?: string;
  sessions?: readonly AgentHookSession[];
  trust_note?: string;
  sandboxed?: boolean;
}

/** What turning a coding agent's hooks on or off did (``agents.set_hooks``): the ``agent``, whether its hooks are now ``enabled``, the config file written (``target``), a ``note`` (an install's words, or the trust step the agent still asks for) and whether that trust step is still needed (``trust_required``: hooks written are not hooks run). */
export interface AgentHooksChanged {
  agent: string;
  enabled?: boolean;
  target?: string;
  note?: string;
  trust_required?: boolean;
}

/** What keeps Blackbox's hooks from running in one agent home: its ``kind`` (hooks-off, managed-only, hooks-missing, hook-invalid, unreadable), the ``file`` it is in, in words (``detail``), and whether Blackbox can fix it. */
export interface AgentProblem {
  kind: string;
  file?: string;
  detail?: string;
  fixable?: boolean;
}

/** One config home of one agent (the owner's: it names folders): its hook config, whether it is the agent's default home, whether Blackbox's hooks are in it, and what keeps them from running there. */
export interface AgentProfile {
  agent: string;
  home: string;
  config?: string;
  default?: boolean;
  hooked?: boolean;
  problems?: readonly AgentProblem[];
}

/** One process (the owner's): whose it is — the ``agent``, its ``instance`` and ``sub_agent``, the agent process ``agent_pid`` and its project ``folder`` — and what it is: its program ``path``, its code signer (``signer_kind``, ``signer``, ``team``; ``verified`` None when it could not be checked; ``notarised``), whether the kernel runs it in a sandbox and whether its program asks for App Sandbox (None: could not tell). */
export interface AgentProcess {
  pid: number;
  found?: boolean;
  agent?: string;
  instance?: string;
  sub_agent?: string;
  agent_pid?: number;
  folder?: string;
  path?: string;
  signer_kind?: string;
  signer?: string;
  team?: string;
  verified?: boolean | null;
  notarised?: boolean;
  sandboxed?: boolean | null;
  app_sandbox?: boolean | null;
}

/** One agent a history view can be narrowed to: its id and its display name. */
export interface AgentFacet {
  id: string;
  name?: string;
}

/** What a history view offers to narrow by (``agents.history_facets``): the agents and the project folder names among every ended instance of one kind. */
export interface AgentHistoryFacets {
  agents?: readonly AgentFacet[];
  projects?: readonly string[];
}

/** One instruction file in effect for a profile (CLAUDE.md, AGENTS.md, a rules file): where (``scope``: user, project, above the project, rules), how big, when changed, and its ``text`` through Blackbox's redactor ("" when larger than the reader's bound or unreadable; ``truncated`` then says so). */
export interface AgentInstructionFile {
  path: string;
  scope?: string;
  size?: number;
  modified?: number;
  text?: string;
  truncated?: boolean;
}

/** One settings file of a profile (``scope`` user or project): its permission mode, allowed and denied tools, the NAMES of its environment overrides, its model, the hooks in it (Blackbox's and others; ``hooks_off``: all hooks switched off), the settings that skip the person's permission prompts and why Blackbox's hooks would not run as written (``unloadable``). */
export interface AgentScopeSettings {
  path: string;
  scope?: string;
  permission_mode?: string;
  allowed?: readonly string[];
  denied?: readonly string[];
  env_names?: readonly string[];
  model?: string;
  blackbox_hooks?: number;
  other_hooks?: number;
  hooks_off?: boolean;
  skips_prompts?: readonly string[];
  unloadable?: readonly string[];
}

/** One MCP server a profile configures: its name, the file that configures it and how it starts (its command line or URL, redacted). */
export interface AgentMcpServer {
  name: string;
  source?: string;
  launch?: string;
}

/** What one agent profile (an ``agent`` and its config ``home``, optionally for a ``project`` one of its sessions ran in) actually runs under, read from the real files (the owner's): the ``program``, its ``version`` and code signer (``signature`` in a sentence; ``signer_kind``, ``signer``, ``team``, ``verified`` — None: could not check — and ``notarised``; ``signature_pending``: being checked, ask again), where its sessions are kept (the path only), the flags of its running processes that skip prompts, its instruction files, settings, MCP servers, sub-agent and skill definitions, and the risks those facts make, in sentences. */
export interface AgentProfileDetail {
  agent: string;
  name?: string;
  home?: string;
  project?: string;
  program?: string;
  version?: string;
  signature?: string;
  signer_kind?: string;
  signer?: string;
  team?: string;
  verified?: boolean | null;
  notarised?: boolean;
  signature_pending?: boolean;
  sessions_path?: string;
  sessions_exist?: boolean;
  running_flags?: readonly string[];
  instructions?: readonly AgentInstructionFile[];
  settings?: readonly AgentScopeSettings[];
  mcp_servers?: readonly AgentMcpServer[];
  definitions?: readonly string[];
  risks?: readonly string[];
}

/** One Hermes or OpenClaw agent as the coverage bar names it: its ``kind``, its folder (``target``) and a ``label`` for people ("Hermes · coder", "OpenClaw"); ``seq`` and ``at``: for one the sweep protected by itself, its place in that list (rising by one each time) and when (0 otherwise). */
export interface AttachedAgent {
  kind: string;
  target?: string;
  label?: string;
  seq?: number;
  at?: number;
}

/** The coverage bar (the owner's): whether new agents are protected automatically (``auto_attach``; None while the settings are not read yet, never "off"), each agent Blackbox does not protect that the person did not switch off, and the recent automatic protections, newest last. */
export interface AgentAttachCoverage {
  auto_attach?: boolean | null;
  unprotected?: readonly AttachedAgent[];
  recent?: readonly AttachedAgent[];
}

/** What "protect every agent, now and later" did: how many agents it protected, and every error (empty: all done). */
export interface AgentProtectAll {
  protected?: number;
  errors?: readonly string[];
}

/** One card of the agents screen's Connected agents strip (the owner's): the agent's ``kind``, its ``folder`` and a ``label`` ("" for a local agent with no protected folder), whether it is ``active`` now, how many ``findings`` it has, whether it is ``local``, and whether it is the Hermes home Blackbox runs in (``blackbox_host``) or the one the dashboard manages. Never the node's wallet address or community counts. */
export interface ConnectedAgent {
  kind: string;
  folder?: string;
  label?: string;
  active?: boolean;
  findings?: number;
  local?: boolean;
  blackbox_host?: boolean;
  dashboard_managed?: boolean;
}

/** One agent process running now with no Blackbox session (the owner's): its ``pid``, ``agent`` and product ``name``, how it was started (``launch``), its config home (``profile``), when it ``started``, its working ``folder``, and why it counts as unprotected (``reason``, plain words). */
export interface AgentUnprotectedRun {
  pid: number;
  agent: string;
  name?: string;
  launch?: string;
  profile?: string;
  started?: number;
  folder?: string;
  reason?: string;
}

/** One protection layer (hooks, sandbox, os) or coverage status (tested, covered-untested, not-covered) and the words that explain it. */
export interface AgentMapTerm {
  id: string;
  words?: string;
}

/** A vendor page the agent's row was written from, and when it was read (YYYY-MM-DD). */
export interface AgentMapSource {
  url: string;
  read?: string;
}

/** Where the agent's profiles live on each operating system. */
export interface AgentMapProfiles {
  macos?: string;
  linux?: string;
  windows?: string;
}

/** One config scope of the agent (user, project, managed…): where it is, whether Blackbox's hooks go there, a note. */
export interface AgentMapScope {
  scope: string;
  where?: string;
  hooked?: boolean;
  note?: string;
}

/** One way the agent is started (interactive, headless, sdk…): how, whether hooks run there, a note. */
export interface AgentMapLaunch {
  mode: string;
  how?: string;
  hooks_run?: boolean;
  note?: string;
}

/** One hook event of the agent: the Blackbox event ``kind`` it maps to ("" none), whether it is hooked and why not. */
export interface AgentMapEvent {
  event: string;
  kind?: string;
  hooked?: boolean;
  why?: string;
}

/** One OS × launch mode × protection layer: its ``status`` (in ``status_label`` the words the page shows), and for a tested row the run's ``result``, the agent's and the OS's versions, the date, the Blackbox it ran with and how; ``why`` says why a row is not covered. */
export interface AgentMapCoverage {
  os: string;
  launch: string;
  layer: "hooks" | "sandbox" | "os";
  status: "tested" | "covered-untested" | "not-covered";
  status_label?: string;
  result?: "" | "pass" | "partial" | "fail";
  agent_version?: string;
  os_version?: string;
  date?: string;
  blackbox?: string;
  how?: string;
  why?: string;
}

/** The agent's program found on this machine and its version ("" when it gave none). */
export interface AgentMapInstalled {
  path: string;
  version?: string;
}

/** One coding agent of the map: its id and name, how it starts processes, the environment variable that moves its home, its profiles, how its sub-agents are tracked, what is not covered, its sources, scopes, launch modes, hook events and coverage rows, what is installed here (None: not found) and the "newer than tested" notice. */
export interface AgentMapEntry {
  id: string;
  name?: string;
  processes?: string;
  home_env?: string;
  profiles?: AgentMapProfiles;
  sub_agents?: string;
  not_covered?: readonly string[];
  sources?: readonly AgentMapSource[];
  scopes?: readonly AgentMapScope[];
  launch_modes?: readonly AgentMapLaunch[];
  events?: readonly AgentMapEvent[];
  coverage?: readonly AgentMapCoverage[];
  installed?: AgentMapInstalled | null;
  version_notice?: string;
}

/** The agents map (module doc): the registry's ``schema``, when its last test was recorded (``updated``) and with which Blackbox (``blackbox``), the engine running here (``engine_version``), the prompt-text statement, the layers' and statuses' words, and every agent in the registry's order. */
export interface AgentMap {
  schema?: number;
  updated?: string;
  blackbox?: string;
  engine_version?: string;
  prompt_text?: string;
  layers?: readonly AgentMapTerm[];
  statuses?: readonly AgentMapTerm[];
  agents?: readonly AgentMapEntry[];
}

/** One turn of the conversation around a finding. */
export interface ConversationTurn {
  role?: "user" | "assistant" | "system" | "tool";
  text?: string;
}

/** One finding occurrence. ``conversation``, ``tool_input`` and ``tool_result`` (what the tool answered) are filled only when asked for (``include=conversation``) and allowed; ``included`` says which it was, and ``truncated`` that the kept text was cut short when it was recorded. */
export interface FindingConversation {
  finding?: Finding;
  included?: boolean;
  conversation?: readonly ConversationTurn[];
  tool_input?: string;
  tool_result?: string;
  truncated?: boolean;
}

/** A prompt the person chose to keep (``agent_activity.record_prompt_text``), as one entry of an agent instance's timeline: which instance and entry (``AgentAction.entry_id``), when, and its text (secrets removed when kept). */
export interface KeptPrompt {
  instance: string;
  entry: string;
  at?: number;
  text?: string;
}

/** Whether the text of the person's prompts is kept (``agent_hooks.prompt_text.status``): ``recording`` (their switch, ``agent_activity.record_prompt_text``), ``days`` (how long history, and so kept text, is kept), ``stored`` (timeline entries that hold text now), ``since`` (when the switch last changed; 0 = never) and the state in one plain ``statement``. Never a prompt's text. */
export interface PromptTextState {
  recording?: boolean;
  days?: number;
  stored?: number;
  since?: number;
  statement?: string;
}

/** A watch rule pre-filled from one stored finding (``watch``: a host or a package to watch before blocking): ``suggested`` False when the finding names neither, or is a watch rule's own finding; else its ``kind`` ("host" or "package"), the normalised ``value`` and a ``note`` naming the finding. */
export interface WatchSuggestion {
  suggested?: boolean;
  kind?: string;
  value?: string;
  note?: string;
}

/** One rule of the verified threat graph, by its ``identifier``. ``category`` is the identifier's kind of rule (dependency, injection, escalation, fileaccess, skill, secret, ioc, other); ``kind`` what the graph calls the threat (malware, phishing, vulnerability, …). A package rule names its ``ecosystem``, ``package``, ``version`` and ``fixed_version``; an injection its ``owasp`` category; an escalation its ``tool`` and ``arg_shape``; a file access its ``tool`` and ``file_category``; an indicator its ``ioc_type`` and the feed it came from (``source_id``); a skill its ``skill``, ``skill_version`` and ``danger_shape``. ``references`` are advisories and links (text: a client checks a link before it opens one), ``sources`` the graph's sources, ``modified`` when the graph last changed the rule. A field the graph does not fill is "". */
export interface ThreatRule {
  identifier: string;
  tier?: "verified";
  category?: string;
  kind?: string;
  description?: string;
  references?: readonly string[];
  ecosystem?: string;
  package?: string;
  version?: string;
  fixed_version?: string;
  owasp?: string;
  tool?: string;
  arg_shape?: string;
  file_category?: string;
  ioc_type?: string;
  source_id?: string;
  skill?: string;
  skill_version?: string;
  danger_shape?: string;
  sources?: readonly string[];
  contributor?: string;
  modified?: string;
}

/** One labelled fact of a shield event; ``mono``: shown in a fixed-width font. */
export interface ShieldEventFact {
  label: string;
  value?: string;
  mono?: boolean;
}

/** One step of the session around a shield event (a model call, a tool call, a file read …): the agent's own action, never the person's words; ``this``: the step the event is about. */
export interface ShieldEventStep {
  type: string;
  at?: number;
  tool?: string;
  label?: string;
  result?: string;
  threats?: readonly string[];
  threat_titles?: readonly string[];
  this?: boolean;
}

/** The agent session a shield event happened in. */
export interface ShieldEventSession {
  id?: string;
  agent?: string;
  model?: string;
  start?: string;
  end?: string;
  status?: string;
  steps?: number;
}

/** One event of a shield's local report (the shields screen's events): what happened, what to do, its facts and the session's steps. ``story`` is HTML-safe text with a few bold spans. A LIST never serves the person's request: ``asked`` is always "", and ``story`` is "" for an event whose story would hold the request (Trader Shield's, until its prose is built without it). ``event_id``: the event's one id (``shields.event_id``: derived from the event, never its place); the one-event read takes it. ``sandbox``: a Playground test, read from the sandbox's own logs (the old page's ``"sandbox": true``, its SANDBOX tag) — only to the owner while sandbox mode is on (the list, and the one-event read by the id the list gave); never a real event. */
export interface ShieldEvent {
  at: number;
  identifier: string;
  title?: string;
  severity?: string;
  outcome?: string;
  tool?: string;
  command?: string;
  asked?: string;
  logo?: string;
  story?: string;
  session?: ShieldEventSession;
  what_to_do?: readonly string[];
  facts?: readonly ShieldEventFact[];
  timeline?: readonly ShieldEventStep[];
  event_id?: string;
  sandbox?: boolean;
}

/** One protected item as the person wrote it: a file, a folder or (built in only) a pattern; whether it exists and how many times an agent was refused it lately. ``built_in``: protected from install by the engine's own list (not removable here); ``enforced``: such an item is refused, not only flagged, in Audit mode. */
export interface ProtectedItem {
  item: string;
  kind: "file" | "folder" | "pattern";
  exists?: boolean;
  hits?: number;
  built_in?: boolean;
  enforced?: boolean;
}

/** One refusal: when, what kind, the protected ``item`` and the ``path`` asked for, the ``route`` it was reached by, the agent, its tool and the decision, and the agent ``instance`` (and ``sub_agent``) it belongs to ("" unknown). */
export interface FileRefusal {
  at: number;
  kind: string;
  item: string;
  path: string;
  route?: string;
  agent?: string;
  tool?: string;
  decision?: string;
  instance?: string;
  sub_agent?: string;
}

/** One change the system protection helper saw: a file ``created``, ``modified``, ``removed``, ``renamed`` or ``changed``, or an access the OS sandbox ``denied``; under which protected ``item`` or watched folder (``scope``). ``cursor`` orders changes: read on from the last one. ``program`` is "" when the OS can not say. */
export interface FileChange {
  cursor: string;
  at: number;
  path: string;
  kind: "created" | "modified" | "removed" | "renamed" | "changed" | "denied";
  item: string;
  scope: "protected" | "watched";
  program?: string;
}

/** One layer of the OS sandbox (Linux has several; macOS's one is not listed apart): enforced "yes" or "no", why. */
export interface SandboxLayer {
  layer: string;
  enforced: "yes" | "no";
  note?: string;
}

/** One way of starting an agent, and whether the sandbox's launchers reach it (``how``: the startup file, or why not). */
export interface SandboxLaunch {
  launch: string;
  covered?: boolean;
  how?: string;
}

/** One coding agent: its commands, whether it is picked for the sandbox and its launchers are in place, and how it is protected (in the sandbox, only its shells, or hooks only), with the note that says why. */
export interface SandboxAgent {
  id: string;
  name: string;
  commands?: readonly string[];
  sandboxed?: boolean;
  launcher?: boolean;
  protection?: "sandboxed" | "shells" | "hooks";
  protection_note?: string;
}

/** One GUI editor Blackbox can open inside the sandbox, and whether it is installed. */
export interface SandboxApp {
  id: string;
  name: string;
  installed?: boolean;
  note?: string;
}

/** The OS sandbox: ``unavailable`` says why it can not run here ("" when it can); its layers, its profile's place, whether its launchers are first on PATH, the restart note, the agents, which ways of starting one it reaches, and the editors it can open. */
export interface SandboxStatus {
  unavailable?: string;
  layers?: readonly SandboxLayer[];
  profile?: string;
  on_path?: boolean;
  restart_note?: string;
  agents?: readonly SandboxAgent[];
  coverage?: readonly SandboxLaunch[];
  apps?: readonly SandboxApp[];
}

/** One file or folder, written from ``~/`` or ``/`` (never the whole disk, the home folder or a system folder). */
export interface ProtectRequest {
  path: string;
}

/** A GUI editor to relaunch inside the sandbox: ``cursor`` or ``windsurf``. */
export interface OpenInSandbox {
  app: string;
}

/** What File Shield says about the editor it opened. */
export interface SandboxOpened {
  message?: string;
}

/** A permission Blackbox stopped asking an agent instance about after several denials (it refuses them until ``until``): one line for the person, never another question. */
export interface AskHeldBack {
  agent?: string;
  instance?: string;
  capability?: string;
  asked?: number;
  until?: number;
  text?: string;
}

/** One permission as the card sets it: what it unlocks, what the agent meets while it is blocked, what relaxing it can cost, its strict ``default``, the ``modes`` it may take and the ``mode`` in force for the scope; ``set_here`` when a rule for exactly that scope decides it (the card then offers the wider setting). ``applies`` "now" or "after restart", said in words in ``applies_line``. A permission that is not ``controllable`` yet says why in ``note``. ``ports``: it takes a list of ports (``local-ports``: the localhost ports still reachable while it is blocked, set with ``PermissionChange.ports``). */
export interface CataloguePermission {
  id: string;
  name: string;
  unlocks?: string;
  when_blocked?: string;
  cost?: string;
  default?: "block" | "ask" | "allow";
  modes?: readonly string[];
  mode?: "block" | "ask" | "allow";
  set_here?: boolean;
  applies?: "now" | "after restart";
  applies_line?: string;
  controllable?: boolean;
  note?: string;
  ports?: boolean;
}

/** One rule for an agent and/or a project ("" = every one); ``target`` and ``ports`` narrow some permissions. */
export interface PermissionRule {
  permission: string;
  mode: "block" | "ask" | "allow";
  agent?: string;
  project?: string;
  project_shown?: string;
  target?: string;
  ports?: readonly number[];
}

/** A folder kept from agents in one scope: ``none`` (no read, no write) or ``read`` (read only). */
export interface FolderRule {
  path: string;
  access: "none" | "read";
  agent?: string;
  project?: string;
  path_shown?: string;
  project_shown?: string;
}

/** A stored row that can not be read now, so it is not in force; ``id`` takes it out (``list`` says which). */
export interface UnreadRule {
  id: string;
  list: "permissions" | "folders" | "open_places";
  text?: string;
  why?: string;
}

/** A place this machine can not close to agents (Linux): accepted open, or lately not closed (``refused``: the agent was then not started). */
export interface OpenPlace {
  path: string;
  path_shown?: string;
  refused?: boolean;
}

/** A running agent that still has its old sandbox permissions: stopping it lets it restart with the new ones. ``pid``: its process, when the agent tracker knows it (None when not). */
export interface RestartNeeded {
  instance: string;
  agent?: string;
  name?: string;
  note?: string;
  pid?: number | null;
}

/** One entry of a list no setting relaxes (always on, never allowed, not controllable, refused in every mode); ``permission``: the permission that lets an agent outside the sandbox through, when there is one. */
export interface NamedRule {
  name: string;
  why?: string;
  permission?: string;
}

/** An agent a rule may name, and whether it runs in the sandbox. */
export interface ScopeAgent {
  id: string;
  name?: string;
  sandboxed?: boolean;
}

/** The permissions card for one scope (``scope_words``: "every agent", or the agent and/or project it shows). ``hooks_only_note``: what applies to an agent outside the sandbox (only its hooks), as File Shield words it. */
export interface PermissionCatalogue {
  scope_agent?: string;
  scope_project?: string;
  scope_words?: string;
  sandbox_unavailable?: string;
  loosening_note?: string;
  permissions?: readonly CataloguePermission[];
  rules?: readonly PermissionRule[];
  folders?: readonly FolderRule[];
  unread?: readonly UnreadRule[];
  open_places?: readonly OpenPlace[];
  not_closed?: readonly OpenPlace[];
  restart_needed?: readonly RestartNeeded[];
  always_on?: readonly NamedRule[];
  always_blocked?: readonly NamedRule[];
  never?: readonly NamedRule[];
  not_controllable?: readonly NamedRule[];
  scope_agents?: readonly ScopeAgent[];
  hooks_only_note?: string;
}

/** Remove one rule — named by its words, or a stored row that can not be read by its ``row`` id. Removing a rule that blocks or asks is a loosening: it waits for the person. */
export interface PermissionClear {
  permission?: string;
  agent?: string;
  project?: string;
  target?: string;
  row?: string;
}

/** Keep a folder from agents in one scope (``agent`` and/or ``project``; "" = every one): ``none`` (no read, no write) or ``read`` (read only). A new rule and a narrowing (read -> none) apply at once; a widening (none -> read) waits for the person. */
export interface FolderSet {
  path: string;
  access: "none" | "read";
  agent?: string;
  project?: string;
}

/** Remove one folder rule — by its path and scope, or a stored row that can not be read by its ``row`` id. */
export interface FolderClear {
  path?: string;
  agent?: string;
  project?: string;
  row?: string;
}

/** A place to accept open (agents may start with it although this machine could not close it), or to stop accepting; ``row`` names a stored row that can not be read. */
export interface OpenPlaceChange {
  path?: string;
  row?: string;
}

/** A running agent instance to stop so it restarts with its new permissions (the person confirms it). */
export interface AgentStop {
  instance: string;
}

/** One mounted disk: where it is mounted and how full it is (percent). */
export interface DiskUse {
  mount: string;
  percent?: number;
}

/** The machine now: CPU and memory use (percent), its disks, and how long it has been up (seconds). */
export interface SystemStatus {
  taken_at?: number;
  cpu_percent?: number;
  memory_percent?: number;
  disks?: readonly DiskUse[];
  uptime_seconds?: number;
}

/** One open connection of a program: ``local`` for this machine talking to itself (127.0.0.0/8, ::1); the remote address and port; ``in`` when the remote side opened it; ``threat`` names the verified graph's listing of the remote address ("" none). */
export interface AppConnection {
  remote_ip: string;
  remote_port?: number;
  direction?: "out" | "in";
  local?: boolean;
  threat?: string;
}

/** One program with open connections: its name, the AI agent it belongs to ("" none) and its connections. */
export interface AppTraffic {
  name: string;
  agent?: string;
  connections?: readonly AppConnection[];
}

/** Which programs talk to the internet now: bytes per second in and out (internet, then loopback) and each program. ``available`` False with ``reason`` when the system can not be read (then nothing else is filled). */
export interface NetworkTraffic {
  taken_at?: number;
  available?: boolean;
  reason?: string;
  rate_in?: number;
  rate_out?: number;
  local_rate_in?: number;
  local_rate_out?: number;
  apps?: readonly AppTraffic[];
}

/** One public blocklist: its id and name, how many names it holds, its ``problem`` ("" none), whether its new size is ``refused`` until the person accepts it, and the date of the copy in use. */
export interface PublicList {
  id: string;
  name?: string;
  names?: number;
  problem?: string;
  refused?: boolean;
  copy_date?: string;
}

/** The automatic block of addresses that fail to log in: on or off, after how many failures within how many minutes, for how many minutes. */
export interface BruteForce {
  enabled?: boolean;
  failures?: number;
  window_minutes?: number;
  block_minutes?: number;
}

/** Whether the automatic block is in force now, and ``because`` of what (``ssh-access``: SSH access's level puts it in force, so it can not be switched off here). */
export interface AutoBlock {
  in_force?: boolean;
  because?: string;
}

/** One address blocked from logging in: which, why, and until when (seconds since the epoch; 0: until unblocked). */
export interface BlockedAddress {
  ip: string;
  reason?: string;
  until?: number;
}

/** One address that failed to log in lately: how many times, as which users, and when last. */
export interface FailedLogin {
  ip: string;
  count?: number;
  users?: readonly string[];
  last?: number;
}

/** Remote access to this machine: whether the helper reports it (``watching``), whether remote access is locked, the automatic block (its settings and whether it is in force), the addresses it blocked and the failed logins. */
export interface RemoteAccess {
  watching?: boolean;
  lock?: boolean;
  brute_force?: BruteForce;
  auto_block?: AutoBlock;
  blocked?: readonly BlockedAddress[];
  failed_logins?: readonly FailedLogin[];
}

/** What a remote write answers: the lock, the automatic block's settings and the blocked addresses. */
export interface RemoteLock {
  lock?: boolean;
  brute_force?: BruteForce;
  blocked?: readonly BlockedAddress[];
}

/** Set SSH access's ``level`` (lowering it waits for the person) and/or remove stored approvals that are not in force, by their ``text`` (at once). */
export interface SshSettingsChange {
  level?: string | null;
  remove_unreadable?: readonly string[];
}

/** Approve the key with this fingerprint for these users (that waits for the person). */
export interface SshKeyApproval {
  fingerprint: string;
  users?: readonly string[];
}

/** One key, by its SHA256 fingerprint (an unapproval applies at once). */
export interface SshKeyChoice {
  fingerprint: string;
}

/** Remove this key from this user's authorized-keys file (the helper does it). */
export interface SshKeyRemoval {
  user: string;
  fingerprint: string;
}

/** A removal was handed to the system protection helper (read SSH access again to see it gone). */
export interface SshKeyRemovalRequested {
  requested?: boolean;
}

/** Accept a public list's new size (that waits for the person); answers every list. */
export interface ListSizeAcceptance {
  list: string;
}

/** Lock or unlock remote access, and/or switch the automatic block on or off (unlocking and switching it off wait for the person). */
export interface RemoteSettingsChange {
  lock?: boolean | null;
  brute_force_enabled?: boolean | null;
}

/** Unblock one address (that waits for the person). */
export interface AddressUnblock {
  ip: string;
}

/** Freeze this machine now, at the trusted level: only approved SSH keys and the organisation's addresses stay reachable, and the person can lift it themselves (``shields.network.unfreeze``, which waits for them). *reason* is shown with the freeze ("" says it was frozen by the person); *auto_release_seconds* lifts it by itself after that long (0 never). A full freeze, which only the organisation can lift, is never a client's. */
export interface Freeze {
  reason?: string;
  auto_release_seconds?: number;
}

/** Lift this machine's freeze: ``local`` (the person's own yes), ``code`` with the organisation's ``release_code``, or ``organisation`` with its signed release (``signature_hex``, an ed25519 signature, and the ``command_id``, ``expires_at`` and ``machine_id`` it is bound to). Lifting a freeze in force waits for the person; the held approval never keeps the release code. */
export interface Unfreeze {
  by?: "local" | "code" | "organisation";
  release_code?: string;
  signature_hex?: string;
  command_id?: string;
  expires_at?: number;
  machine_id?: string;
}

/** One choice of a multi-pick field: its id, its name, its ``status`` (``supported`` or why it is not, such as ``needs-helper``), a ``logo`` path on this engine ("" none) and ``note``, the sentence that says why when it is not plainly supported. */
export interface ShieldSettingOption {
  id: string;
  name?: string;
  status?: string;
  logo?: string;
  note?: string;
}

/** One field of a shield's form. *kind*: ``toggle`` (the engage switch, ``ShieldSettingsForm.enabled``), ``multi-pick`` (ids from *options*) or ``lines`` (text typed one per line; each must match *pattern* in full when it has one — the shield still decides). *guards_key_places*: each picked option guards that choice's own key places (a wallet's). */
export interface ShieldSettingField {
  key: string;
  kind: "toggle" | "multi-pick" | "lines";
  label?: string;
  help?: string;
  options?: readonly ShieldSettingOption[];
  pattern?: string;
  guards_key_places?: boolean;
}

/** One option's values: a multi-pick field's chosen ids, or a lines field's lines (by the field's *key*). */
export interface ShieldSettingValues {
  key: string;
  values?: readonly string[];
}

/** A stored entry the shield keeps out of force (it can not be read, or it is past the list's limit): its option, its text as stored (what a removal names), how Settings shows it, and why. */
export interface ShieldSettingUnread {
  option: string;
  text?: string;
  shown?: string;
  why?: string;
}

/** One shield's settings as Settings draws them: its *fields* in order, whether it is *enabled*, the saved *values* of its other fields, the *problems* of the saved settings and the stored entries not in force. */
export interface ShieldSettingsForm {
  id: string;
  enabled?: boolean;
  fields?: readonly ShieldSettingField[];
  values?: readonly ShieldSettingValues[];
  problems?: readonly string[];
  unreadable?: readonly ShieldSettingUnread[];
}

/** Switch the shield on or off (*enabled*), replace the *values* of some of its fields, and/or remove stored entries not in force (*remove_unreadable*, by their option and text). Anything not named is kept. Switching it off, picking less, allowing more or listing fewer protected entries waits for the person. */
export interface ShieldSettingsChange {
  enabled?: boolean | null;
  values?: readonly ShieldSettingValues[];
  remove_unreadable?: readonly ShieldSettingValues[];
}

/** A change of the notification policy: each field left out stays as it is. Turning ``enabled`` or ``security`` off, or muting an agent, tells the person less about threats: that waits for the person. ``muted_agents`` is the whole list of agent ids never shown; ``quiet_hours`` "HH:MM-HH:MM" (local time, "" none: only critical security notices are shown then); ``per_minute`` 1 to 60 from each source; ``digest_minutes`` 0 to 720. */
export interface NotificationPolicyChange {
  enabled?: boolean | null;
  security?: boolean | null;
  lifecycle?: boolean | null;
  digest?: boolean | null;
  watched?: boolean | null;
  details?: boolean | null;
  quiet_hours?: string | null;
  per_minute?: number | null;
  muted_agents?: readonly string[] | null;
  digest_minutes?: number | null;
}

/** One notification, as Blackbox words it. ``title`` and ``body`` are lock-screen safe (which agent, what it did, Blackbox's verdict — never a path, a command, a prompt or an address); ``detail`` is the finding's own redacted title, for inside an app or when the person turned details on. ``at``: when it happened (unix seconds). ``category``: security, lifecycle, digest or watched; ``level``: info, warning or critical. ``deliver`` is false when the policy holds it back from the screen, ``held`` says why (quiet-hours, muted, rate; "" when it is shown); ``delivery`` is what the plugin's own notifier made of it (delivered, fallback, not-shown; "" when it did not take it). */
export interface Notice {
  id: string;
  seq?: number;
  at?: number;
  category?: string;
  kind?: string;
  level?: string;
  title?: string;
  body?: string;
  detail?: string;
  agent?: string;
  agent_name?: string;
  instance?: string;
  project?: string;
  deliver?: boolean;
  held?: string;
  delivery?: string;
}

/** The feed after a cursor, oldest first: ``top`` is the newest notice's ``seq``, ``delivered`` the cursor up to which a deliverer showed it, ``holder`` who holds the delivery lease ("" when the plugin's own notifier delivers). */
export interface NotificationFeed {
  top?: number;
  delivered?: number;
  holder?: string;
  notices?: readonly Notice[];
}

/** *holder* (the app's name, at most 40 characters) shows the notifications for the next *seconds* (at most 120; renew before it runs out; 0 gives the lease up). The plugin's own notifier is silent meanwhile. */
export interface LeaseRequest {
  holder: string;
  seconds?: number;
}

/** The lease after a claim: who holds it ("" when given up), the seconds granted, when it runs out (unix seconds; none when given up) and the feed's delivered cursor, where the holder starts showing. */
export interface NotificationLease {
  holder?: string;
  seconds?: number;
  until?: number | null;
  delivered?: number;
}

/** The feed is shown up to *seq*. */
export interface DeliveredMark {
  seq: number;
}

/** Where the delivered cursor is now: it moves forward only, and never past the feed's top. */
export interface DeliveredCursor {
  delivered?: number;
}

/** The plugin's own notifier on this machine. ``kind``: app (Blackbox's notifier app), fallback (the system's script notifier) or none; ``available``: a notice reaches the screen from it; ``permission``: authorized, denied, not-determined or unknown; ``detail``: one plain sentence for the person. ``settings`` / ``settings_label``: the link that opens the system's notification settings for Blackbox and its button's words ("" when there is nothing to change there). ``can_ask``: the system has not asked the person yet and Blackbox may ask now (``allow``, from the person's click). ``screen_hidden``: the screen is shared or mirrored, so a notification waits in the notification centre. */
export interface NotifierState {
  kind?: string;
  available?: boolean;
  permission?: string;
  detail?: string;
  settings?: string;
  settings_label?: string;
  can_ask?: boolean;
  screen_hidden?: boolean;
}

/** What became of one notification: ``outcome`` delivered (the system's notification centre took it), fallback (through the system's script notifier) or not-shown; ``detail`` says it in one plain sentence. */
export interface NotificationDelivery {
  outcome?: string;
  detail?: string;
}

/** One harmless notification handed to the system now: ``sent`` only when the system took it, what became of it and the notifier's state after. */
export interface NotificationTest {
  sent?: boolean;
  delivery?: NotificationDelivery;
  notifier?: NotifierState;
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
  { method: "GET", path: "/api/v1/health", operation: "health.get", scopes: ["owner", "agent", "unidentified"], changes: false, mayHold: false, response: "Health" },
  { method: "POST", path: "/api/v1/check", operation: "check.run", scopes: ["owner", "agent", "unidentified"], changes: false, mayHold: false, response: "Verdict" },
  { method: "GET", path: "/api/v1/findings", operation: "findings.recent", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "Finding" },
  { method: "GET", path: "/api/v1/findings/{id}", operation: "findings.get", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "Finding" },
  { method: "GET", path: "/api/v1/findings/occurrences/{id}", operation: "findings.occurrence", scopes: ["owner"], changes: false, mayHold: false, response: "FindingConversation" },
  { method: "GET", path: "/api/v1/findings/occurrences/{id}/watch", operation: "findings.watch", scopes: ["owner"], changes: false, mayHold: false, response: "WatchSuggestion" },
  { method: "GET", path: "/api/v1/events", operation: "events.read", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "Event" },
  { method: "GET", path: "/api/v1/approvals", operation: "approvals.waiting", scopes: ["owner"], changes: false, mayHold: false, response: "Approval" },
  { method: "GET", path: "/api/v1/approvals/{id}", operation: "approvals.get", scopes: ["owner"], changes: false, mayHold: false, response: "Approval" },
  { method: "POST", path: "/api/v1/approvals/{id}/answer", operation: "approvals.answer", scopes: ["owner"], changes: true, mayHold: false, response: "Approval" },
  { method: "POST", path: "/api/v1/approvals/{id}/challenge", operation: "approvals.challenge", scopes: ["owner"], changes: true, mayHold: false, response: "ApprovalChallenge" },
  { method: "POST", path: "/api/v1/approvals/{id}/confirm", operation: "approvals.confirm", scopes: ["owner"], changes: true, mayHold: false, response: "Approval" },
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
  { method: "GET", path: "/api/v1/agents", operation: "agents.list", scopes: ["owner"], changes: false, mayHold: false, response: "Agent" },
  { method: "GET", path: "/api/v1/agents/instances", operation: "agents.instances", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "AgentInstance" },
  { method: "GET", path: "/api/v1/agents/history/facets", operation: "agents.history_facets", scopes: ["owner"], changes: false, mayHold: false, response: "AgentHistoryFacets" },
  { method: "GET", path: "/api/v1/agents/instances/{id}", operation: "agents.instance", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "AgentInstance" },
  { method: "GET", path: "/api/v1/agents/instances/{id}/prompts", operation: "agents.kept_prompt", scopes: ["owner"], changes: false, mayHold: false, response: "KeptPrompt" },
  { method: "GET", path: "/api/v1/agents/instances/{id}/kept-prompts", operation: "agents.kept_prompts", scopes: ["owner"], changes: false, mayHold: false, response: "KeptPrompt" },
  { method: "GET", path: "/api/v1/agents/prompt-text", operation: "agents.prompt_text", scopes: ["owner"], changes: false, mayHold: false, response: "PromptTextState" },
  { method: "GET", path: "/api/v1/agents/instances/{id}/actions", operation: "agents.instance_actions", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "AgentAction" },
  { method: "GET", path: "/api/v1/agents/profiles", operation: "agents.profiles", scopes: ["owner"], changes: false, mayHold: false, response: "AgentProfile" },
  { method: "GET", path: "/api/v1/agents/profiles/detail", operation: "agents.profile", scopes: ["owner"], changes: false, mayHold: false, response: "AgentProfileDetail" },
  { method: "GET", path: "/api/v1/agents/processes/{id}", operation: "agents.process", scopes: ["owner"], changes: false, mayHold: false, response: "AgentProcess" },
  { method: "GET", path: "/api/v1/agents/coverage", operation: "agents.coverage", scopes: ["owner"], changes: false, mayHold: false, response: "AgentCoverage" },
  { method: "POST", path: "/api/v1/agents/coverage/{id}/hooks", operation: "agents.set_hooks", scopes: ["owner"], changes: true, mayHold: true, response: "AgentHooksChanged" },
  { method: "GET", path: "/api/v1/agents/unprotected", operation: "agents.unprotected", scopes: ["owner"], changes: false, mayHold: false, response: "AgentUnprotectedRun" },
  { method: "POST", path: "/api/v1/agents/{id}/protection", operation: "agents.protect", scopes: ["owner"], changes: true, mayHold: true, response: "Agent" },
  { method: "POST", path: "/api/v1/agents/{id}/forget", operation: "agents.forget", scopes: ["owner"], changes: true, mayHold: true, response: "Agent" },
  { method: "GET", path: "/api/v1/agents/map", operation: "agents.map", scopes: ["owner"], changes: false, mayHold: false, response: "AgentMap" },
  { method: "GET", path: "/api/v1/agents/connected", operation: "agents.connected", scopes: ["owner"], changes: false, mayHold: false, response: "ConnectedAgent" },
  { method: "GET", path: "/api/v1/agents/attach-coverage", operation: "agents.attach_coverage", scopes: ["owner"], changes: false, mayHold: false, response: "AgentAttachCoverage" },
  { method: "POST", path: "/api/v1/agents/protect-all", operation: "agents.protect_all", scopes: ["owner"], changes: true, mayHold: false, response: "AgentProtectAll" },
  { method: "POST", path: "/api/v1/agents/rescan", operation: "agents.rescan", scopes: ["owner"], changes: true, mayHold: false, response: "Job" },
  { method: "GET", path: "/api/v1/shields", operation: "shields.list", scopes: ["owner"], changes: false, mayHold: false, response: "ShieldStatus" },
  { method: "GET", path: "/api/v1/shields/{id}", operation: "shields.get", scopes: ["owner"], changes: false, mayHold: false, response: "ShieldStatus" },
  { method: "GET", path: "/api/v1/shields/{id}/events", operation: "shields.events", scopes: ["owner"], changes: false, mayHold: false, response: "ShieldEvent" },
  { method: "GET", path: "/api/v1/shields/{id}/event", operation: "shields.event", scopes: ["owner"], changes: false, mayHold: false, response: "ShieldEvent" },
  { method: "GET", path: "/api/v1/shields/network-shield/ssh", operation: "shields.network.ssh", scopes: ["owner"], changes: false, mayHold: false, response: "SshAccessStatus" },
  { method: "GET", path: "/api/v1/shields/network-shield/freeze", operation: "shields.network.freeze", scopes: ["owner"], changes: false, mayHold: false, response: "FreezeStatus" },
  { method: "GET", path: "/api/v1/shields/network-shield/system", operation: "shields.network.system", scopes: ["owner"], changes: false, mayHold: false, response: "SystemStatus" },
  { method: "GET", path: "/api/v1/shields/network-shield/traffic", operation: "shields.network.traffic", scopes: ["owner"], changes: false, mayHold: false, response: "NetworkTraffic" },
  { method: "POST", path: "/api/v1/shields/network-shield/ssh/settings", operation: "shields.network.ssh_settings", scopes: ["owner"], changes: true, mayHold: true, response: "SshAccessStatus" },
  { method: "POST", path: "/api/v1/shields/network-shield/ssh/keys/approve", operation: "shields.network.approve_key", scopes: ["owner"], changes: true, mayHold: true, response: "SshAccessStatus" },
  { method: "POST", path: "/api/v1/shields/network-shield/ssh/keys/unapprove", operation: "shields.network.unapprove_key", scopes: ["owner"], changes: true, mayHold: false, response: "SshAccessStatus" },
  { method: "POST", path: "/api/v1/shields/network-shield/ssh/keys/remove", operation: "shields.network.remove_key", scopes: ["owner"], changes: true, mayHold: false, response: "SshKeyRemovalRequested" },
  { method: "POST", path: "/api/v1/shields/network-shield/freeze", operation: "shields.network.freeze_machine", scopes: ["owner"], changes: true, mayHold: false, response: "FreezeStatus" },
  { method: "POST", path: "/api/v1/shields/network-shield/freeze/lift", operation: "shields.network.unfreeze", scopes: ["owner"], changes: true, mayHold: true, response: "FreezeStatus" },
  { method: "GET", path: "/api/v1/shields/network-shield/lists", operation: "shields.network.lists", scopes: ["owner"], changes: false, mayHold: false, response: "PublicList" },
  { method: "POST", path: "/api/v1/shields/network-shield/lists/accept-size", operation: "shields.network.accept_list_size", scopes: ["owner"], changes: true, mayHold: true, response: "PublicList" },
  { method: "GET", path: "/api/v1/shields/network-shield/remote", operation: "shields.network.remote", scopes: ["owner"], changes: false, mayHold: false, response: "RemoteAccess" },
  { method: "POST", path: "/api/v1/shields/network-shield/remote/settings", operation: "shields.network.remote_settings", scopes: ["owner"], changes: true, mayHold: true, response: "RemoteLock" },
  { method: "POST", path: "/api/v1/shields/network-shield/remote/unblock", operation: "shields.network.unblock", scopes: ["owner"], changes: true, mayHold: true, response: "RemoteLock" },
  { method: "GET", path: "/api/v1/shields/file-shield/protected", operation: "shields.files.protected", scopes: ["owner"], changes: false, mayHold: false, response: "ProtectedItem" },
  { method: "POST", path: "/api/v1/shields/file-shield/protected", operation: "shields.files.protect", scopes: ["owner"], changes: true, mayHold: false, response: "ProtectedItem" },
  { method: "POST", path: "/api/v1/shields/file-shield/protected/remove", operation: "shields.files.unprotect", scopes: ["owner"], changes: true, mayHold: true, response: "ProtectedItem" },
  { method: "GET", path: "/api/v1/shields/file-shield/refusals", operation: "shields.files.refusals", scopes: ["owner"], changes: false, mayHold: false, response: "FileRefusal" },
  { method: "GET", path: "/api/v1/shields/file-shield/changes", operation: "shields.files.changes", scopes: ["owner"], changes: false, mayHold: false, response: "FileChange" },
  { method: "GET", path: "/api/v1/shields/file-shield/sandbox", operation: "shields.files.sandbox", scopes: ["owner"], changes: false, mayHold: false, response: "SandboxStatus" },
  { method: "POST", path: "/api/v1/shields/file-shield/sandbox/open", operation: "shields.files.open", scopes: ["owner"], changes: true, mayHold: false, response: "SandboxOpened" },
  { method: "GET", path: "/api/v1/threats", operation: "threats.status", scopes: ["owner", "agent", "unidentified"], changes: false, mayHold: false, response: "ThreatStatus" },
  { method: "GET", path: "/api/v1/threats/lookup", operation: "threats.lookup", scopes: ["owner", "agent"], changes: false, mayHold: false, response: "ThreatMatch" },
  { method: "GET", path: "/api/v1/threats/rules/{id}", operation: "threats.rule", scopes: ["owner"], changes: false, mayHold: false, response: "ThreatRule" },
  { method: "POST", path: "/api/v1/threats/sync", operation: "threats.sync", scopes: ["owner"], changes: true, mayHold: false, response: "Job" },
  { method: "GET", path: "/api/v1/jobs/{id}", operation: "jobs.get", scopes: ["owner"], changes: false, mayHold: false, response: "Job" },
  { method: "POST", path: "/api/v1/hooks/event", operation: "hooks.event", scopes: ["owner", "agent", "unidentified"], changes: false, mayHold: false, response: "HookAnswer" },
  { method: "GET", path: "/api/v1/protection", operation: "protection.get", scopes: ["owner"], changes: false, mayHold: false, response: "ProtectionState" },
  { method: "POST", path: "/api/v1/protection", operation: "protection.set", scopes: ["owner"], changes: true, mayHold: true, response: "ProtectionState" },
  { method: "POST", path: "/api/v1/threats/accept-listing", operation: "threats.accept_listing", scopes: ["owner"], changes: true, mayHold: true, response: "ListingAccepted" },
  { method: "GET", path: "/api/v1/settings", operation: "settings.get", scopes: ["owner"], changes: false, mayHold: false, response: "Settings" },
  { method: "GET", path: "/api/v1/shields/{id}/settings", operation: "shields.settings", scopes: ["owner"], changes: false, mayHold: false, response: "ShieldSettingsForm" },
  { method: "POST", path: "/api/v1/shields/{id}/settings", operation: "shields.update_settings", scopes: ["owner"], changes: true, mayHold: true, response: "ShieldSettingsForm" },
  { method: "POST", path: "/api/v1/settings", operation: "settings.update", scopes: ["owner"], changes: true, mayHold: true, response: "Settings" },
  { method: "GET", path: "/api/v1/notifications/feed", operation: "notifications.feed", scopes: ["owner"], changes: false, mayHold: false, response: "NotificationFeed" },
  { method: "POST", path: "/api/v1/notifications/lease", operation: "notifications.lease", scopes: ["owner"], changes: true, mayHold: false, response: "NotificationLease" },
  { method: "POST", path: "/api/v1/notifications/delivered", operation: "notifications.delivered", scopes: ["owner"], changes: true, mayHold: false, response: "DeliveredCursor" },
  { method: "GET", path: "/api/v1/notifications/notifier", operation: "notifications.notifier", scopes: ["owner"], changes: false, mayHold: false, response: "NotifierState" },
  { method: "POST", path: "/api/v1/notifications/test", operation: "notifications.test", scopes: ["owner"], changes: true, mayHold: false, response: "NotificationTest" },
  { method: "POST", path: "/api/v1/notifications/allow", operation: "notifications.allow", scopes: ["owner"], changes: true, mayHold: false, response: "NotifierState" },
];

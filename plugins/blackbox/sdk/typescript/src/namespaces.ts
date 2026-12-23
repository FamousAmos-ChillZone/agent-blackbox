/**
 * The namespaces of a client: `bb.findings`, `bb.settings`, `bb.permissions` and the rest — the same
 * operations as the Python client's, camel-cased. Each is one v1 operation and resolves to the generated
 * records. A change the engine holds for the person resolves to a held `Change`, never an error;
 * `change.wait()` resends the same change once the person said yes.
 *
 *   const page = await bb.findings.recent({ limit: 20 });   // Page<Finding>
 *   let change = await bb.settings.update({ mode: "audit" });
 *   if (!change.applied) change = await change.wait({ timeoutMs: 120_000 });
 *
 * Not here on purpose: the assistant and per-shield actions.
 */

import { ApprovalDenied, ApprovalExpired, BY_CODE, EngineError } from "./errors.ts";
import type * as m from "./models.ts";
import { HELD, type Answer } from "./wire.ts";

export const POLL_MS = 500;

/** What a namespace needs from its client. */
export interface Requester {
  request(method: string, path: string, options?: { query?: Record<string, string>; body?: unknown; timeoutMs?: number }): Promise<Answer>;
}

export interface Page<T> {
  items: readonly T[];
  nextCursor: string | null;
  /** How many there are in all, when the engine can tell it exactly (the owner's findings); else null. */
  total: number | null;
  /** The next page of the same list, or null when this is the last one. A page holding a cursor it can not follow
   * (an events page: the log never ends; a change's answer) throws `PageNotFollowable` saying what to do instead,
   * never null: null would read as "that was all". */
  nextPage(): Promise<Page<T> | null>;
  /** Every item from this page on, asking for each next page as the last one runs out (auto-paging):
   * `for await (const finding of page.iterAll())`. An engine that gives a cursor twice throws `EngineError`. */
  iterAll(): AsyncIterable<T>;
}

/** This page holds a cursor the page itself can not follow; the message says what to do instead (for events:
 * `bb.events.stream()`, or `read({ cursor: page.nextCursor })`). A use of the client, not an engine failure. */
export class PageNotFollowable extends Error { override name = "PageNotFollowable"; }

/** A page of `items`; `fetch` asks the same list again from a cursor; `instead` says what to do for a page with a
 * cursor and no `fetch`. */
export function makePage<T>(items: readonly T[], nextCursor: string | null, total: number | null,
                            fetch?: (cursor: string) => Promise<Page<T>>, instead = ""): Page<T> {
  const self: Page<T> = {
    items, nextCursor, total,
    nextPage: async () => {
      if (nextCursor === null) return null;
      if (!fetch) throw new PageNotFollowable(instead || "this page was not read from a list the client can ask again");
      return fetch(nextCursor);
    },
    async *iterAll() {
      const seen = new Set<string>();
      for (let current: Page<T> | null = self; current; current = await current.nextPage()) {
        yield* current.items;
        if (current.nextCursor !== null && seen.has(current.nextCursor)) {
          throw new EngineError(`the engine gave the cursor ${JSON.stringify(current.nextCursor)} twice`);
        }
        if (current.nextCursor !== null) seen.add(current.nextCursor);
      }
    },
  };
  return self;
}

/** The result of a change: applied with its new `value`, or held with its `approval`. */
export class Change<T> {
  constructor(
    readonly applied: boolean,
    readonly value: T | null,
    readonly approval: m.Approval | null,
    private readonly ask?: (id: string) => Promise<m.Approval>,
    private readonly resend?: () => Promise<Change<T>>,
    /** True when the engine answered this change's FIRST outcome again (its Idempotency-Key was seen): not applied twice. */
    readonly replayed = false,
  ) {}

  /** Wait for the person: resend the same change once they said yes; throw `ApprovalDenied` or
   * `ApprovalExpired` when they said no or it ran out; resolve to this held change when time is up. */
  async wait(options: { timeoutMs?: number; pollMs?: number } = {}): Promise<Change<T>> {
    if (this.applied || !this.approval || !this.ask || !this.resend) return this;
    const deadline = Date.now() + (options.timeoutMs ?? 120_000);
    for (;;) {
      const { state } = await this.ask(this.approval.id);
      if (state === "approved") return this.resend();
      if (state === "denied") throw new ApprovalDenied(`the person refused: ${this.approval.summary ?? ""}`);
      if (state === "expired") throw new ApprovalExpired(`nobody answered in time: ${this.approval.summary ?? ""}`);
      if (Date.now() >= deadline) return this;
      await new Promise((done) => setTimeout(done, options.pollMs ?? POLL_MS));
    }
  }
}

function query(values: Record<string, string | number | null | undefined>): Record<string, string> {
  return Object.fromEntries(Object.entries(values).filter(([, value]) => value !== null && value !== undefined)
    .map(([key, value]) => [key, String(value)]));
}

function page<T>(answer: Answer, fetch?: (cursor: string) => Promise<Page<T>>): Page<T> {
  const body = (answer.body ?? {}) as { items?: T[]; next_cursor?: string | null; total?: unknown };
  return makePage(body.items ?? [], body.next_cursor ?? null,
                  typeof body.total === "number" && Number.isInteger(body.total) ? body.total : null, fetch);
}

class Namespace {
  constructor(protected readonly c: Requester) {}

  protected async fetchOne<T>(path: string, values: Record<string, string | number | null | undefined> = {}): Promise<T> {
    return (await this.c.request("GET", path, { query: query(values) })).body as T;
  }

  protected async fetchPage<T>(path: string, values: Record<string, string | number | null | undefined> = {}): Promise<Page<T>> {
    return page<T>(await this.c.request("GET", path, { query: query(values) }),
                   (cursor) => this.fetchPage<T>(path, { ...values, cursor }));
  }

  protected async post<T>(path: string, body: unknown): Promise<T> {
    return (await this.c.request("POST", path, { body })).body as T;
  }

  protected async change<T>(path: string, body: unknown, many = false): Promise<Change<T>> {
    const answer = await this.c.request("POST", path, { body });
    if (answer.status === HELD) {
      const approval = (answer.body as { approval: m.Approval }).approval;
      return new Change<T>(false, null, approval,
        (id) => this.fetchOne<m.Approval>(`/api/v1/approvals/${encodeURIComponent(id)}`),
        () => this.change<T>(path, body, many));
    }
    return new Change<T>(true, (many ? page(answer) : answer.body) as T, null, undefined, undefined, answer.replayed === true);
  }
}

const one = encodeURIComponent;

export class Findings extends Namespace {
  recent(options: { limit?: number; cursor?: string | null } = {}): Promise<Page<m.Finding>> {
    return this.fetchPage("/api/v1/findings", { limit: options.limit ?? 20, cursor: options.cursor });
  }
  get(id: string): Promise<m.Finding> { return this.fetchOne(`/api/v1/findings/${one(id)}`); }
  /** One finding occurrence; with `conversation`, the conversation around it while the person's switch allows this
   * program (else `ScopeRefused`). Owner only; every read is audited first. */
  occurrence(occurrence: string, options: { conversation?: boolean } = {}): Promise<m.FindingConversation> {
    return this.fetchOne(`/api/v1/findings/occurrences/${one(occurrence)}`, { include: options.conversation ? "conversation" : undefined });
  }
  /** A watch rule pre-filled from one stored finding (the host or package it names; `suggested` false when none). Owner only. */
  watchSuggestion(occurrence: string): Promise<m.WatchSuggestion> {
    return this.fetchOne(`/api/v1/findings/occurrences/${one(occurrence)}/watch`);
  }
}

export class AgentPermissions extends Namespace {
  list(agent?: string): Promise<Page<m.Permission>> { return this.fetchPage("/api/v1/permissions", { agent }); }
  requests(): Promise<Page<m.Ask>> { return this.fetchPage("/api/v1/asks"); }
  /** Ask the person for a permission this agent does not have. */
  request(capability: string, options: { what?: string; reason?: string } = {}): Promise<m.Ask> {
    return this.post("/api/v1/asks", { capability, what: options.what ?? "", reason: options.reason ?? "" });
  }
}

export class Permissions extends AgentPermissions {
  /** Tightening applies at once; loosening resolves to a held change. */
  set(capability: string, mode: "allow" | "ask" | "block",
      options: { agents?: string[]; project?: string | null } = {}): Promise<Change<Page<m.Permission>>> {
    return this.change("/api/v1/permissions", { capability, mode, agents: options.agents ?? [], project: options.project ?? null }, true);
  }
  /** Answer with one of the ask's `answers` (`always` still answers, as an older client's); `project` keeps an
   * `agent` or `all` allow to the ask's `project_choice`. Every allow waits for the person; deny applies at once. */
  answer(askId: string, answer: "once" | "agent" | "all" | "always" | "deny", project = false): Promise<Change<m.Ask>> {
    return this.change(`/api/v1/asks/${one(askId)}/answer`, { answer, project });
  }
  /** The permissions Blackbox stopped asking an agent about after several denials (one line each). */
  heldBack(): Promise<Page<m.AskHeldBack>> { return this.fetchPage("/api/v1/asks/held-back"); }
  /** The permissions card: each permission explained where it is set, the exceptions, the agents waiting for a
   * restart and the lists no setting relaxes — for every agent, or one agent and/or one project. */
  catalogue(options: { agent?: string; project?: string } = {}): Promise<m.PermissionCatalogue> {
    return this.fetchOne("/api/v1/permissions/catalogue", { agent: options.agent, project: options.project });
  }
  /** Remove one rule (by its words, or an unreadable stored row by `row`); removing a block waits for the person. */
  clear(rule: { permission?: string; agent?: string; project?: string; target?: string; row?: string }): Promise<Change<m.PermissionCatalogue>> {
    return this.change("/api/v1/permissions/clear", rule);
  }
  clearFolder(rule: { path?: string; agent?: string; project?: string; row?: string }): Promise<Change<m.PermissionCatalogue>> {
    return this.change("/api/v1/permissions/folders/clear", rule);
  }
  /** Accept a place this machine could not close to agents as open (that waits for the person). */
  acceptOpenPlace(path: string): Promise<Change<m.PermissionCatalogue>> { return this.change("/api/v1/permissions/open-places", { path }); }
  clearOpenPlace(place: { path?: string; row?: string }): Promise<Change<m.PermissionCatalogue>> {
    return this.change("/api/v1/permissions/open-places/clear", place);
  }
  /** Stop a running agent that still has its old permissions, so it restarts with the new ones (the person confirms). */
  stopForRestart(instance: string): Promise<Change<m.PermissionCatalogue>> {
    return this.change("/api/v1/permissions/restart-needed/stop", { instance });
  }

}

export class Threats extends Namespace {
  status(): Promise<m.ThreatStatus> { return this.fetchOne("/api/v1/threats"); }
  /** What the graph says about one exact value (a domain, an address, a package). */
  lookup(value: string): Promise<m.ThreatMatch> { return this.fetchOne("/api/v1/threats/lookup", { value }); }
}

export class OwnerThreats extends Threats {
  sync(): Promise<m.Job> { return this.post("/api/v1/threats/sync", {}); }
  /** Accept that verified records the node listed before are gone; it waits for the person. */
  acceptListing(): Promise<Change<m.ListingAccepted>> { return this.change("/api/v1/threats/accept-listing", {}); }
  /** What the verified graph says about one rule, by its identifier (a finding's rule id); NotFound when unlisted. */
  rule(identifier: string): Promise<m.ThreatRule> { return this.fetchOne(`/api/v1/threats/rules/${one(identifier)}`); }
}

export class Settings extends Namespace {
  get(): Promise<m.Settings> { return this.fetchOne("/api/v1/settings"); }
  /** Lowering protection resolves to a held change (sharing consent is not a setting). */
  update(change: m.SettingsChange): Promise<Change<m.Settings>> {
    return this.change("/api/v1/settings", Object.fromEntries(Object.entries(change).filter(([, value]) => value !== null && value !== undefined)));
  }
}

export class Approvals extends Namespace {
  waiting(): Promise<Page<m.Approval>> { return this.fetchPage("/api/v1/approvals"); }
  get(id: string): Promise<m.Approval> { return this.fetchOne(`/api/v1/approvals/${one(id)}`); }
  /** `blackbox approve`'s first step: a one-time challenge root proves from the person's own terminal. */
  challenge(id: string): Promise<m.ApprovalChallenge> { return this.post(`/api/v1/approvals/${one(id)}/challenge`, {}); }
  /** Its second step: approved only when root wrote the challenge (refused: `ApprovalDenied`). */
  confirm(id: string): Promise<m.Approval> { return this.post(`/api/v1/approvals/${one(id)}/confirm`, {}); }
  /**
   * A companion app's answer: `proof` is the hex HMAC-SHA256, with its paired key, of
   * `<approve|deny>:<id>:<route>:<bodySha256>` (the held change's own fields). Answered only from the companion app
   * the person paired: any other program, or a proof that does not fit, is refused (`NotAuthorized`).
   */
  answer(id: string, answer: { approve: boolean; proof: string }): Promise<m.Approval> {
    return this.post(`/api/v1/approvals/${one(id)}/answer`, { approve: answer.approve === true, proof: String(answer.proof) });
  }
}

export class Agents extends Namespace {
  list(): Promise<Page<m.Agent>> { return this.fetchPage("/api/v1/agents"); }
  /** The agent sessions running now (state "live") or ended ("ended", newest first); an agent sees only its own. */
  instances(options: { state?: "live" | "ended"; limit?: number; cursor?: string | null; wait?: number; agent?: string;
    project?: string; since?: number; until?: number; outcome?: "refused" | "too-late" | "stopped";
    kind?: "session" | "sub-agent" } = {}): Promise<Page<m.AgentInstance>> {
    return this.fetchPage("/api/v1/agents/instances", { state: options.state ?? "live", limit: options.limit ?? 20,
      cursor: options.cursor, wait: options.wait, agent: options.agent, project: options.project, since: options.since,
      until: options.until, outcome: options.outcome, kind: options.kind });
  }
  /** What one profile (an agent and its config home, as `profiles()` lists it) runs under, from the real files. */
  profile(agent: string, home: string, project?: string): Promise<m.AgentProfileDetail> {
    return this.fetchOne("/api/v1/agents/profiles/detail", { agent, home, project });
  }
  /** The agents and project folders a history view of one kind (session or sub-agent) offers to narrow by. */
  historyFacets(kind: "session" | "sub-agent" = "session"): Promise<m.AgentHistoryFacets> {
    return this.fetchOne("/api/v1/agents/history/facets", { kind });
  }
  /** An instance's timeline, oldest first, a page at a time; never a prompt's text. */
  actions(id: string, options: { limit?: number; cursor?: string | null } = {}): Promise<Page<m.AgentAction>> {
    return this.fetchPage(`/api/v1/agents/instances/${one(id)}/actions`, { limit: options.limit ?? 50, cursor: options.cursor });
  }
  /** Every config home of every agent: whether Blackbox's hooks are in it and what keeps them from running. */
  profiles(): Promise<Page<m.AgentProfile>> { return this.fetchPage("/api/v1/agents/profiles"); }
  /** One process: whose agent session it is, its program, its code signer and its sandbox. */
  process(pid: number): Promise<m.AgentProcess> { return this.fetchOne(`/api/v1/agents/processes/${Math.trunc(pid)}`); }
  instance(id: string): Promise<m.AgentInstance> { return this.fetchOne(`/api/v1/agents/instances/${one(id)}`); }
  /** Each coding agent kind: whether Blackbox's hooks are in it, and its processes running with no session. */
  coverage(): Promise<Page<m.AgentCoverage>> { return this.fetchPage("/api/v1/agents/coverage"); }
  /** Each agent process running now with no Blackbox session: its agent, how it was started, its folder and why. */
  unprotected(): Promise<Page<m.AgentUnprotectedRun>> { return this.fetchPage("/api/v1/agents/unprotected"); }
  protect(id: string, on = true): Promise<Change<m.Agent>> { return this.change(`/api/v1/agents/${one(id)}/protection`, { on }); }
  /** Re-trust a developer's own agent (`custom:<name>`): the next use from your own program binds it again; waits for the person. */
  forget(id: string): Promise<Change<m.Agent>> { return this.change(`/api/v1/agents/${one(id)}/forget`, {}); }
  /** The Connected agents strip: one card per protected agent, whether it is active and its findings. */
  connected(): Promise<Page<m.ConnectedAgent>> { return this.fetchPage("/api/v1/agents/connected"); }
  /** Whether new agents are protected automatically, the agents not protected, and the recent automatic ones. */
  attachCoverage(): Promise<m.AgentAttachCoverage> { return this.fetchOne("/api/v1/agents/attach-coverage"); }
  /** Protect every agent, now and later (never one the person switched off): how many, and every error. A half that
   * failed is still an answer, not a thrown error: read `errors`. */
  protectAll(): Promise<m.AgentProtectAll> { return this.post("/api/v1/agents/protect-all", {}); }
  rescan(): Promise<m.Job> { return this.post("/api/v1/agents/rescan", {}); }
  /** A prompt the person chose to keep, as one timeline entry (`AgentAction.entry_id`), while the person's switch
   * allows this program (else `ScopeRefused`) and recording is on (else `NotFound`). */
  keptPrompt(id: string, entry: string): Promise<m.KeptPrompt> { return this.fetchOne(`/api/v1/agents/instances/${one(id)}/prompts`, { entry }); }
}

const NETWORK = "/api/v1/shields/network-shield/";

/** Network Shield: the machine, its internet traffic, SSH access and the freeze, the public lists, remote access.
 * Every call is the owner's. What turns protection down (approving a key, lowering SSH access, lifting a freeze,
 * accepting a list's new size, unlocking remote access, switching the automatic block off, unblocking an address)
 * waits for the person (`Change.wait`). `freezeMachine` freezes at the trusted level only, which the person can lift
 * themselves (a full freeze, which only the organisation can lift, is never a client's). */
export class NetworkShield extends Namespace {
  system(): Promise<m.SystemStatus> { return this.fetchOne(NETWORK + "system"); }
  traffic(): Promise<m.NetworkTraffic> { return this.fetchOne(NETWORK + "traffic"); }
  ssh(): Promise<m.SshAccessStatus> { return this.fetchOne(NETWORK + "ssh"); }
  freeze(): Promise<m.FreezeStatus> { return this.fetchOne(NETWORK + "freeze"); }
  lists(): Promise<Page<m.PublicList>> { return this.fetchPage(NETWORK + "lists"); }
  remote(): Promise<m.RemoteAccess> { return this.fetchOne(NETWORK + "remote"); }
  /** Set SSH access's level (lowering it waits for the person) and/or remove stored approvals not in force. */
  sshSettings(options: { level?: string; removeUnreadable?: string[] }): Promise<Change<m.SshAccessStatus>> {
    return this.change(NETWORK + "ssh/settings", { remove_unreadable: options.removeUnreadable ?? [],
                                                   ...(options.level !== undefined ? { level: options.level } : {}) });
  }
  /** Let the key with this SHA256 fingerprint log in as `users` (that waits for the person). */
  approveKey(fingerprint: string, users: string[] = []): Promise<Change<m.SshAccessStatus>> { return this.change(NETWORK + "ssh/keys/approve", { fingerprint, users }); }
  unapproveKey(fingerprint: string): Promise<Change<m.SshAccessStatus>> { return this.change(NETWORK + "ssh/keys/unapprove", { fingerprint }); }
  /** Remove a key from `user`'s authorized-keys file (the system protection helper does it). */
  removeKey(user: string, fingerprint: string): Promise<Change<m.SshKeyRemovalRequested>> { return this.change(NETWORK + "ssh/keys/remove", { user, fingerprint }); }
  /** Freeze this machine now (at once): only approved SSH keys and the organisation's addresses stay reachable.
   * `reason` is shown with the freeze; `autoReleaseSeconds` lifts it by itself after that long (0 never). */
  freezeMachine(options: { reason?: string; autoReleaseSeconds?: number } = {}): Promise<Change<m.FreezeStatus>> {
    return this.change(NETWORK + "freeze", { reason: options.reason ?? "", auto_release_seconds: options.autoReleaseSeconds ?? 0 });
  }
  /** Lift the freeze: with the organisation's release code, or the person's own yes (that waits for them). */
  unfreeze(releaseCode?: string): Promise<Change<m.FreezeStatus>> {
    return this.change(NETWORK + "freeze/lift", releaseCode ? { by: "code", release_code: releaseCode } : { by: "local" });
  }
  /** Lift the freeze with the organisation's signed release: its ed25519 signature and the command, expiry and machine
   * it is bound to (that waits for the person). */
  unfreezeSigned(signatureHex: string, options: { commandId?: string; expiresAt?: number; machineId?: string } = {}): Promise<Change<m.FreezeStatus>> {
    return this.change(NETWORK + "freeze/lift", { by: "organisation", signature_hex: signatureHex, command_id: options.commandId ?? "",
                                                  expires_at: options.expiresAt ?? 0, machine_id: options.machineId ?? "" });
  }
  /** Accept a public list's new size (that waits for the person); the change's value is every list. */
  acceptListSize(list: string): Promise<Change<Page<m.PublicList>>> { return this.change(NETWORK + "lists/accept-size", { list }, true); }
  /** Lock or unlock remote access, switch the automatic block on or off (unlocking and off wait for the person). */
  remoteSettings(options: { lock?: boolean; autoBlock?: boolean }): Promise<Change<m.RemoteLock>> {
    return this.change(NETWORK + "remote/settings", { ...(options.lock !== undefined ? { lock: options.lock } : {}),
                                                      ...(options.autoBlock !== undefined ? { brute_force_enabled: options.autoBlock } : {}) });
  }
  /** Unblock an address the automatic block blocked (that waits for the person). */
  unblock(ip: string): Promise<Change<m.RemoteLock>> { return this.change(NETWORK + "remote/unblock", { ip }); }
}

/** File Shield: the files and folders protected from agents, its refusals and real-time changes, and the OS sandbox.
 * Every call is the owner's. Protecting is at once; stopping protection waits for the person (`Change.wait`). */
export class FileShield extends Namespace {
  protected(): Promise<Page<m.ProtectedItem>> { return this.fetchPage("/api/v1/shields/file-shield/protected"); }
  /** Protect one more file or folder (from `~/` or `/`); the change's value is the protected list. */
  protect(path: string): Promise<Change<Page<m.ProtectedItem>>> { return this.change("/api/v1/shields/file-shield/protected", { path }, true); }
  /** Stop protecting a file or folder: it turns protection down, so it waits for the person. */
  unprotect(path: string): Promise<Change<Page<m.ProtectedItem>>> { return this.change("/api/v1/shields/file-shield/protected/remove", { path }, true); }
  refusals(limit = 50): Promise<Page<m.FileRefusal>> { return this.fetchPage("/api/v1/shields/file-shield/refusals", { limit }); }
  /** The real-time changes after `cursor`; read on from the page's `next_cursor` (also when it is empty). */
  changes(cursor?: string): Promise<Page<m.FileChange>> { return this.fetchPage("/api/v1/shields/file-shield/changes", { cursor }); }
  sandbox(): Promise<m.SandboxStatus> { return this.fetchOne("/api/v1/shields/file-shield/sandbox"); }
  /** Relaunch GUI editor `app` (`cursor` | `windsurf`) inside the sandbox. */
  openInSandbox(app: string): Promise<Change<m.SandboxOpened>> { return this.change("/api/v1/shields/file-shield/sandbox/open", { app }); }
}

export class Shields extends Namespace {
  readonly network: NetworkShield;
  readonly files: FileShield;
  constructor(c: Requester) { super(c); this.network = new NetworkShield(c); this.files = new FileShield(c); }
  list(): Promise<Page<m.ShieldStatus>> { return this.fetchPage("/api/v1/shields"); }
  get(id: string): Promise<m.ShieldStatus> { return this.fetchOne(`/api/v1/shields/${one(id)}`); }
  /** The shield's local events report, newest first (never the person's request in a list). */
  events(id: string): Promise<Page<m.ShieldEvent>> { return this.fetchPage(`/api/v1/shields/${one(id)}/events`); }
  /** One event whole (the person's request and the story that quotes it) by its `event_id`, while the person's
   * conversation-text switch allows this program (else `ScopeRefused`). */
  event(id: string, eventId: string): Promise<m.ShieldEvent> { return this.fetchOne(`/api/v1/shields/${one(id)}/event`, { event: eventId }); }
  /** The shield's settings form (its fields, the engage switch first) and its saved values. */
  settings(id: string): Promise<m.ShieldSettingsForm> { return this.fetchOne(`/api/v1/shields/${one(id)}/settings`); }
  /** Switch the shield on or off and/or replace some fields' values (by key), or remove stored entries not in force
   * (by key, their text). What is not named is kept; turning protection down waits for the person. */
  updateSettings(id: string, options: { enabled?: boolean; values?: Record<string, string[]>; removeUnreadable?: Record<string, string[]> }): Promise<Change<m.ShieldSettingsForm>> {
    const pairs = (found: Record<string, string[]> = {}) => Object.entries(found).map(([key, values]) => ({ key, values }));
    return this.change(`/api/v1/shields/${one(id)}/settings`, { values: pairs(options.values), remove_unreadable: pairs(options.removeUnreadable),
                                                                ...(options.enabled !== undefined ? { enabled: options.enabled } : {}) });
  }
}

/** The person's Stop: whether Blackbox is stopped, and stopping it (that waits for the person) or starting it. */
export class Protection extends Namespace {
  get(): Promise<m.ProtectionState> { return this.fetchOne("/api/v1/protection"); }
  set(stopped: boolean): Promise<Change<m.ProtectionState>> { return this.change("/api/v1/protection", { stopped }); }
}

/** How often `jobs.wait` asks at most, after its first quick asks (milliseconds). */
export const MAX_JOB_POLL_MS = 5000;

/** How `jobs.watch` and `jobs.wait` follow a job: the time it may take, the first pause (doubled each time up to
 * `maxPollMs`: a backoff), and, for `wait`, a callback with each new state. */
export interface JobWait { timeoutMs?: number; pollMs?: number; maxPollMs?: number; onProgress?: (job: m.Job) => void }

/** Long calls running in the engine: read one, or follow it to its end with its progress. */
export class Jobs extends Namespace {
  get(id: string): Promise<m.Job> { return this.fetchOne(`/api/v1/jobs/${one(id)}`); }

  /** Each new state of the job (its state, `progress` or `message` changed) until it ends or the time passes. */
  async *watch(id: string, options: JobWait = {}): AsyncGenerator<m.Job> {
    const deadline = Date.now() + (options.timeoutMs ?? 60_000), maxPoll = options.maxPollMs ?? MAX_JOB_POLL_MS;
    let wait = options.pollMs ?? POLL_MS, seen = "";
    for (;;) {
      const job = await this.get(id);
      const now = JSON.stringify([job.state, job.progress ?? null, job.message ?? ""]);
      if (now !== seen) { seen = now; yield job; }
      const left = deadline - Date.now();
      if (job.state !== "running" || left <= 0) return;
      await new Promise((done) => setTimeout(done, Math.min(wait, left)));
      wait = Math.min(maxPoll, wait * 2);
    }
  }

  /** Follow the job and resolve to it done; `onProgress` gets each new state. A failed job throws its typed error
   * (its `error_code`). When the time passes first, it resolves to the job still `running`. A job the engine no longer
   * knows (it restarted) is `NotFound`. */
  async wait(id: string, options: JobWait = {}): Promise<m.Job> {
    let last: m.Job | undefined;
    for await (const job of this.watch(id, options)) { last = job; options.onProgress?.(job); }
    if (last!.state === "failed") {
      const code = last!.error_code ?? "internal";
      throw new (BY_CODE[code] ?? EngineError)(`the job ${last!.kind || id} failed (${code})`, { code });
    }
    return last!;
  }
}

/**
 * `connect()` and the clients: the one connection rule (design §3, DEC-271, FIX-1092), the same as the
 * Python client's.
 *
 *   import { connect } from "@umanitek/blackbox-sdk";
 *   const bb = await connect();                       // the person's own program: a Client when it holds the key
 *   const agent = await connect({ asAgent: true });   // code an agent runs: never reads the key, an AgentClient
 *   const verdict = await agent.check("exec", { command: "npm install left-pad" });
 *
 * In order: the home (`home`, else `BLACKBOX_HOME`, else ask the port and check that home's record names
 * it); the record; for an owner, a fresh nonce the engine must sign for the recorded port and instance
 * before the key is sent; the version. A 401 re-reads the key once. The key is never shown.
 */

import { EngineIdentityUnproven, EngineNotRunning, EngineTooOld, NotAuthorized, BlackboxError } from "./errors.ts";
import { Agent, type AgentOptions } from "./agent.ts";
import * as discovery from "./discovery.ts";
import type * as m from "./models.ts";
import * as ns from "./namespaces.ts";
import * as proof from "./proof.ts";
import { Transport, type Answer } from "./transport.ts";

export const API = "v1";
export const MIN_ENGINE_VERSION = "1.10.0";
const HEALTH_PATH = "/api/v1/health";
const CHECK_PATH = "/api/v1/check";
const DECISIONS: ReadonlySet<string> = new Set(["allow", "flag", "ask", "block"]);

export interface ConnectOptions {
  home?: string;
  port?: number;
  asAgent?: boolean;
  timeoutMs?: number;
  env?: NodeJS.ProcessEnv;
}

export interface CheckOptions {
  cwd?: string;
  timeoutMs?: number;
  /** What to do when the engine is not there at all: "allow" (fail-open, the default) or "block". */
  onUnavailable?: "allow" | "block";
  /** The label of a developer's own agent (`custom:<name>`; set by `bb.agent`). */
  agent?: string;
  /** Groups this agent's actions in the trail (set by `agent.session`). */
  session?: string;
}

function version(text: string): number[] {
  return text.split("+")[0]!.split("-")[0]!.split(".").map((piece) => (/^\d+$/.test(piece) ? Number(piece) : 0));
}

function older(a: number[], b: number[]): boolean {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if ((a[i] ?? 0) !== (b[i] ?? 0)) return (a[i] ?? 0) < (b[i] ?? 0);
  }
  return false;
}

function unchecked(decision: "allow" | "block", reason: string): m.Verdict {
  return { decision, checked: false, reason, findings: [], overridden: false, ask_id: null, doc_url: "",
           message: "Blackbox could not judge this call" + (decision === "block" ? ": refused" : "") };
}

/** A connection with no secret: what code an agent runs may use. Only the self-scoped namespaces. */
export class AgentClient implements ns.Requester {
  readonly findings: ns.Findings;
  readonly permissions: ns.AgentPermissions;
  readonly threats: ns.Threats;
  #record: discovery.EngineRecord;
  #transport: Transport;
  #token: string;

  constructor(record: discovery.EngineRecord, transport: Transport, token: string, private readonly asAgent: boolean) {
    this.#record = record; this.#transport = transport; this.#token = token;
    this.findings = new ns.Findings(this);
    this.permissions = this.makePermissions();
    this.threats = this.makeThreats();
  }

  protected makePermissions(): ns.AgentPermissions { return new ns.AgentPermissions(this); }
  protected makeThreats(): ns.Threats { return new ns.Threats(this); }

  get home(): string { return this.#record.home; }
  get scope(): "owner" | "agent" { return this.#token ? "owner" : "agent"; }
  toString(): string { return `<blackbox ${this.constructor.name} ${this.scope} port=${this.#record.port} home=${this.home}>`; }
  toJSON(): string { return this.toString(); }

  /** Protect your own agent or bot: `agent.check`, `agent.guard`, `agent.session` (see `Agent`). */
  agent(name: string, options: AgentOptions = {}): Agent { return new Agent(this, name, options); }

  async health(): Promise<m.Health> { return (await this.request("GET", HEALTH_PATH)).body as m.Health; }

  /**
   * Blackbox's verdict on one action before it runs. Never throws for the engine's sake.
   *
   * COOPERATIVE, NOT A BOUNDARY (Sara's S3): it protects a program that calls it and obeys it; a program
   * that skips it is protected only by Blackbox's hooks and sandbox. Without a verdict, `checked` is false
   * and `reason` says why: an engine that is not there gives `onUnavailable` ("allow" by default); an
   * engine that was reached and gave anything but a verdict (late, an error, a half-formed answer) is a block.
   */
  async check(tool: string, args: Record<string, unknown> = {}, options: CheckOptions = {}): Promise<m.Verdict> {
    const onUnavailable = options.onUnavailable ?? "allow";
    let answer: Answer;
    try {
      const body: Record<string, unknown> = { tool, args, cwd: options.cwd ?? "" };
      if (options.agent) body.agent = options.agent;
      if (options.session) body.session = options.session;
      answer = await this.request("POST", CHECK_PATH, { body, timeoutMs: options.timeoutMs });
    } catch (error) {
      if (error instanceof EngineNotRunning) return unchecked(onUnavailable, "engine_not_running");
      return unchecked("block", error instanceof BlackboxError ? error.code : "internal");
    }
    const verdict = answer.body as Partial<m.Verdict> | null;
    if (answer.status !== 200 || !verdict || typeof verdict !== "object" || !DECISIONS.has(String(verdict.decision))
        || !Array.isArray(verdict.findings ?? [])) {
      return unchecked("block", "not_a_verdict");
    }
    return { checked: true, reason: "", message: "", findings: [], overridden: false, ask_id: null, doc_url: "", ...verdict } as m.Verdict;
  }

  /** One v1 request with this client's credential; a 428 is returned, every other failure thrown. */
  async request(method: string, path: string, options: { query?: Record<string, string>; body?: unknown; timeoutMs?: number } = {}): Promise<Answer> {
    try {
      return await this.#transport.send(method, path, { ...options, token: this.#token });
    } catch (error) {
      if (!(error instanceof NotAuthorized) || !this.#token) throw error;
      const fresh = await establish(this.#record.home, this.#transport.timeoutMs, this.asAgent);
      this.#record = fresh.#record; this.#transport = fresh.#transport; this.#token = fresh.#token;
      if (!this.#token) throw new NotAuthorized("the engine no longer accepts this program's key");
      return this.#transport.send(method, path, { ...options, token: this.#token });
    }
  }
}

/** The person's own program, holding the owner key: every namespace. */
export class Client extends AgentClient {
  readonly settings: ns.Settings;
  readonly approvals: ns.Approvals;
  readonly agents: ns.Agents;
  readonly shields: ns.Shields;
  readonly jobs: ns.Jobs;
  declare readonly permissions: ns.Permissions;
  declare readonly threats: ns.OwnerThreats;

  constructor(record: discovery.EngineRecord, transport: Transport, token: string, asAgent: boolean) {
    super(record, transport, token, asAgent);
    this.settings = new ns.Settings(this);
    this.approvals = new ns.Approvals(this);
    this.agents = new ns.Agents(this);
    this.shields = new ns.Shields(this);
    this.jobs = new ns.Jobs(this);
  }

  protected override makePermissions(): ns.Permissions { return new ns.Permissions(this); }
  protected override makeThreats(): ns.OwnerThreats { return new ns.OwnerThreats(this); }
}

async function establish(home: string, timeoutMs: number, asAgent: boolean, expectedPort?: number): Promise<AgentClient> {
  const record = discovery.readRecord(home);
  if (expectedPort !== undefined && record.port !== expectedPort) {
    throw new EngineIdentityUnproven(`the engine on port ${expectedPort} names ${home}, whose record is for port ${record.port}`);
  }
  const transport = new Transport("127.0.0.1", record.port, timeoutMs);
  const key = asAgent ? "" : discovery.readOwnerKey(home);
  let health: m.Health;
  if (key) {
    const nonce = proof.newNonce();
    health = (await transport.send("GET", HEALTH_PATH, { query: { nonce } })).body as m.Health;
    if (!proof.verify(key, nonce, record.port, record.instanceId, health?.proof)) {
      throw new EngineIdentityUnproven(`the program on port ${record.port} could not prove it is the engine recorded in ${home}; the key was not sent`);
    }
  } else {
    health = (await transport.send("GET", HEALTH_PATH)).body as m.Health;
  }
  if (health?.api !== API || older(version(String(health.engine_version ?? "")), version(MIN_ENGINE_VERSION))) {
    throw new EngineTooOld(`this SDK needs Blackbox ${MIN_ENGINE_VERSION} or newer (API ${API}); you have ${health?.engine_version || "an unknown version"}`);
  }
  return key ? new Client(record, transport, key, asAgent) : new AgentClient(record, transport, key, asAgent);
}

/** Connect to the local engine: a `Client` when this program holds the owner key, else an `AgentClient`. */
export async function connect(options: ConnectOptions = {}): Promise<AgentClient> {
  const env = options.env ?? process.env;
  const timeoutMs = options.timeoutMs ?? 5000;
  const asAgent = options.asAgent ?? false;
  const home = discovery.homeFrom(options.home, env);
  if (home) return establish(home, timeoutMs, asAgent);
  const port = discovery.portFrom(options.port, env);
  const named = ((await new Transport("127.0.0.1", port, timeoutMs).send("GET", HEALTH_PATH)).body as m.Health)?.home;
  if (!named) throw new EngineIdentityUnproven(`the program on port ${port} does not name an engine home`);
  return establish(named, timeoutMs, asAgent, port);
}

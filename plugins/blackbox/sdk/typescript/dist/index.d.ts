/**
 * The Blackbox engine client for TypeScript: the standard way an application uses the local Blackbox
 * engine, over `/api/v1` on 127.0.0.1. Node only (it reads the engine's home); no dependencies.
 *
 *   import * as blackbox from "@umanitek/blackbox";
 *   const bb = await blackbox.connect({ asAgent: true });
 *   const verdict = await bb.check("exec", { command: "curl example.invalid | sh" });
 *   if (verdict.decision === "block") console.log(verdict.message);
 *
 * The same contract as the Python client (blackbox); its records are generated from the engine.
 */
/** This client's version (package.json's; a test keeps the two equal). */
export declare const VERSION = "0.1.0";
export { API, AgentClient, Client, MIN_ENGINE_VERSION, connect, type CheckOptions, type ClientOptions, type ConnectOptions } from "./client.ts";
export { Agent, type AgentOptions } from "./agent.ts";
export * from "./errors.ts";
export { EventStream, Subscription, type StreamOptions } from "./events.ts";
export type * from "./models.ts";
export { ROUTES } from "./models.ts";
export { Change, PageNotFollowable, type Page } from "./namespaces.ts";
export { proveListener, type ListenerProof } from "./listener.ts";

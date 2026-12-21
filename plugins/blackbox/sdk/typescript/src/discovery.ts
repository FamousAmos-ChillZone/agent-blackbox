/**
 * Where the engine is: its home folder, its record and the owner key in it (design §3.1, §3.4) — the same
 * rules as the Python client's `discovery`.
 *
 * The home comes from `home`, else `BLACKBOX_HOME`, else the engine on the port is asked and the home it
 * names is believed only when that home's `engine.json` names the same port. A key file other users can
 * read, or not this user's, is never used: the engine writes it 0600.
 */

import fs from "node:fs";
import path from "node:path";
import { EngineNotRunning } from "./errors.ts";

export const RECORD_FILE = "engine.json";
export const KEY_FILE = "dashboard-change.key";
export const DEFAULT_PORT = 9700;
const MAX_FILE_BYTES = 4096;

export interface EngineRecord {
  home: string;
  api: string;
  engineVersion: string;
  port: number;
  pid: number;
  startedAt: number;
  instanceId: string;
}

export function homeFrom(explicit: string | undefined, env: NodeJS.ProcessEnv): string | null {
  const chosen = explicit ?? (env.BLACKBOX_HOME ?? "").trim();
  return chosen ? chosen : null;
}

export function portFrom(explicit: number | undefined, env: NodeJS.ProcessEnv): number {
  if (explicit !== undefined) return explicit;
  const named = (env.BLACKBOX_PORT ?? "").trim();
  return /^\d+$/.test(named) ? Number(named) : DEFAULT_PORT;
}

function readSmall(file: string): string {
  const handle = fs.openSync(file, "r");
  try {
    const buffer = Buffer.alloc(MAX_FILE_BYTES);
    const read = fs.readSync(handle, buffer, 0, MAX_FILE_BYTES, 0);
    return buffer.subarray(0, read).toString("utf8").replace(/^\uFEFF/, "");
  } finally { fs.closeSync(handle); }
}

export function readRecord(home: string): EngineRecord {
  try {
    const data = JSON.parse(readSmall(path.join(home, RECORD_FILE)));
    const record: EngineRecord = {
      home, api: String(data.api), engineVersion: String(data.engine_version), port: Number(data.port),
      pid: Number(data.pid), startedAt: Number(data.started_at), instanceId: String(data.instance_id),
    };
    if (!Number.isInteger(record.port) || data.api === undefined || data.instance_id === undefined) throw new Error("not a record");
    return record;
  } catch {
    throw new EngineNotRunning(`no running engine is recorded in ${home}`);
  }
}

/** The owner key in `home`, or "" when there is none this program may use. */
export function readOwnerKey(home: string): string {
  const file = path.join(home, KEY_FILE);
  try {
    const info = fs.lstatSync(file);
    if (!info.isFile() || (info.mode & 0o077) !== 0) return "";
    if (typeof process.getuid === "function" && info.uid !== process.getuid()) return "";
    return readSmall(file).trim();
  } catch {
    return "";
  }
}

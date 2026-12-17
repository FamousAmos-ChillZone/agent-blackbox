#!/usr/bin/env node

// Publishes the node's Blazegraph container again on a listed port (sync/store_port), with the same
// data volume. The container is replaced; its volume is never removed, by any path through this file.
//
//   node blackbox-blazegraph-move.mjs move   <node home> <dkg checkout> <namespace>   with the node stopped
//   node blackbox-blazegraph-move.mjs finish <node home>   a move that was cut short: complete it, or undo it
//   node blackbox-blazegraph-move.mjs back   <node home>   undo it
//   node blackbox-blazegraph-move.mjs done   <node home>   the install is kept: remove the old container
//
// A record in the node's home (RECORD) is written before anything changes and removed at the end, so
// a power cut at any point is settled by `finish`, which the node's preload runs at its next start.
// The old container is set aside, stopped, never started by Docker, until `done`. The node is only
// pointed at the new one when it shows the same number of records and the same sample.

import { spawn } from 'node:child_process';
import { appendFileSync, chmodSync, existsSync, readFileSync, realpathSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const RECORD = 'blackbox-store-move.json';
const PROVISIONER = path.join(path.dirname(fileURLToPath(import.meta.url)), 'blackbox-blazegraph.mjs');
const SAMPLE = 'SELECT ?g ?s ?p ?o WHERE { GRAPH ?g { ?s ?p ?o } } LIMIT 50';
const READY_TIMEOUT_MS = 300_000;   // the first start of the store's JVM can take minutes
const READ_TIMEOUT_MS = 120_000;
const SETTLE_MS = 2000;

const [mode, homeText, dkgCheckout, namespace] = process.argv.slice(2);
const home = path.resolve(homeText ?? '');
const configPath = path.join(home, 'config.json');
const recordPath = path.join(home, RECORD);
// Said to the installer, and kept in the node's home: at the node's own start nobody is watching.
function log(message) {
  process.stderr.write(`  ${message}\n`);
  appendFileSync(path.join(home, 'blackbox-store-move.log'), `${new Date().toISOString()} ${message}\n`, { mode: 0o600 });
}

function run(command, args, { timeoutMs = 60_000, env = process.env } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { stdio: ['ignore', 'pipe', 'pipe'], env });
    const out = { stdout: '', stderr: '' };
    child.stdout.on('data', (chunk) => { out.stdout += chunk; });
    child.stderr.on('data', (chunk) => { out.stderr += chunk; });
    const timer = setTimeout(() => child.kill('SIGKILL'), timeoutMs);
    child.once('error', (error) => { clearTimeout(timer); reject(error); });
    child.once('close', (exitCode) => { clearTimeout(timer); resolve({ ...out, exitCode: exitCode ?? 1 }); });
  });
}

async function docker(...args) {
  const answer = await run('docker', args, { timeoutMs: 120_000 });
  if (answer.exitCode !== 0) throw new Error(`docker ${args[0]} failed: ${answer.stderr.trim().slice(-300)}`);
  return answer.stdout;
}

/** The container *name* as Docker knows it, or null when there is none. Throws when Docker does not answer. */
async function inspect(name) {
  const names = (await docker('ps', '-a', '--format', '{{.Names}}')).split('\n');
  return names.includes(name) ? JSON.parse(await docker('inspect', name))[0] : null;
}

const publishedPort = (container) => Number(Object.values(container?.HostConfig?.PortBindings ?? {}).flat()[0]?.HostPort ?? 0);

function writeWhole(file, text, mode) {
  const written = `${file}.${process.pid}.tmp`;
  writeFileSync(written, text, { mode, flush: true });
  chmodSync(written, mode);
  renameSync(written, file);
}

const saveRecord = (record) => writeWhole(recordPath, `${JSON.stringify(record)}\n`, 0o600);
const readRecord = () => (existsSync(recordPath) ? JSON.parse(readFileSync(recordPath, 'utf8')) : null);

function pointNodeAt(url) {
  const file = realpathSync(configPath);
  const config = JSON.parse(readFileSync(file, 'utf8').replace(/^\uFEFF/, ''));
  if (config.store.options.url === url) return;
  config.store.options.url = url;
  writeWhole(file, `${JSON.stringify(config, null, 2)}\n`, statSync(file).mode & 0o777);
}

const storePorts = createRequire(import.meta.url)(path.join(home, 'blackbox-store-port.cjs'));
for (const listed of storePorts.LISTED_PORTS) storePorts.letFetchReach(listed);

async function read(url, options) {
  const response = await fetch(url, { ...options, signal: AbortSignal.timeout(READ_TIMEOUT_MS) });
  if (!response.ok) throw new Error(`the store answered HTTP ${response.status}`);
  return response.text();
}

/** What the store at *url* holds: its number of records (from its index, no scan) and a sample. */
async function contents(url) {
  const deadline = Date.now() + READY_TIMEOUT_MS;
  for (;;) {
    try {
      const records = /rangeCount="(\d+)"/.exec(await read(`${url}?ESTCARD`))?.[1];
      if (records === undefined) throw new Error('the store did not say how many records it holds');
      const sample = JSON.parse(await read(url, {
        method: 'POST', body: SAMPLE,
        headers: { 'Content-Type': 'application/sparql-query', Accept: 'application/sparql-results+json' },
      })).results.bindings;
      return { records: Number(records), sample: JSON.stringify(sample) };
    } catch (error) {
      if (Date.now() > deadline) throw error;
      await new Promise((resolve) => setTimeout(resolve, 1000));
    }
  }
}

/** {@link contents} once two readings agree: a write the node sent before it stopped may still be
 *  finishing in the store, and a count taken meanwhile would not match the new container's. */
async function settledContents(url) {
  let before = await contents(url);
  for (let reading = 0; reading < 30; reading += 1) {
    await new Promise((resolve) => setTimeout(resolve, SETTLE_MS));
    const now = await contents(url);
    if (now.records === before.records && now.sample === before.sample) return now;
    before = now;
  }
  throw new Error('the store is still being written to');
}

async function provision(checkout, name, port, env = process.env) {
  const answer = await run(process.execPath, [PROVISIONER, checkout, name, String(port)],
    { timeoutMs: 420_000, env: { ...env, BLACKBOX_STORE_PORT_PRELOAD: path.join(home, 'blackbox-store-port.cjs') } });
  process.stderr.write(answer.stderr);
  if (answer.exitCode !== 0) throw new Error('the container could not be started');
  return JSON.parse(answer.stdout);
}

/** The node may use the new container: it holds what the old one held. */
async function useNew(record) {
  await docker('start', record.name);
  const now = await contents(record.newUrl);
  if (now.records !== record.held.records || now.sample !== record.held.sample) {
    throw new Error(`the new container shows ${now.records} records, not the ${record.held.records} the old one held`);
  }
  pointNodeAt(record.newUrl);
  saveRecord({ ...record, switched: true });
  log(`The store is on port ${new URL(record.newUrl).port}; its ${now.records} records are the same.`);
}

/** The old container is the store again, as before the move. */
async function back(record) {
  if (await inspect(record.aside)) {
    if (await inspect(record.name)) await docker('rm', '-f', record.name);   // never with its volume (-v)
    await docker('rename', record.aside, record.name);
  }
  await docker('update', '--restart', 'unless-stopped', record.name);
  await docker('start', record.name);
  pointNodeAt(record.oldUrl);
  rmSync(recordPath, { force: true });
  log(`The store is back on port ${new URL(record.oldUrl).port}.`);
}

async function finish(record) {
  if (!record || record.refused || record.switched) return;
  const container = await inspect(record.name);
  if (!container || publishedPort(container) !== Number(new URL(record.newUrl).port)) {
    await back(record);   // cut short before the new container was made
    return;
  }
  try {
    await useNew(record);
  } catch (error) {
    log(`${error.message}; going back.`);
    await back(record);
  }
}

async function move() {
  await finish(readRecord());
  const url = JSON.parse(readFileSync(configPath, 'utf8').replace(/^\uFEFF/, '')).store.options.url;
  const oldPort = Number(new URL(url).port);
  if (storePorts.LISTED_PORTS.includes(oldPort)) return;
  const { containerName: name } = await provision(dkgCheckout, namespace, oldPort);   // running, whatever it was
  const container = await inspect(name);
  if (!container?.Mounts?.some((mount) => mount.Type === 'volume' && mount.Name === `${name}-data`)) {
    saveRecord({ refused: 'volume' });
    throw new Error(`container "${name}" keeps its data outside the volume "${name}-data", so it is not touched`);
  }
  const port = storePorts.firstFreePort(storePorts.LISTED_PORTS);
  if (!port) throw new Error('every listed store port is in use');
  const next = new URL(url);
  next.port = String(port);
  const record = { name, aside: `${name}-pre-move-${Date.now()}`, oldUrl: url, newUrl: next.href, held: await settledContents(url),
    path: process.env.PATH, script: fileURLToPath(import.meta.url) };
  saveRecord(record);
  try {
    await docker('stop', '-t', '60', name);
    await docker('update', '--restart', 'no', name);   // Docker never starts it again by itself
    await docker('rename', name, record.aside);
    await provision(dkgCheckout, namespace, port);
    await useNew(record);
  } catch (error) {
    await back(record);
    throw error;
  }
}

/** Every container set aside for this one, also by a run that was cut short. Their data is in the volume. */
async function done(record) {
  if (!record?.switched) return;
  for (const name of (await docker('ps', '-a', '--format', '{{.Names}}')).split('\n')) {
    if (name.startsWith(`${record.name}-pre-move-`)) await docker('rm', name);
  }
  rmSync(recordPath, { force: true });
}

const modes = { move, finish: () => finish(readRecord()), done: () => done(readRecord()),
  back: async () => { const record = readRecord(); if (record && !record.refused) await back(record); } };
try {
  if (!modes[mode] || !homeText || (mode === 'move' && !(dkgCheckout && namespace))) throw new Error('usage: move <home> <checkout> <namespace> | finish|back|done <home>');
  await modes[mode]();
} catch (error) {
  if (existsSync(configPath)) log(`Not moved: ${error.message}`);
  else process.stderr.write(`Blazegraph port move: ${error.message}\n`);
  process.exit(1);
}

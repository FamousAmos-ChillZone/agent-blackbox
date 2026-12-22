// Shared utilities for the Blackbox SDK security-screen browser checks.
//
// Pattern: Facade over a Playwright persistent browser context.
//
// Authorization (DEC-308): the DEC-302 read-gate refuses to pair an automation
// browser by design, so this harness does NOT pair. On the test VM it reads the
// owner change-key file and sends the derived owner bearer as X-Blackbox-Token
// on the page's /api requests — exactly as Blackbox's own CLI does — so the
// cards render and reads succeed. Pairing a real browser stays a manual
// person/VNC step. gate-refusal.mjs proves a browser WITHOUT the token is still
// refused. Test-VM tooling only; never shipped in an install.

import { chromium } from 'playwright';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import os from 'node:os';
import fs from 'node:fs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(HERE, '..');

/** Dashboard base URL (loopback only). Override with BB_DASH. */
export const DASH = process.env.BB_DASH || 'http://127.0.0.1:9700';
/** Persistent browser profile dir. */
export const PROFILE_DIR = process.env.BB_PROFILE || path.join(ROOT, '.browser-profile');
/** Where failure screenshots land. */
export const SHOT_DIR = path.join(ROOT, 'screenshots');

// Owner credential. The change token lives in an owner-only key file; the
// bearer sent as X-Blackbox-Token is derived from it, never the token itself
// (engine/proof.py: HMAC-SHA256(key=<change token>, msg="blackbox-bearer/v1"),
// the token read as kernel/session_token.read() does: utf-8-sig, stripped).
const CHANGE_KEY_FILE = process.env.BB_CHANGE_KEY || path.join(os.homedir(), '.hermes', 'blackbox', 'dashboard-change.key');
const BEARER_CONTEXT = 'blackbox-bearer/v1';
const TOKEN_HEADER = 'x-blackbox-token';

export function stamp() {
  return new Date().toISOString().replace(/[:.]/g, '-');
}

/**
 * The owner bearer (X-Blackbox-Token value) derived from the change-key file,
 * or null when the file is unreadable (e.g. run off the VM, or not as owner).
 * The derived bearer is a credential: never log or print it.
 */
export function ownerBearer() {
  try {
    const key = fs.readFileSync(CHANGE_KEY_FILE, 'utf-8').trim();
    if (!key) return null;
    return crypto.createHmac('sha256', key).update(BEARER_CONTEXT).digest('hex');
  } catch {
    return null;
  }
}

/**
 * Launch the harness browser and open a page.
 * @param {{headless?: boolean, withToken?: boolean}} opts
 *   headless: BB_HEADLESS=1 by default (the owner-token path needs no console).
 *   withToken: inject the owner bearer on /api requests (default true). Pass
 *   false to drive an UNAUTHORIZED browser (see gate-refusal.mjs).
 */
export async function openDashboard({ headless, withToken = true } = {}) {
  const useHeadless = headless ?? process.env.BB_HEADLESS === '1';
  fs.mkdirSync(PROFILE_DIR, { recursive: true });
  const context = await chromium.launchPersistentContext(PROFILE_DIR, {
    headless: useHeadless,
    viewport: { width: 1400, height: 1000 },
    args: ['--no-first-run', '--no-default-browser-check'],
  });
  const page = context.pages()[0] || (await context.newPage());
  if (withToken) {
    const bearer = ownerBearer();
    if (!bearer) throw new Error(`owner key unreadable at ${CHANGE_KEY_FILE} — run on the VM as the owner`);
    // (A) Force the owner bearer on every /api request so reads resolve as owner.
    await page.route('**/api/**', async (route) => {
      const headers = { ...route.request().headers(), [TOKEN_HEADER]: bearer };
      await route.continue({ headers });
    });
    // (B) The card UI gates on /api/session (the page shows the pairing prompt
    // while its token is empty, browser_pair.js). Give the page the SAME session
    // token /api/session issues a paired owner — the owner bearer, derived from
    // the owner key — so the owner-authorized UI renders. This supplies the
    // owner's own credential; it does not weaken the gate (gate-refusal.mjs
    // proves a browser WITHOUT the owner key is still refused). Registered after
    // (A) so it wins for /api/session; test VM only. Covers DEC-308's goal.
    await page.route('**/api/session', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ token: bearer, pair: 'ok' }),
      });
    });
  }
  const net = new NetRecorder(page);
  return { context, page, net };
}

/**
 * Records every request/response the page makes, so a screen script can assert
 * which API routes it used and that no v1 answer carried a CORS allow header.
 */
export class NetRecorder {
  constructor(page) {
    /** @type {{method:string,url:string}[]} */
    this.requests = [];
    /** @type {{url:string,status:number,corsHeaders:string[]}[]} */
    this.responses = [];
    page.on('request', (r) => this.requests.push({ method: r.method(), url: r.url() }));
    page.on('response', (res) => {
      const h = res.headers();
      const corsHeaders = Object.keys(h).filter((k) => k.toLowerCase().startsWith('access-control-allow-'));
      this.responses.push({ url: res.url(), status: res.status(), corsHeaders });
    });
  }

  hit(substr) { return this.requests.some((r) => r.url.includes(substr)); }
  hitRe(re) { return this.requests.some((r) => re.test(r.url)); }
  corsOffenders() { return this.responses.filter((r) => r.url.includes('/api/v1/') && r.corsHeaders.length > 0); }

  apiPaths() {
    const set = new Set();
    for (const r of this.requests) {
      if (r.url.includes('/api/')) {
        try { set.add(new URL(r.url).pathname); } catch { /* ignore */ }
      }
    }
    return [...set].sort();
  }

  reset() { this.requests.length = 0; this.responses.length = 0; }
}

/** True iff a v1 read succeeds (200) — i.e. the browser is authorized to read. */
export async function canRead(page) {
  try {
    const status = await page.evaluate(async (base) => {
      try { return (await fetch(base + '/api/v1/permissions/catalogue')).status; } catch { return 0; }
    }, DASH);
    return status === 200;
  } catch {
    return false;
  }
}

/**
 * Open /security and wait for the permission cards to render. Throws loudly if
 * reads are not authorized (owner token missing/invalid or dashboard down), so
 * a mis-read key fails fast instead of silently skipping every assertion.
 */
export async function ensureReadable(page) {
  await page.goto(DASH + '/security', { waitUntil: 'domcontentloaded' });
  if (!(await canRead(page))) {
    throw new Error('reads not authorized — owner token missing/invalid, or dashboard down');
  }
  await page.waitForSelector('text=Strict default:', { timeout: 15000 });
}

/**
 * Collects step results and prints them, and screenshots the page on a failure.
 */
export class Report {
  constructor(name) {
    this.name = name;
    /** @type {{step:string,status:string,detail:string}[]} */
    this.steps = [];
  }

  add(step, status, detail = '') {
    this.steps.push({ step, status, detail });
    console.log(`[${status}] ${step}${detail ? ' — ' + detail : ''}`);
  }

  async shot(page, label) {
    fs.mkdirSync(SHOT_DIR, { recursive: true });
    const file = path.join(SHOT_DIR, `${this.name}-${label}-${stamp()}.png`);
    try { await page.screenshot({ path: file, fullPage: true }); console.log(`  (screenshot: ${file})`); } catch { /* ignore */ }
    return file;
  }

  summary() {
    const by = (s) => this.steps.filter((x) => x.status === s).length;
    console.log(`\n==== ${this.name}: ${by('PASS')} pass / ${by('FAIL')} fail / ${by('SKIP')} skip ====`);
    return { pass: by('PASS'), fail: by('FAIL'), skip: by('SKIP') };
  }
}

/**
 * Select an agent in the "What agents may do" selector and press Show.
 * Handles a native <select> (selectOption by matching label) and falls back to
 * a custom combobox (click, then click the matching option).
 */
export async function selectAgentAndShow(page, labelContains) {
  // The page has several <select>s (severity, hook-limit, the agent list); pick
  // the one whose options include the wanted agent, not just the first.
  const selects = page.locator('select');
  const n = await selects.count();
  for (let i = 0; i < n; i++) {
    const sel = selects.nth(i);
    const values = await sel.evaluate((el) =>
      Array.from(el.options).map((o) => ({ value: o.value, label: o.label || o.textContent.trim() })),
    );
    const match = values.find((o) => o.label.toLowerCase().includes(labelContains.toLowerCase()));
    if (match) {
      await sel.selectOption(match.value);
      await page.getByRole('button', { name: /^Show$/ }).click();
      return;
    }
  }
  throw new Error(`no <select> had an option matching "${labelContains}"`);
}

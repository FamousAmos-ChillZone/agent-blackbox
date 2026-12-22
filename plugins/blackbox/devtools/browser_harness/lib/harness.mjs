// Shared utilities for the Blackbox SDK security-screen browser checks.
//
// Pattern: Facade over a Playwright persistent browser context. Every screen
// script opens the dashboard the same way (one profile, so pairing is reused),
// records the network it makes, and reports pass/fail per step the same way.
//
// Why a *persistent* context: the dashboard read-gate pairs a browser once and
// then issues a session cookie; a persistent profile keeps that cookie, so the
// operator types the VM password at the console only once (first run) and later
// runs reuse the session. See README.md.

import { chromium } from 'playwright';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import fs from 'node:fs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.join(HERE, '..');

/** Dashboard base URL (loopback only). Override with BB_DASH. */
export const DASH = process.env.BB_DASH || 'http://127.0.0.1:9700';
/** Persistent browser profile dir (holds the paired session cookie). */
export const PROFILE_DIR = process.env.BB_PROFILE || path.join(ROOT, '.browser-profile');
/** Where failure screenshots land. */
export const SHOT_DIR = path.join(ROOT, 'screenshots');

export function stamp() {
  return new Date().toISOString().replace(/[:.]/g, '-');
}

/**
 * Launch (or reuse) the harness browser and open a page.
 * @param {{headless?: boolean}} opts headless defaults to false so the native
 *   pairing dialog can be completed at the console.
 * @returns {Promise<{context: import('playwright').BrowserContext, page: import('playwright').Page, net: NetRecorder}>}
 */
export async function openDashboard({ headless } = {}) {
  // Headless when BB_HEADLESS=1 (e.g. driven over SSH on a VM). The native
  // pairing dialog is a backend osascript dialog answered at the console, so it
  // works the same headless or headed.
  const useHeadless = headless ?? process.env.BB_HEADLESS === '1';
  fs.mkdirSync(PROFILE_DIR, { recursive: true });
  const context = await chromium.launchPersistentContext(PROFILE_DIR, {
    headless: useHeadless,
    viewport: { width: 1400, height: 1000 },
    args: ['--no-first-run', '--no-default-browser-check'],
  });
  const page = context.pages()[0] || (await context.newPage());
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

  /** True if any request URL contained the substring. */
  hit(substr) {
    return this.requests.some((r) => r.url.includes(substr));
  }

  /** True if any request path matched the regex. */
  hitRe(re) {
    return this.requests.some((r) => re.test(r.url));
  }

  /** v1 responses that wrongly carried an Access-Control-Allow-* header. */
  corsOffenders() {
    return this.responses.filter((r) => r.url.includes('/api/v1/') && r.corsHeaders.length > 0);
  }

  /** Distinct /api/ paths seen, for the report. */
  apiPaths() {
    const set = new Set();
    for (const r of this.requests) {
      if (r.url.includes('/api/')) {
        try { set.add(new URL(r.url).pathname); } catch { /* ignore */ }
      }
    }
    return [...set].sort();
  }

  reset() {
    this.requests.length = 0;
    this.responses.length = 0;
  }
}

/**
 * Ensure the browser is paired. If the session cookie is already present the
 * security cards render and we return at once; otherwise we print instructions
 * and poll until the operator completes the native password dialog at the VM
 * console. The macOS password dialog itself is NOT automated (by design).
 */
export async function ensurePaired(page, { timeoutMs = 180000 } = {}) {
  await page.goto(DASH + '/security', { waitUntil: 'domcontentloaded' });
  if (await isPaired(page)) return { alreadyPaired: true };
  // Click "Pair with your password" to ask the backend for the native dialog.
  let clicked = false;
  for (const loc of [page.getByRole('button', { name: /pair/i }), page.getByText(/^Pair with your password$/i)]) {
    try { if (await loc.count()) { await loc.first().click({ timeout: 3000 }); clicked = true; break; } } catch { /* try next */ }
  }
  console.log('\n*** PAIRING ***');
  console.log(`Pairing started (clicked=${clicked}). Answer the native password dialog at the VM console (VNC).`);
  console.log('CONSTRAINT: Blackbox intentionally refuses to pair an AUTOMATION-driven browser');
  console.log('  (agent_hooks/observe/asker.py: AUTOMATION_FLAGS / PROFILE_FLAGS / AUTOMATION_VARIABLES).');
  console.log('  Playwright (custom --user-data-dir + automation flags), CDP/remote-debugging and headless');
  console.log('  all trip it, so the native dialog does NOT appear and reads stay 401. A sanctioned');
  console.log('  test-pairing path is required (see README "Pairing constraint").');
  console.log(`Waiting up to ${Math.round(timeoutMs / 1000)}s (in case a real, already-paired session is reused) ...\n`);
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await isPaired(page)) return { alreadyPaired: false };
    await page.waitForTimeout(2000);
  }
  throw new Error('pairing timed out — run `node pair.mjs` and complete the console dialog first');
}

/**
 * Paired iff a token-gated read succeeds. We ask the page to fetch the v1
 * catalogue with its own cookies: 200 => paired, 401/403 => not. This is the
 * same read the page makes, so it needs no knowledge of the DOM.
 */
export async function isPaired(page) {
  try {
    const status = await page.evaluate(async (base) => {
      try {
        const res = await fetch(base + '/api/v1/permissions/catalogue', { credentials: 'include' });
        return res.status;
      } catch { return 0; }
    }, DASH);
    return status === 200;
  } catch { return false; }
}

/**
 * Collects step results and prints them, and screenshots the page on a failure.
 * Pattern: a tiny Builder so each screen script reads as a list of `.add(...)`.
 */
export class Report {
  constructor(name) {
    this.name = name;
    /** @type {{step:string,status:string,detail:string}[]} */
    this.steps = [];
  }

  add(step, status, detail = '') {
    this.steps.push({ step, status, detail });
    const icon = { PASS: 'PASS', FAIL: 'FAIL', SKIP: 'SKIP' }[status] || status;
    console.log(`[${icon}] ${step}${detail ? ' — ' + detail : ''}`);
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
  const select = page.locator('select').first();
  if (await select.count()) {
    const values = await select.evaluate((el) =>
      Array.from(el.options).map((o) => ({ value: o.value, label: o.label || o.textContent.trim() })),
    );
    const match = values.find((o) => o.label.toLowerCase().includes(labelContains.toLowerCase()));
    if (!match) throw new Error(`no agent option matching "${labelContains}" in ${JSON.stringify(values.map((v) => v.label))}`);
    await select.selectOption(match.value);
  } else {
    // Custom combobox: open, then click the option by its text.
    await page.getByRole('combobox').first().click();
    await page.getByText(new RegExp(labelContains, 'i')).first().click();
  }
  await page.getByRole('button', { name: /^Show$/ }).click();
}

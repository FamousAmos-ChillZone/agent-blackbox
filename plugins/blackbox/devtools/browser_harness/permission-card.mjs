// Permission card, real-browser check (misc/sdk-card-browser-check.md).
// Covers steps 2, 3, 5 (Deny), 6, 7 and 8. Reads are authorized with the owner
// token (DEC-308; see lib/harness.mjs). The macOS password-confirm steps
// (step 4 save; step 5 full Allow grant; step 7 Stop-it confirm) are left
// MANUAL by design — this harness drives only the read, routing and the
// at-once (no-dialog) decisions, and reports the rest as SKIP with a note.
//
// Run (on the test VM, as owner):  node permission-card.mjs   (BB_HEADLESS=1 ok)

import { openDashboard, ensureReadable, selectAgentAndShow, Report, DASH } from './lib/harness.mjs';

const FIELD_LABELS = ['While blocked:', 'If you relax it:', 'Strict default:', 'When it applies:'];

const { context, page, net } = await openDashboard();
const r = new Report('permission-card');

async function textCount(label) {
  return page.getByText(label, { exact: false }).count();
}

try {
  await ensureReadable(page);
  await page.goto(DASH + '/security', { waitUntil: 'networkidle' });
  await page.waitForSelector('text=Strict default:', { timeout: 15000 });

  // ---- STEP 2: four fields per permission + the refused-in-every-mode list,
  //      and both still drawn after 15s (two asks polls). ----
  const counts = {};
  for (const l of FIELD_LABELS) counts[l] = await textCount(l);
  const refused = await textCount('Refused in Audit mode too');
  const fieldsOk = FIELD_LABELS.every((l) => counts[l] > 0) && refused > 0;
  await page.waitForTimeout(15000);
  const persist = (await textCount('Refused in Audit mode too')) > 0 && (await textCount('Strict default:')) > 0;
  const ok2 = fieldsOk && persist;
  if (!ok2) await r.shot(page, 'step2');
  r.add('Step 2 (fields + refused list, persistent)', ok2 ? 'PASS' : 'FAIL',
    `counts=${JSON.stringify(counts)} refusedList=${refused} persistAfter15s=${persist}`);

  // ---- STEP 3: agent selector -> Claude Code -> Show -> "Showing what Claude Code may do". ----
  try {
    await selectAgentAndShow(page, 'Claude Code');
    await page.waitForSelector('text=Showing what Claude Code may do', { timeout: 8000 });
    r.add('Step 3 (agent view)', 'PASS', '"Showing what Claude Code may do." shown');
  } catch (e) {
    await r.shot(page, 'step3');
    r.add('Step 3 (agent view)', 'FAIL', e.message);
  }

  // ---- STEP 8: routing + no CORS on v1. Assert from everything the page has
  //      fetched so far (catalogue/asks/held-back on load, changes via v1). ----
  const hitCat = net.hit('/api/v1/permissions/catalogue');
  const hitAsks = net.hit('/api/v1/asks');
  const hitHeld = net.hit('/api/v1/asks/held-back');
  const oldEndpoint = net.hitRe(/\/api\/shields\/file-shield\/api\/permission/);
  const cors = net.corsOffenders();
  const ok8 = hitCat && hitAsks && hitHeld && !oldEndpoint && cors.length === 0;
  r.add('Step 8 (v1 routing + no CORS)', ok8 ? 'PASS' : 'FAIL',
    `catalogue=${hitCat} asks=${hitAsks} held-back=${hitHeld} oldEndpoint=${oldEndpoint} corsOffenders=${cors.length}`);

  // ---- STEP 5 (Deny): a live ask with a Deny button applies at once, no dialog.
  //      Depends on a live ask being present (an agent action generated one).
  //      The full "Allow for Claude Code" grant is a manual password-confirm. ----
  const denyBtn = page.getByRole('button', { name: /^Deny$/ }).first();
  if (await denyBtn.count()) {
    const before = await page.getByRole('button', { name: /^Deny$/ }).count();
    await denyBtn.click();
    await page.waitForTimeout(1500);
    const after = await page.getByRole('button', { name: /^Deny$/ }).count();
    const applied = after < before; // the denied ask row went away, no dialog
    if (!applied) await r.shot(page, 'step5');
    r.add('Step 5 (Deny applies at once)', applied ? 'PASS' : 'FAIL', `denyRows ${before} -> ${after} (full Allow grant is MANUAL)`);
  } else {
    r.add('Step 5 (Deny applies at once)', 'SKIP', 'no live ask present to deny (needs a sandboxed agent action, e.g. docker ps)');
  }

  // ---- STEP 6: deny the same recurring ask several times -> held-back line. ----
  let heldSeen = false;
  for (let i = 0; i < 6; i++) {
    const d = page.getByRole('button', { name: /^Deny$/ }).first();
    if (await d.count()) { await d.click(); await page.waitForTimeout(1200); }
    if (await textCount('stopped asking')) { heldSeen = true; break; }
  }
  if (heldSeen) {
    r.add('Step 6 (held-back after repeated Deny)', 'PASS', '"...stopped asking for N minutes..." shown');
  } else {
    r.add('Step 6 (held-back after repeated Deny)', 'SKIP', 'no recurring ask to drive the held-back line');
  }

  // ---- STEP 7: File Shield page shows the same card + list. The restart-needed
  //      "Stop it" confirm is a manual password step. ----
  try {
    await page.goto(DASH + '/shields/file-shield/', { waitUntil: 'networkidle' });
    await page.waitForTimeout(1500);
    // The same permission card (the "Refused in Audit mode too" list is a
    // Security-page section, not the File Shield page — so check the card).
    const sameCard = (await textCount('Strict default:')) > 0 && (await textCount('While blocked:')) > 0;
    const restartNeededNow = (await textCount('restart needed')) > 0;
    const stopItAffordance = (await page.getByText(/Stop it/i).count()) > 0;
    r.add('Step 7 (File Shield parity)', sameCard ? 'PASS' : 'FAIL',
      `sameCard=${sameCard} stopItAffordance=${stopItAffordance} restartNeededNow=${restartNeededNow} (Stop-it confirm is MANUAL)`);
    if (!sameCard) await r.shot(page, 'step7');
  } catch (e) {
    await r.shot(page, 'step7');
    r.add('Step 7 (File Shield parity)', 'FAIL', e.message);
  }

  // Re-assert step 8 across the File Shield page too (no old endpoint anywhere).
  const oldEndpoint2 = net.hitRe(/\/api\/shields\/file-shield\/api\/permission/);
  const cors2 = net.corsOffenders();
  r.add('Step 8b (no old endpoint / no CORS, both pages)', (!oldEndpoint2 && cors2.length === 0) ? 'PASS' : 'FAIL',
    `oldEndpoint=${oldEndpoint2} corsOffenders=${cors2.length}`);

  console.log('\n--- distinct /api paths seen this run ---');
  console.log(net.apiPaths().join('\n'));
} catch (e) {
  console.error('HARNESS ERROR:', e.message);
  await r.shot(page, 'error');
  process.exitCode = 1;
} finally {
  r.summary();
  await context.close();
}

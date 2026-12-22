// Gate proof (DEC-308): an unpaired AUTOMATION browser with NO owner token is
// still REFUSED by the DEC-302 read-gate. This is the control the owner-token
// path deliberately does not weaken — so we assert it holds every run.
//
// Run:  node gate-refusal.mjs      (headless over SSH is fine)

import { openDashboard, canRead, DASH, Report } from './lib/harness.mjs';

const r = new Report('gate-refusal');
const { context, page } = await openDashboard({ withToken: false });
try {
  await page.goto(DASH + '/security', { waitUntil: 'domcontentloaded' });
  const readable = await canRead(page);
  const status = await page.evaluate(async (b) => {
    try { return (await fetch(b + '/api/v1/permissions/catalogue')).status; } catch { return 0; }
  }, DASH);
  const promptShown = (await page.getByText(/Pair with your password|a program may be driving it/i).count()) > 0;
  const refused = !readable && status === 401;
  if (!refused) await r.shot(page, 'not-refused');
  r.add('Unpaired automation browser is refused (no owner token)', refused ? 'PASS' : 'FAIL',
    `catalogue=${status} readable=${readable} pairingPromptShown=${promptShown}`);
} catch (e) {
  r.add('gate-refusal', 'FAIL', e.message);
  process.exitCode = 1;
} finally {
  r.summary();
  await context.close();
}

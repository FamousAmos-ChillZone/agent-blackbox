// Pair the harness browser with Blackbox, once.
//
// Opens the dashboard in the persistent profile and waits for the operator to
// complete the native macOS password dialog at the VM console (VNC). After this
// succeeds, the session cookie lives in the profile and the screen scripts
// (e.g. permission-card.mjs) reuse it without pairing again.
//
// Run:  node pair.mjs      (keep the VM console/VNC in view to answer the dialog)

import { openDashboard, ensurePaired } from './lib/harness.mjs';

const { context, page } = await openDashboard({ headless: false });
try {
  const res = await ensurePaired(page, { timeoutMs: 240000 });
  console.log(res.alreadyPaired ? 'Already paired — session reused.' : 'Paired. Session saved to the profile.');
} catch (e) {
  console.error('Pairing failed:', e.message);
  process.exitCode = 1;
} finally {
  await context.close();
}

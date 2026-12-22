// Diagnostic: dump the live structure of the security screen, so selectors in
// permission-card.mjs can be confirmed against the real DOM (and shared with
// whoever maintains the selectors). Read-only; makes no changes.
//
// Run:  node inspect.mjs

import { openDashboard, ensurePaired, DASH } from './lib/harness.mjs';

const { context, page, net } = await openDashboard({ headless: false });
try {
  await ensurePaired(page);
  await page.goto(DASH + '/security', { waitUntil: 'networkidle' });
  await page.waitForTimeout(1500);

  const info = await page.evaluate(() => {
    const txt = (el) => (el.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 80);
    return {
      headings: Array.from(document.querySelectorAll('h1,h2,h3')).map(txt),
      selects: Array.from(document.querySelectorAll('select')).map((s) => ({
        name: s.name || s.id || '(unnamed)',
        options: Array.from(s.options).map((o) => o.label || o.textContent.trim()),
      })),
      buttons: Array.from(new Set(Array.from(document.querySelectorAll('button')).map(txt))).slice(0, 40),
      hasLabels: {
        'While blocked:': document.body.innerText.includes('While blocked:'),
        'If you relax it:': document.body.innerText.includes('If you relax it:'),
        'Strict default:': document.body.innerText.includes('Strict default:'),
        'When it applies:': document.body.innerText.includes('When it applies:'),
        'Refused in Audit mode too': document.body.innerText.includes('Refused in Audit mode too'),
        'always on': /always on/i.test(document.body.innerText),
        'Waiting for you': document.body.innerText.includes('Waiting for you'),
      },
    };
  });

  console.log('\n=== HEADINGS ===');
  console.log(info.headings.join('\n'));
  console.log('\n=== SELECTS ===');
  console.log(JSON.stringify(info.selects, null, 2));
  console.log('\n=== BUTTONS (sample) ===');
  console.log(info.buttons.join(' | '));
  console.log('\n=== KEY LABELS PRESENT ===');
  console.log(JSON.stringify(info.hasLabels, null, 2));
  console.log('\n=== API PATHS CALLED ON LOAD ===');
  console.log(net.apiPaths().join('\n'));
  const cors = net.corsOffenders();
  console.log(`\nCORS offenders (v1 answers with Access-Control-Allow-*): ${cors.length}`);
} finally {
  await context.close();
}

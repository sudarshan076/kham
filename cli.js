#!/usr/bin/env node
// node cli.js message.eml [watchlist.txt]     (exit code: 0 quiet, 1 careful, 2 danger)
import { readFileSync } from 'node:fs';
import { analyse, defang, parseWatch } from './mail.js';
import { defaultWatch } from './watchlist.js';

const [file, list] = process.argv.slice(2);
if (!file) { console.error('Usage: node cli.js message.eml [watchlist.txt]'); process.exit(64); }
// Strip control characters so a hostile email can't send commands to the terminal
const safe = s => String(s).replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, '');
try {
  const r = analyse(readFileSync(file, 'utf8'), parseWatch(list ? readFileSync(list, 'utf8') : defaultWatch));
  console.log(`${{ danger: 'STRONG SIGNS OF PHISHING', careful: 'BE CAREFUL', quiet: 'NO CLEAR WARNING SIGNS' }[r.verdict]}\n`);
  console.log(`From:     ${safe(r.from.name)} <${safe(r.from.email)}>\nSubject:  ${safe(r.subject)}`);
  console.log(`Checks:   SPF ${r.auth.spf ?? 'none'}, DKIM ${r.auth.dkim ?? 'none'}, DMARC ${r.auth.dmarc ?? 'none'}\n`);
  for (const f of r.findings) console.log(`[${f.level}] ${safe(f.title)}\n    ${safe(f.detail)}`);
  if (r.links.length) console.log(`\nLinks:\n${r.links.map(l => `  ${safe(defang(l.href))}`).join('\n')}`);
  process.exitCode = { danger: 2, careful: 1, quiet: 0 }[r.verdict];
} catch (e) { console.error(e.message); process.exit(65); }

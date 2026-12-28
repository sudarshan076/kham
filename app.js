import { analyse, defang, parseWatch } from './mail.js';
import { samples, sampleWatch } from './samples.js';
import { defaultWatch } from './watchlist.js';

const $ = id => document.getElementById(id);
// Everything in an email is untrusted: escape it before it goes near the page
const esc = s => String(s ?? '').replace(/[\u202a-\u202e\u2066-\u2069]/g, '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const KEY = 'kham-watch';
let result = null, did = 'read';

const verdicts = {
  danger: ['Strong signs of phishing', 'Don’t click, reply or open anything in it.'],
  careful: ['Be careful with this one', 'Something doesn’t add up. Check with the sender another way first.'],
  quiet: ['No clear warning signs', 'That isn’t proof it’s safe. If it asks for money or a password, check another way.'],
};
const levels = { high: 'Serious', medium: 'Suspicious', low: 'Minor', good: 'Good sign' };
const choices = {
  read: ['Only read it', ['Don’t reply, not even to unsubscribe.', 'Report it as phishing in your email app, or send it to your IT team.', 'If it might be real, open the company’s site by typing the address yourself, or call a number you already have.', 'Delete it.']],
  clicked: ['Clicked a link', ['Close the page and don’t type anything into it.', 'If a file downloaded, delete it without opening it.', 'Update your browser and run a malware scan.', 'Tell your IT team if it’s a work or college device.']],
  password: ['Typed a password', ['Go to the real site by typing its address and change that password now.', 'Change it everywhere else you used the same one.', 'Turn on two-step sign-in, and sign out of all other devices.', 'Check the account for new forwarding rules, recovery emails and payments.']],
  opened: ['Opened the attachment', ['Turn off Wi-Fi or unplug the network cable.', 'Tell your IT team before you restart or clean anything.', 'Run a full scan with up-to-date security software.', 'From a different device, change the passwords you use on this one.']],
  paid: ['Sent money or card details', ['Call your bank or wallet now, using the number on your card or in its app. Ask them to stop the payment.', 'Block the card.', 'Save the email, receipts and phone numbers as evidence.', 'Report it to the police.']],
};
const gap = s => s === null ? 'time unknown' : s < 0 ? `${Math.round(-s / 60)} min earlier than the step before` : s < 60 ? `${Math.round(s)} s later` : s < 5400 ? `${Math.round(s / 60)} min later` : `${(s / 3600).toFixed(1)} h later`;

function show() {
  const r = result, address = a => a.email ? esc(a.email.slice(0, 200)) : 'not given';
  $('verdict').textContent = verdicts[r.verdict][0]; $('why').textContent = verdicts[r.verdict][1];
  const real = r.auth.signedBy ?? r.auth.spfDomain ?? r.returnPath.domain, unproven = !r.auth.aligned && r.auth.dmarc !== 'pass';
  const stamp = (name, value) => { const kind = value === 'pass' ? 'pass' : ['fail', 'softfail', 'permerror'].includes(value) ? 'fail' : 'none'; return `<div class="stamp ${kind}"><div><b>${name}</b>${{ pass: 'Passed', fail: 'Failed', none: 'No result' }[kind]}</div></div>`; };
  $('envelope').innerHTML = `<div class="env"><dl class="from"><dt>Says it’s from</dt><dd><b>${esc(r.from.name.slice(0, 120)) || 'No name'}</b><br>${address(r.from)}</dd>
<dt>Sent by</dt><dd class="${unproven && real ? 'bad' : ''}">${esc(real || 'unknown')}</dd>${r.replyTo.email && r.replyTo.email !== r.from.email ? `<dt>Replies go to</dt><dd>${address(r.replyTo)}</dd>` : ''}</dl>
<div class="stamps">${stamp('SPF', r.auth.spf)}${stamp('DKIM', r.auth.dkim)}${stamp('DMARC', r.auth.dmarc)}</div>
<dl class="to"><dt>To</dt><dd>${esc(r.to.slice(0, 200)) || 'not given'}</dd><dt>Subject</dt><dd>${esc(r.subject.slice(0, 300)) || 'none'}</dd></dl></div>`;
  $('findings').innerHTML = r.findings.map(f => `<li class="${f.level}"><i>${levels[f.level]}</i><b>${esc(f.title)}</b><p>${esc(f.detail)}</p></li>`).join('');
  $('links').innerHTML = r.links.map(l => `<li><code>${esc(defang(l.href).slice(0, 400))}</code>${l.text && l.text !== l.href ? `<small>Shown as “${esc(l.text.slice(0, 160))}”</small>` : ''}${l.findings.some(f => f.level === 'high') ? '<small class="bad">Don’t open this</small>' : ''}</li>`).join('') || '<li>There are no links in this email.</li>';
  $('route').innerHTML = r.hops.map((h, i) => `<li><b>${esc(h.by ?? 'Unknown server')}</b><small>${h.from ? `from ${esc(h.from)}${h.ip ? ` (${esc(h.ip)})` : ''}` : ''}</small><small>${i ? gap(h.seconds) : h.time !== null ? new Date(h.time).toUTCString().replace('GMT', 'UTC') : 'time unknown'}</small></li>`).join('') || '<li>No route is recorded.</li>';
  steps();
}
function steps() { $('steps').innerHTML = choices[did][1].map(s => `<li>${s}</li>`).join(''); }

const watchlist = () => [...parseWatch($('watch').value), ...sampleWatch];
function check() {
  const raw = $('raw').value;
  if (!raw.trim()) { $('note').textContent = 'Paste an email, open a file or try an example.'; return; }
  if (raw.length > 5e6) { $('note').textContent = 'That email is over 5 MB. Paste only the part before the attachments.'; return; }
  try { result = analyse(raw, watchlist()); $('note').textContent = ''; show(); } catch (e) { $('note').textContent = `${e.message} The result still shows the last email.`; }
}
let wait = 0;
const soon = () => { clearTimeout(wait); wait = setTimeout(check, 250); };
const open = async file => { if (file) { $('raw').value = await file.text(); check(); } };

$('raw').addEventListener('input', soon);
$('file').addEventListener('change', e => { open(e.target.files[0]); e.target.value = ''; });
$('raw').addEventListener('dragover', e => e.preventDefault());
$('raw').addEventListener('drop', e => { if (e.dataTransfer.files[0]) { e.preventDefault(); open(e.dataTransfer.files[0]); } });
$('clear').addEventListener('click', () => { $('raw').value = ''; $('raw').focus(); check(); });
document.querySelectorAll('[data-sample]').forEach(b => b.addEventListener('click', () => { $('raw').value = samples[b.dataset.sample]; $('raw').scrollTop = 0; check(); }));
$('did').innerHTML = Object.entries(choices).map(([k, [label]]) => `<label for="did-${k}"><input type="radio" name="did" id="did-${k}" value="${k}"${k === did ? ' checked' : ''}>${label}</label>`).join('');
$('did').addEventListener('change', e => { did = e.target.value; steps(); });
try { $('watch').value = localStorage.getItem(KEY) ?? defaultWatch; } catch { $('watch').value = defaultWatch; }
$('watch').addEventListener('input', () => { try { localStorage.setItem(KEY, $('watch').value); } catch {} soon(); });
$('watchreset').addEventListener('click', () => { $('watch').value = defaultWatch; try { localStorage.removeItem(KEY); } catch {} check(); });
$('copy').addEventListener('click', async e => {
  const r = result, text = [`${verdicts[r.verdict][0]}`, `From: ${r.from.name} <${r.from.email}>`, `Subject: ${r.subject}`, `Date: ${r.date}`, `SPF ${r.auth.spf ?? 'none'}, DKIM ${r.auth.dkim ?? 'none'}, DMARC ${r.auth.dmarc ?? 'none'}`, '', ...r.findings.map(f => `[${levels[f.level]}] ${f.title}. ${f.detail}`), '', 'Links:', ...r.links.map(l => defang(l.href))].join('\n');
  try { await navigator.clipboard.writeText(text); e.target.textContent = 'Copied'; } catch { e.target.textContent = 'Copy blocked'; }
  setTimeout(() => { e.target.textContent = 'Copy report'; }, 1500);
});
$('raw').value = samples.phishing; check();

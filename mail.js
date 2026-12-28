// Reads a raw email and explains what looks wrong with it.
// Nothing here touches the network or the page: text in, findings out.

/* ---------- decoding ---------- */
const toText = (bytes, charset) => {
  try { return new TextDecoder(charset || 'utf-8').decode(bytes); } catch { return new TextDecoder().decode(bytes); }
};
const fromBase64 = s => {
  try { return Uint8Array.from(atob(s.replace(/[^A-Za-z0-9+/]/g, '')), c => c.charCodeAt(0)); } catch { return new Uint8Array(); }
};
const fromQuoted = s => {
  const out = [], plain = new TextEncoder();
  const text = s.replace(/=\r?\n/g, '');
  for (let i = 0; i < text.length;) {
    const hex = text[i] === '=' && /^[0-9a-f]{2}$/i.test(text.slice(i + 1, i + 3));
    if (hex) { out.push(parseInt(text.slice(i + 1, i + 3), 16)); i += 3; continue; }
    const char = String.fromCodePoint(text.codePointAt(i));
    out.push(...plain.encode(char)); i += char.length;
  }
  return Uint8Array.from(out);
};
const decodeWords = s => s
  .replace(/(=\?[^?\s]+\?[bq]\?[^?\s]*\?=)\s+(?==\?)/gi, '$1')
  .replace(/=\?([^?\s]+)\?([bq])\?([^?\s]*)\?=/gi, (_, charset, kind, data) =>
    toText(kind.toLowerCase() === 'b' ? fromBase64(data) : fromQuoted(data.replace(/_/g, ' ')), charset));

/* ---------- parsing ---------- */
const param = (value, key) => value.match(new RegExp(`[;\\s]${key}\\*?=(?:"([^"]*)"|([^;\\s]+))`, 'i'))?.slice(1).find(Boolean);

function splitPart(raw) {
  const cut = raw.indexOf('\n\n');
  const lines = [];
  for (const line of (cut < 0 ? raw : raw.slice(0, cut)).split('\n')) {
    if (/^[ \t]/.test(line) && lines.length) lines[lines.length - 1] += ` ${line.trim()}`;
    else lines.push(line);
  }
  const headers = lines.map(l => l.match(/^([!-9;-~]+):\s*(.*)$/)).filter(Boolean).map(m => [m[1].toLowerCase(), m[2]]);
  const all = name => headers.filter(h => h[0] === name).map(h => h[1]);
  return { headers, all, header: name => decodeWords(all(name)[0] ?? ''), body: cut < 0 ? '' : raw.slice(cut + 2) };
}

export function parseMail(raw) {
  const top = splitPart(raw.replace(/\r\n?/g, '\n').replace(/^\s+/, ''));
  const mail = { ...top, text: '', html: '', attachments: [] };
  const walk = (part, depth) => {
    const type = part.all('content-type')[0] ?? 'text/plain', where = part.all('content-disposition')[0] ?? '';
    const file = param(where, 'filename') ?? param(type, 'name');
    if (file) { mail.attachments.push(decodeWords(file)); return; }
    const boundary = param(type, 'boundary');
    if (/^multipart\//i.test(type) && boundary && depth < 8) {
      for (const piece of part.body.split(`--${boundary}`).slice(1)) {
        if (piece.startsWith('--')) break;
        walk(splitPart(piece.replace(/^[ \t]*\n/, '')), depth + 1);
      }
      return;
    }
    const how = (part.all('content-transfer-encoding')[0] ?? '').trim().toLowerCase();
    const body = how === 'base64' ? toText(fromBase64(part.body), param(type, 'charset'))
      : how === 'quoted-printable' ? toText(fromQuoted(part.body), param(type, 'charset')) : part.body;
    if (/^text\/html/i.test(type)) mail.html += body; else if (/^text\//i.test(type)) mail.text += body;
  };
  walk(top, 0);
  return mail;
}

const parseAddress = value => {
  const open = value.lastIndexOf('<');
  const email = (open < 0 ? value : value.slice(open + 1)).replace(/>.*$/s, '').trim().toLowerCase();
  return { name: open < 0 ? '' : value.slice(0, open).trim().replace(/^"|"$/g, ''), email, domain: email.includes('@') ? email.split('@').pop() : '' };
};

/* ---------- domains ---------- */
// Common two-part endings. The full Public Suffix List is much longer.
const twoPart = /^(com|net|org|gov|edu|mil|info|name|coop)\.np$|^(co|org|ac|gov|ltd|net)\.uk$|^(co|net|org|gen|firm|ind|gov|ac|edu)\.in$|^(com|net|org|edu|gov)\.(au|bd|pk|sg|my|cn|hk|tw|br|mx|tr|lk)$|^(co|or|ne|ac|go)\.(jp|kr)$|^co\.(nz|za|id|th|il)$/;
export function orgDomain(host) {
  const parts = host.toLowerCase().replace(/\.$/, '').split('.');
  return parts.slice(twoPart.test(parts.slice(-2).join('.')) ? -3 : -2).join('.');
}
const same = (a, b) => Boolean(a && b) && orgDomain(a) === orgDomain(b);

export const parseWatch = text => text.split('\n').map(l => l.split('=').map(s => s.trim()))
  .filter(([name, domain]) => name && /^[^\s@/]+\.[^\s@/]+$/.test(domain ?? '')).map(([name, domain]) => ({ name, domain: domain.toLowerCase() }));

const skeleton = s => s.replace(/-/g, '').replace(/rn/g, 'm').replace(/vv/g, 'w').replace(/[013457]/g, c => ({ 0: 'o', 1: 'l', 3: 'e', 4: 'a', 5: 's', 7: 't' })[c]);
/** True when one letter was added, removed, changed, or two neighbours swapped. */
function oneSlip(a, b) {
  if (Math.abs(a.length - b.length) > 1) return false;
  let i = 0; while (i < a.length && a[i] === b[i]) i++;
  const x = a.slice(i), y = b.slice(i);
  return x.slice(1) === y.slice(1) || x.slice(1) === y || x === y.slice(1) || (x[0] === y[1] && x[1] === y[0] && x.slice(2) === y.slice(2));
}

const find = (id, level, title, detail) => ({ id, level, title, detail });

/** Compares a domain with the ones being watched. */
export function checkDomain(host, watch) {
  const org = orgDomain(host), label = org.split('.')[0];
  if (watch.some(w => org === orgDomain(w.domain))) return null;
  for (const { name, domain } of watch) {
    const real = orgDomain(domain).split('.')[0];
    if (label === real) return find('other-ending', 'medium', `${org} has the same name as ${name} but a different ending`, `The address on your watch list is ${domain}.`);
    if (skeleton(label) === skeleton(real) || (real.length >= 7 && oneSlip(label, real))) return find('lookalike', 'high', `${org} is made to look like ${domain}`, `The spelling is almost the same as ${name}, but it is a different site.`);
    if (host.toLowerCase().split(/[.-]/).includes(real)) return find('brand-in-domain', 'high', `${host} only borrows the name ${name}`, `The site that really controls this address is ${org}.`);
  }
  return null;
}

/* ---------- links ---------- */
const shorteners = new Set(['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'ow.ly', 'cutt.ly', 'rb.gy', 'shorturl.at', 'rebrand.ly', 't.ly']);
export const defang = url => url.replace(/^http/i, 'hxxp').replace(/^([^/]*\/\/[^/]*|[^/]*)/, h => h.replace(/\./g, '[.]'));

export function checkLink({ href, text }, watch) {
  if (/^\s*(javascript|data|vbscript):/i.test(href)) return [find('link-script', 'high', 'A link runs code instead of opening a page', 'Normal emails never need this.')];
  let url; try { url = new URL(href); } catch { return []; }
  if (!/^https?:$/.test(url.protocol)) return [];
  const host = url.hostname, out = [];
  const shown = text.trim().match(/^(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]|$)/i)?.[1];
  if (shown && !same(shown, host)) out.push(find('link-mismatch', 'high', `A link says ${shown.toLowerCase()} but opens ${host}`, 'The visible text was written to hide where it goes.'));
  if (/^[\d.]+$|^\[/.test(host)) out.push(find('link-ip', 'high', `A link opens a bare number address, ${host}`, 'Real companies send you to a named site.'));
  if (url.username) out.push(find('link-userinfo', 'high', `A link hides its real site behind an @ sign`, `Everything before the @ is ignored. It opens ${host}.`));
  if (/(^|\.)xn--/.test(host)) out.push(find('link-punycode', 'high', `A link uses special letters that can imitate others`, `Its real address is ${host}.`));
  if (shorteners.has(host.replace(/^www\./, ''))) out.push(find('link-short', 'medium', `A short link hides where it goes`, `${host} forwards you to a site you can’t see yet.`));
  const copy = checkDomain(host, watch); if (copy) out.push(copy);
  if (url.protocol === 'http:') out.push(find('link-http', 'low', `A link to ${host} is not encrypted`, 'Never type a password on a page that starts with http.'));
  return out;
}

const entities = s => s.replace(/&(amp|lt|gt|quot|#39|nbsp|#(\d+)|#x([0-9a-f]+));/gi, (m, n, d, h) => {
  const code = d ? +d : h ? parseInt(h, 16) : 0;
  return code ? (code < 0x110000 ? String.fromCodePoint(code) : '') : { amp: '&', lt: '<', gt: '>', quot: '"', nbsp: ' ' }[n.toLowerCase()] ?? m;
});
function readLinks(mail) {
  const links = new Map(), add = (href, text) => { if (links.size < 200) links.set(`${href}\n${text}`, { href, text }); };
  // Each chunk is capped, so broken HTML cannot make this slow
  for (const chunk of mail.html.split(/<a\b/i).slice(1, 400)) {
    const part = chunk.slice(0, 4000), href = part.match(/^[^>]{0,1500}?\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i)?.slice(1).find(x => x !== undefined);
    if (href === undefined) continue;
    const body = part.slice(part.indexOf('>') + 1), end = body.search(/<\/a/i);
    add(entities(href).trim(), entities((end < 0 ? '' : body.slice(0, end)).replace(/<[^>]*>/g, ' ')).replace(/\s+/g, ' ').trim());
  }
  for (const m of mail.text.matchAll(/\bhttps?:\/\/[^\s<>"')\]]{1,2000}/gi)) add(m[0].replace(/[.,;:!?]+$/, ''), '');
  return [...links.values()];
}

/* ---------- sign checks and route ---------- */
function readAuth(mail, from) {
  // Only the top header was added by your own mail server. Lower ones could be forged by the sender (RFC 8601).
  const line = mail.all('authentication-results')[0] ?? '';
  const result = key => line.match(new RegExp(`(?:^|[;\\s])${key}\\s*=\\s*([a-z]+)`, 'i'))?.[1].toLowerCase() ?? null;
  const spfDomain = line.match(/smtp\.mailfrom\s*=\s*"?([^\s;"]+)/i)?.[1].split('@').pop() ?? null;
  const signed = [...line.matchAll(/dkim\s*=\s*pass\b([^;]*)/gi)].map(m => m[1].match(/header\.(?:d|i)\s*=\s*"?@?([^\s;"]+)/i)?.[1].split('@').pop()).filter(Boolean);
  const spf = result('spf'), dkim = signed.length ? 'pass' : result('dkim'), dmarc = result('dmarc');
  // A pass only counts if it is for the domain in the From line (DMARC alignment, RFC 9989)
  const aligned = (spf === 'pass' && same(spfDomain, from.domain)) || signed.some(d => same(d, from.domain));
  return { spf, dkim, dmarc, spfDomain, signedBy: signed[0] ?? null, aligned, found: Boolean(line) };
}

function readHops(mail) {
  const hops = mail.all('received').slice(0, 50).reverse().map(line => {
    const time = Date.parse(line.slice(line.lastIndexOf(';') + 1).replace(/\([^)]*\)/g, '').trim());
    return { from: line.match(/^from\s+(\S+)/i)?.[1] ?? null, by: line.match(/\bby\s+([^\s;]+)/i)?.[1] ?? null, ip: line.match(/\[(?:IPv6:)?([\da-f.:]+)\]/i)?.[1] ?? null, time: Number.isNaN(time) ? null : time, seconds: null };
  });
  hops.forEach((h, i) => { if (i && h.time !== null && hops[i - 1].time !== null) h.seconds = (h.time - hops[i - 1].time) / 1000; });
  return hops;
}

/* ---------- the whole message ---------- */
const program = /\.(exe|scr|com|bat|cmd|msi|js|jse|vbs|vbe|wsf|ps1|hta|lnk|jar|apk|iso|img|reg)$/i;
const pressure = /\b(within \d+ hours?|immediately|urgent(ly)?|suspend(ed)?|final notice|account (will be )?(locked|closed|blocked)|verify your (account|identity)|gift cards?|you have won|act now)\b/i;
const points = { high: 40, medium: 15, low: 4, good: 0 };
const order = { high: 0, medium: 1, low: 2, good: 3 };

export function analyse(raw, watch) {
  const mail = parseMail(raw);
  if (!mail.headers.some(([n]) => ['from', 'received', 'subject', 'return-path'].includes(n))) throw new Error('No email headers found. Copy the whole original message, starting from the first line.');
  const from = parseAddress(mail.header('from')), replyTo = parseAddress(mail.header('reply-to')), returnPath = parseAddress(mail.header('return-path'));
  const auth = readAuth(mail, from), hops = readHops(mail), out = [], add = (...f) => out.push(find(...f));

  if (auth.dmarc === 'fail') add('dmarc-fail', 'high', `It failed the check for ${from.domain}`, 'DMARC ties a message to the domain in its From line, and this one didn’t match. Mailing lists and forwarding can also cause that.');
  else if (!auth.found) add('no-auth', 'low', 'No sender checks are recorded', 'Your mail server didn’t note SPF, DKIM or DMARC results, so the From line is unproven.');
  else if (auth.dmarc !== 'pass' && !auth.aligned) add('not-aligned', 'medium', `Nothing proves this came from ${from.domain}`, auth.spf === 'pass' || auth.dkim === 'pass' ? `The checks passed for ${auth.signedBy ?? auth.spfDomain}, which is a different domain.` : 'Neither SPF nor DKIM passed.');
  else add('auth-ok', 'good', `The mail really was sent for ${from.domain}`, 'That proves the domain, not that the sender is honest. Scammers can pass this check on domains they own.');

  const inName = from.name.match(/@([a-z0-9-]+(?:\.[a-z0-9-]+)+)/i)?.[1];
  if (inName && !same(inName, from.domain)) add('name-address', 'high', 'The sender’s name shows a different email address', `The name says ${inName}, but the mail is from ${from.domain}.`);
  const flat = s => ` ${s.toLowerCase().replace(/[^\p{L}\p{M}\p{N}]+/gu, ' ').trim()} `;
  const claimed = watch.find(w => flat(from.name).includes(flat(w.name)));
  if (claimed && !watch.some(w => w.name === claimed.name && same(w.domain, from.domain))) add('name-brand', 'high', `It claims to be ${claimed.name} but uses ${from.domain}`, `The address on your watch list is ${claimed.domain}.`);
  const copy = from.domain && checkDomain(from.domain, watch); if (copy) out.push(copy);
  if (replyTo.domain && !same(replyTo.domain, from.domain)) add('reply-to', 'medium', `Replies go to ${replyTo.domain}, not ${from.domain}`, 'Newsletters do this too, but it is also how scammers move you to their own inbox.');
  if (returnPath.domain && !same(returnPath.domain, from.domain) && auth.dmarc !== 'pass') add('return-path', 'low', `It was posted by ${returnPath.domain}`, 'Common for bulk mail services, so it only matters alongside other signs.');

  const links = readLinks(mail).map(l => ({ ...l, findings: checkLink(l, watch) }));
  for (const l of links) out.push(...l.findings);
  for (const file of mail.attachments) {
    if (program.test(file)) add('file-program', 'high', `${file} is a program, not a document`, /\.\w{2,4}\.\w+$/.test(file) ? 'Its double ending is there to make it look like a document.' : 'Opening it runs code on your computer.');
    else if (/\.(docm|xlsm|pptm|xlam|dotm)$/i.test(file)) add('file-macro', 'medium', `${file} can contain macros`, 'Don’t press Enable Content if you open it.');
    else if (/\.(html?|svg|shtml)$/i.test(file)) add('file-page', 'medium', `${file} opens as a web page`, 'Fake sign-in pages are often sent this way.');
    else if (/\.(zip|rar|7z|gz)$/i.test(file)) add('file-archive', 'low', `${file} is packed, so its contents are hidden`, 'Check what is inside before opening anything.');
  }
  const push = `${mail.header('subject')}\n${mail.text}\n${mail.html.replace(/<[^>]{0,2000}>/g, ' ')}`.slice(0, 100000).match(pressure)?.[0];
  if (push) add('pressure', 'low', 'It tries to rush you', `It uses the words “${push}”.`);
  if (hops.some(h => h.seconds !== null && h.seconds < -300)) add('time-back', 'low', 'The delivery times run backwards', 'A server clock is wrong, or a line in the route was made up.');

  const seen = new Set(), findings = out.filter(f => !seen.has(f.id + f.title) && seen.add(f.id + f.title)).sort((a, b) => order[a.level] - order[b.level]);
  const score = findings.reduce((n, f) => n + (f.id === 'dmarc-fail' ? 30 : points[f.level]), 0);
  return { from, replyTo, returnPath, to: mail.header('to'), subject: mail.header('subject'), date: mail.header('date'), auth, hops, links, attachments: mail.attachments, findings, score, verdict: score >= 40 ? 'danger' : score >= 15 ? 'careful' : 'quiet' };
}

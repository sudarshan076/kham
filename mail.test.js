import test from 'node:test';
import assert from 'node:assert/strict';
import { parseMail, analyse, orgDomain, checkLink, checkDomain, parseWatch, defang } from './mail.js';
import { samples, sampleWatch } from './samples.js';

const watch = sampleWatch;
const mail = (head, body = 'Hello') => `From: A <a@one.example>\nTo: b@two.example\n${head}\n\n${body}`;
const ids = r => r.findings.map(f => f.id);
const has = (raw, id) => ids(analyse(raw, watch)).includes(id);
const linkIds = (href, text = '') => checkLink({ href, text }, watch).map(f => f.id);

test('joins folded header lines', () => {
  assert.equal(parseMail('Subject: one\n two\n\nx').header('subject'), 'one two');
});
test('accepts Windows line endings', () => {
  assert.equal(parseMail('Subject: hi\r\n\r\nbody').text.trim(), 'body');
});
test('decodes base64 and quoted-printable subject words', () => {
  assert.equal(parseMail('Subject: =?UTF-8?B?4KSW4KS+4KSu?=\n\nx').header('subject'), 'खाम');
  assert.equal(parseMail('Subject: =?utf-8?Q?a_b=C3=A9?=\n\nx').header('subject'), 'a bé');
});
test('rejects text that has no headers', () => {
  assert.throws(() => analyse('just some words', []), /headers/i);
});
test('reads nested parts and attachment names', () => {
  const m = parseMail(samples.phishing);
  assert.match(m.html, /Verify your account/);
  assert.deepEqual(m.attachments, ['Statement.pdf.exe']);
});
test('decodes base64 body text', () => {
  assert.equal(parseMail('A: b\nContent-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: base64\n\n4KSW4KS+4KSu').text, 'खाम');
});

test('finds the registered domain, including country endings', () => {
  assert.equal(orgDomain('mail.shop.co.uk'), 'shop.co.uk');
  assert.equal(orgDomain('a.b.example.com'), 'example.com');
  assert.equal(orgDomain('www.office.gov.au'), 'office.gov.au');
});

test('trusts only the topmost Authentication-Results header', () => {
  const r = analyse(mail('Authentication-Results: mx; dmarc=fail\nAuthentication-Results: forged; dmarc=pass'), watch);
  assert.equal(r.auth.dmarc, 'fail');
});
test('flags a DMARC failure', () => assert(has(samples.phishing, 'dmarc-fail')));
test('SPF passing for another domain does not count as the sender being checked', () => {
  const r = analyse(mail('Authentication-Results: mx; spf=pass smtp.mailfrom=other.example'), watch);
  assert.equal(r.auth.aligned, false);
  assert(ids(r).includes('not-aligned'));
});
test('a subdomain signature still matches the sender', () => {
  assert.equal(analyse(mail('Authentication-Results: mx; dkim=pass header.d=mail.one.example'), watch).auth.aligned, true);
});
test('says when no checks are recorded', () => assert(has(mail('X: y'), 'no-auth')));

test('flags replies going to another domain', () => {
  assert(has(mail('Reply-To: x@evil.example'), 'reply-to'));
  assert(!has(mail('Reply-To: x@mail.one.example'), 'reply-to'));
});
test('flags an address hidden in the sender name', () => {
  assert(has('From: "boss@bank.example" <x@evil.example>\nTo: a@b.example\n\nhi', 'name-address'));
});
test('flags a watched name on an unrelated domain', () => {
  assert(has('From: Sagar Bank <x@evil.example>\nTo: a@b.example\n\nhi', 'name-brand'));
  assert(!has('From: Sagar Bank <x@mail.sagarbank.example>\nTo: a@b.example\n\nhi', 'name-brand'));
});

test('spots lookalike domains and leaves real ones alone', () => {
  assert.equal(checkDomain('sagarbamk.example', watch)?.id, 'lookalike');
  assert.equal(checkDomain('sagarb4nk.example', watch)?.id, 'lookalike');
  assert.equal(checkDomain('sagarbank-support.example', watch)?.id, 'brand-in-domain');
  assert.equal(checkDomain('sagarbank.example.login-check.example', watch)?.id, 'brand-in-domain');
  assert.equal(checkDomain('www.sagarbank.example', watch), null);
  assert.equal(checkDomain('library.example', watch), null);
});
test('a short watched name does not match ordinary words', () => {
  assert.equal(checkDomain('pineapple.com', [{ name: 'Apple', domain: 'apple.com' }]), null);
  assert.equal(checkDomain('ample.com', [{ name: 'Apple', domain: 'apple.com' }]), null);
});

test('flags a link whose text shows another site', () => {
  assert(linkIds('https://evil.example/a', 'https://good.example/a').includes('link-mismatch'));
  assert(!linkIds('https://www.good.example/a', 'good.example').includes('link-mismatch'));
  assert(!linkIds('https://good.example/a', 'Read more').includes('link-mismatch'));
});
test('flags raw addresses, hidden hosts, punycode, shorteners and scripts', () => {
  assert(linkIds('http://203.0.113.4/x').includes('link-ip'));
  assert(linkIds('https://good.example@evil.example/').includes('link-userinfo'));
  assert(linkIds('https://xn--pple-43d.com/').includes('link-punycode'));
  assert(linkIds('https://bit.ly/abc').includes('link-short'));
  assert(linkIds('javascript:alert(1)').includes('link-script'));
});
test('an ordinary https link raises nothing', () => assert.deepEqual(linkIds('https://library.example/renew', 'Renew'), []));

test('flags programs and double endings, not plain documents', () => {
  const att = n => `From: a@b.example\nContent-Type: application/x; name="${n}"\nContent-Disposition: attachment; filename="${n}"\n\nx`;
  assert(has(att('a.pdf.exe'), 'file-program'));
  assert(has(att('a.docm'), 'file-macro'));
  assert(has(att('a.html'), 'file-page'));
  assert(!ids(analyse(att('notes.pdf'), watch)).some(i => i.startsWith('file')));
});

test('orders the route from sender to inbox and measures delays', () => {
  const { hops } = analyse(samples.phishing, watch);
  assert.equal(hops.length, 3);
  assert.equal(hops[0].by, 'mailer-77.example');
  assert.equal(hops[2].seconds, 9);
});
test('flags clocks that run backwards between servers', () => {
  assert(has(mail('Received: from a by b; Mon, 21 Dec 2026 09:00:00 +0000\nReceived: from c by a; Mon, 21 Dec 2026 11:00:00 +0000'), 'time-back'));
});

test('verdicts match the three samples', () => {
  assert.equal(analyse(samples.phishing, watch).verdict, 'danger');
  assert.equal(analyse(samples.lookalike, watch).verdict, 'danger');
  assert.equal(analyse(samples.clean, watch).verdict, 'quiet');
});
test('DMARC passing never hides a lookalike domain', () => {
  const r = analyse(samples.lookalike, watch);
  assert.equal(r.auth.dmarc, 'pass');
  assert(ids(r).includes('lookalike'));
});
test('reads the watch list and skips broken lines', () => {
  assert.deepEqual(parseWatch('Sagar Bank = sagarbank.example\n\nnonsense\n = x.com'), watch);
});
test('makes links safe to share', () => assert.equal(defang('https://evil.example/a.b'), 'hxxps://evil[.]example/a.b'));
test('copes with very large and hostile input', () => {
  const t = Date.now();
  analyse(mail('X: y', '<a href="'.repeat(20000) + 'a'.repeat(200000)), watch);
  analyse(`From: ${'"'.repeat(5000)}<${'a'.repeat(50000)}\n\n${'http://'.repeat(20000)}`, watch);
  assert(Date.now() - t < 2000);
});
test('a DMARC failure alone means careful, because forwarding can cause it', () => {
  assert.equal(analyse(mail('Authentication-Results: mx; dmarc=fail'), watch).verdict, 'careful');
});

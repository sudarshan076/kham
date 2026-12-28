// Made-up messages. Sagar Bank does not exist, and .example addresses can never be registered.
const b64 = s => { const b = new TextEncoder().encode(s); let t = ''; for (const x of b) t += String.fromCharCode(x); return btoa(t); };

const phishing = `Return-Path: <bounce@mailer-77.example>
Received: from mx.college.example (mx.college.example [203.0.113.9]) by inbox.college.example; Mon, 21 Dec 2026 09:14:40 +0000
Received: from mailer-77.example (unknown [198.51.100.23]) by mx.college.example; Mon, 21 Dec 2026 09:14:31 +0000
Received: from desktop (localhost [127.0.0.1]) by mailer-77.example; Mon, 21 Dec 2026 06:44:05 +0000
Authentication-Results: mx.college.example;
 spf=pass smtp.mailfrom=mailer-77.example;
 dkim=none;
 dmarc=fail (p=quarantine) header.from=sagarbank.example
From: "Sagar Bank Security" <alerts@sagarbank.example>
Reply-To: helpdesk@sagarbank-support.example
To: student@college.example
Subject: =?UTF-8?B?${b64('Your account will be suspended within 24 hours')}?=
Date: Mon, 21 Dec 2026 09:14:00 +0000
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: quoted-printable

<p>Dear customer,</p><p>We noticed unusual activity. Verify your account immediately.</p>
<p><a href=3D"http://sagarbank.example.login-check.example/verify">https://sagarbank.e=
xample/secure</a></p>
--b1
Content-Type: application/octet-stream; name="Statement.pdf.exe"
Content-Disposition: attachment; filename="Statement.pdf.exe"
Content-Transfer-Encoding: base64

AAAA
--b1--
`;

const clean = `Return-Path: <library@college.example>
Received: from mail.college.example (mail.college.example [203.0.113.5]) by inbox.college.example; Tue, 22 Dec 2026 11:30:06 +0000
Authentication-Results: inbox.college.example; spf=pass smtp.mailfrom=college.example; dkim=pass header.d=college.example; dmarc=pass header.from=college.example
From: College Library <library@college.example>
To: student@college.example
Subject: Two books are due on Friday
Date: Tue, 22 Dec 2026 11:30:00 +0000
Content-Type: text/plain; charset=utf-8

Hello,

Your two library books are due back on Friday. You can renew them at https://library.college.example/renew

College Library
`;

const lookalike = `Return-Path: <billing@sagarbamk.example>
Received: from out.sagarbamk.example (out.sagarbamk.example [198.51.100.80]) by inbox.college.example; Wed, 23 Dec 2026 16:05:12 +0000
Authentication-Results: inbox.college.example; spf=pass smtp.mailfrom=sagarbamk.example; dkim=pass header.d=sagarbamk.example; dmarc=pass header.from=sagarbamk.example
From: Accounts <billing@sagarbamk.example>
To: student@college.example
Subject: Invoice for December
Date: Wed, 23 Dec 2026 16:05:00 +0000
Content-Type: text/plain; charset=utf-8

Hi,

The December invoice is at https://sagarbamk.example/invoice

Accounts
`;

export const samples = { phishing, lookalike, clean };
export const sampleWatch = [{ name: 'Sagar Bank', domain: 'sagarbank.example' }];

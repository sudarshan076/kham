# Kham

[![CI](https://github.com/sudarshan076/kham/actions/workflows/ci.yml/badge.svg)](https://github.com/sudarshan076/kham/actions/workflows/ci.yml)

Checks a suspicious email: who really sent it, where its links go and what to do next.

**[Try it in your browser](https://sudarshan076.github.io/kham/)**

![A phishing email shown as an airmail envelope, with SPF passed, DKIM missing and DMARC failed](docs/screenshot.png)

Emails are read on your own computer. They are never uploaded, their links are never opened and their HTML is never displayed.

## What it checks

- **Sender:** SPF, DKIM and DMARC results, and whether a pass is really for the domain in the From line
- **Imitation:** lookalike spellings, borrowed names and a second address hidden in the sender's name
- **Links:** text that shows a different site, number addresses, punycode, short links and `@` tricks
- **Attachments:** programs, double endings, macro files and web pages
- **Route:** every server the email passed through, with delays

## Run it

There is nothing to install.

```sh
python3 -m http.server 8000     # then open http://localhost:8000
node cli.js message.eml         # or use the terminal (Node.js 20 or newer)
npm test
```

The terminal version exits with 0 for no clear signs, 1 for careful and 2 for danger, so it works in scripts.

## Limits

- It trusts the topmost `Authentication-Results` header, which your own mail server should have added. It doesn't check signatures itself.
- It doesn't look up domains or scan attachments.
- The scores are hand-set rules that haven't been measured on a large set of real emails. A careful scam can show no warning signs.

## References

[RFC 8601](https://www.rfc-editor.org/rfc/rfc8601) (Authentication-Results) and [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989) (DMARC)

## License

[MIT](LICENSE)

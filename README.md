# ScamLens

Paste a link, SMS, WhatsApp message or email and get a plain-English scam risk
report (low / suspicious / high) with reasons and what to do. Links get the
deepest checks; messages are scanned for Nigerian scam patterns. It never says
"safe".

Live: https://scamlens-ng.netlify.app (unlisted, `noindex`).

## How a check works

1. `src/lib/extract.ts` pulls links (incl. bare domains, shorteners, `hxxp`),
   Nigerian phone numbers, 10-digit account numbers and emails out of the text.
2. `src/lib/urlHeuristics.ts` + `lookalike.ts` check each link offline: brand
   imitation (keywords, homoglyphs, typos, punycode) against `brands.ts`,
   shorteners, free hosting, risky TLDs, IP hosts, `@` tricks, file downloads.
3. `src/lib/network.ts` (server only) follows redirects with an SSRF guard
   (every connection's resolved IP is checked, private/metadata ranges refused),
   reads page signals (BVN/OTP/PIN/card fields, forms posting elsewhere, brand
   in title, hosting-provider phishing interstitials), domain age (RDAP, then
   crt.sh) and threat lists (OpenPhish; URLhaus with a key; Google Safe Browsing
   with a key).
4. `src/lib/textPatterns.ts` scores the message (OTP/BVN requests, threats,
   wrong-transfer refunds, fake alerts, prizes, advance fees, jobs, loans,
   investments, impersonation of CBN/EFCC/NIMC...).
5. `src/lib/score.ts` combines signals; `analyse.ts` builds the report. If
   `ANTHROPIC_API_KEY` is set, Claude Sonnet 5.5 rewrites the summary from the
   signals only (never raw HTML; can't change the verdict).

## Environment variables (all optional)

See `.env.example`. Set them in Netlify, never in git.

| Var | Effect |
|---|---|
| `URLHAUS_AUTH_KEY` | Free abuse.ch key; enables the URLhaus malware-link list |
| `GOOGLE_SAFE_BROWSING_KEY` | Adds Google Safe Browsing |
| `ANTHROPIC_API_KEY` | Claude-written summaries |

`GET /api/health` shows which feeds loaded and which keys are on.

## Tests

```
npm test            # unit tests + offline evals (106 legit sites, 40 scam / 40 genuine messages)
npm run typecheck
node evals/live-phish.mjs https://scamlens-ng.netlify.app 40   # live: current OpenPhish URLs, blocklists switched off
```

Offline evals were tuned on the same fixtures, so treat them as regression
tests. The live script is the honest measure: on 9 Dec 2026 it caught 34/40
current phishing URLs from signals alone (blocklists off); with blocklists on,
listed URLs are always caught.

## Not built yet (from the playbook)

- Playwright worker on Fly.io for screenshots and JS-heavy pages (paid, needs OK)
- Supabase: durable rate limits, shared cache, saving check history
- WhatsApp bot

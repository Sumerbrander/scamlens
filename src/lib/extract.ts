// Pulls links, phone numbers, account numbers and emails out of pasted text.
// Pure functions, no network: safe to use on client and server.

export interface Extracted {
  urls: string[]; // normalised, with scheme
  phones: string[];
  accountNumbers: string[];
  emails: string[];
}

// Common TLDs used to spot bare domains like "gtbank-verify.com/login".
// Kept broad on purpose: scam links often use cheap or unusual TLDs.
const BARE_TLDS = [
  "com", "net", "org", "ng", "com.ng", "org.ng", "gov.ng", "edu.ng", "info", "biz", "io", "co", "app",
  "xyz", "top", "click", "icu", "buzz", "online", "site", "shop", "store", "live", "club", "link",
  "me", "cc", "tk", "ml", "ga", "cf", "gq", "ly", "to", "gl", "at", "gd", "sbs", "cfd", "bond",
  "rest", "monster", "cyou", "quest", "lol", "vip", "win", "loan", "work", "website", "space",
  "fun", "pro", "uk", "co.uk", "us", "ru", "cn", "in", "za", "ke", "gh", "page", "dev", "zip", "mov",
];

const TLD_ALT = [...BARE_TLDS].sort((a, b) => b.length - a.length).map((t) => t.replace(/\./g, "\\.")).join("|");

const SCHEME_URL = /\b(?:https?:\/\/|hxxps?:\/\/)[^\s<>"'`]+/gi;
const WWW_URL = /\bwww\.[^\s<>"'`]+/gi;
const BARE_DOMAIN = new RegExp(
  `(?<![@\\w.-])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+(?:${TLD_ALT}))(?![\\w-])(\\/[^\\s<>"'\`]*)?`,
  "gi",
);
const EMAIL = /\b[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}\b/gi;

// Nigerian mobile numbers: 080..., 070..., 090..., 081..., 091..., +234 / 234 forms.
const NG_PHONE = /(?<!\d)(?:\+?234[\s-]?|0)([789][01]\d)[\s-]?(\d{3})[\s-]?(\d{4})(?!\d)/g;
// NUBAN account numbers are 10 digits.
const TEN_DIGITS = /(?<!\d)\d{10}(?!\d)/g;

const TRAILING_PUNCT = /[.,;:!?)\]}'"»”’]+$/;

function cleanUrl(raw: string): string {
  let u = raw.replace(TRAILING_PUNCT, "");
  // Unbalanced trailing ")" from markdown-style text
  if (u.endsWith(")") && !u.includes("(")) u = u.slice(0, -1);
  u = u.replace(/^hxxp/i, "http");
  if (!/^https?:\/\//i.test(u)) u = "http://" + u;
  return u;
}

export function normaliseUrl(raw: string): string | null {
  try {
    const u = new URL(cleanUrl(raw.trim()));
    if (u.protocol !== "http:" && u.protocol !== "https:") return null;
    if (!u.hostname.includes(".") && !/^\d+$/.test(u.hostname)) return null;
    return u.toString();
  } catch {
    return null;
  }
}

export function extract(text: string): Extracted {
  const found = new Set<string>();
  const consumed: Array<[number, number]> = [];

  const take = (re: RegExp) => {
    for (const m of text.matchAll(re)) {
      const start = m.index ?? 0;
      const end = start + m[0].length;
      if (consumed.some(([s, e]) => start < e && end > s)) continue;
      // Skip the domain part of an email address
      if (re === BARE_DOMAIN && text[start - 1] === "@") continue;
      const n = normaliseUrl(m[0]);
      if (n) {
        found.add(n);
        consumed.push([start, end]);
      }
    }
  };
  take(SCHEME_URL);
  take(WWW_URL);

  const emails = new Set<string>();
  for (const m of text.matchAll(EMAIL)) {
    emails.add(m[0].toLowerCase());
    const s = m.index ?? 0;
    consumed.push([s, s + m[0].length]);
  }
  take(BARE_DOMAIN);

  const phones = new Set<string>();
  const phoneSpans: Array<[number, number]> = [];
  for (const m of text.matchAll(NG_PHONE)) {
    phones.add(`0${m[1]}${m[2]}${m[3]}`);
    const s = m.index ?? 0;
    phoneSpans.push([s, s + m[0].length]);
  }

  const accountNumbers = new Set<string>();
  for (const m of text.matchAll(TEN_DIGITS)) {
    const s = m.index ?? 0;
    const e = s + m[0].length;
    if (phoneSpans.some(([ps, pe]) => s < pe && e > ps)) continue;
    if (consumed.some(([cs, ce]) => s < ce && e > cs)) continue;
    accountNumbers.add(m[0]);
  }

  return {
    urls: [...found],
    phones: [...phones],
    accountNumbers: [...accountNumbers],
    emails: [...emails],
  };
}

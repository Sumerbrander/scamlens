// Static checks on a URL string alone (no network).

import { parse } from "tldts";
import { checkLookalike, LookalikeResult } from "./lookalike";
import { Signal } from "./types";

export const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "t.co", "cutt.ly", "rb.gy", "is.gd", "shorturl.at", "tiny.cc", "ow.ly", "buff.ly",
  "rebrand.ly", "s.id", "t.ly", "bit.do", "shorte.st", "v.gd", "qrco.de", "tinyurl.is", "shrtco.de", "short.gy",
  "bl.ink", "lnkd.in", "urlto.me", "shorturl.asia", "tinu.be", "cutt.us", "n9.cl", "l.ead.me", "trib.al", "soo.gd", "clck.ru", "u.to", "goo.su", "surl.li", "linktr.ee", "bitly.ws",
]);

// Free hosting / site builders where anyone can publish a page in minutes.
export const FREE_HOSTS = new Set([
  "netlify.app", "vercel.app", "pages.dev", "web.app", "firebaseapp.com", "github.io", "weebly.com", "wixsite.com",
  "blogspot.com", "000webhostapp.com", "glitch.me", "repl.co", "replit.app", "ngrok-free.app", "ngrok.io", "ngrok.app",
  "workers.dev", "square.site", "webflow.io", "framer.website", "framer.app", "godaddysites.com", "mystrikingly.com",
  "carrd.co", "wordpress.com", "web.core.windows.net", "azurewebsites.net", "herokuapp.com", "onrender.com",
  "fly.dev", "surge.sh", "tiiny.site", "jimdosite.com", "site123.me", "yolasite.com", "ipfs.io", "dweb.link",
  "r2.dev", "appspot.com", "translate.goog", "sharepoint.com", "my.canva.site", "canva.site", "notion.site",
  "typedream.app", "start.page", "gitbook.io", "craftum.io", "whf.bz", "wasmer.app", "tilda.ws", "webnode.page", "ukit.me", "mobirisesite.com", "teachable.com", "weeblysite.com", "wix.com", "bubbleapps.io", "lovable.app", "bolt.host", "w3spaces.com", "glide.page", "webcindario.com", "byethost.com", "epizy.com", "infinityfreeapp.com",
]);

// Shared document/form services abused to host phishing forms.
export const FORM_HOSTS: Array<[string, RegExp]> = [
  ["Google Forms", /^(docs\.google\.com\/forms|forms\.gle)/],
  ["Google Sites", /^sites\.google\.com/],
  ["Microsoft Forms", /^forms\.(office|microsoft)\.com/],
  ["Jotform", /jotform\.(com|me)/],
  ["Typeform", /typeform\.com/],
];

export const RISKY_TLDS = new Set([
  "xyz", "top", "click", "icu", "buzz", "rest", "cfd", "sbs", "monster", "cyou", "quest", "lol", "bond", "zip", "mov",
  "tk", "ml", "ga", "cf", "gq", "work", "loan", "win", "vip", "live", "online", "site", "shop", "store", "club",
  "fun", "space", "website", "today", "support", "help", "info", "life", "pw", "su", "cam", "beauty", "hair",
]);

const SENSITIVE_WORDS = [
  "logiin", "loigen", "loggin", "lgin", "sigin", "verifiy", "acount", "acc0unt", "secur3",
  "login", "log-in", "signin", "sign-in", "verify", "verification", "validate", "update", "secure", "security",
  "account", "unlock", "suspend", "suspended", "restore", "confirm", "bvn", "nin", "otp", "pin", "token", "kyc",
  "reward", "bonus", "claim", "gift", "promo", "giveaway", "airdrop", "wallet", "refund", "grant", "loan",
  "palliative", "recharge", "free-data", "freedata", "support", "helpdesk", "customer-care", "billing", "payment",
];

export interface StaticUrlAnalysis {
  url: string;
  hostname: string;
  registrable: string;
  lookalike: LookalikeResult;
  isShortener: boolean;
  signals: Signal[];
}

/** Long gibberish, digit/letter mixes, or many hyphenated chunks: auto-generated names. */
export function looksRandom(sub: string): boolean {
  const label = sub.split(".").filter((l) => l !== "www").pop() ?? "";
  if (!label) return false;
  const digits = (label.match(/\d/g) ?? []).length;
  const chunks = label.split("-").filter(Boolean);
  if (label.length >= 24) return true;
  if (digits >= 3 && /[a-z]/.test(label) && label.length >= 10) return true;
  if (chunks.length >= 4) return true;
  // Few vowels across a long label
  const letters = label.replace(/[^a-z]/g, "");
  const vowels = (letters.match(/[aeiou]/g) ?? []).length;
  return letters.length >= 12 && vowels / letters.length < 0.2;
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

function isIp(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.startsWith("[") || /^\d+$/.test(host) || /^0x[0-9a-f]+$/i.test(host);
}

export function analyseUrlStatic(rawUrl: string): StaticUrlAnalysis {
  const u = new URL(rawUrl);
  const hostname = u.hostname.toLowerCase();
  const p = parse(hostname);
  const registrable = p.domain ?? hostname;
  const signals: Signal[] = [];
  const lookalike = isIp(hostname) ? { usesPunycode: false, unicodeHost: hostname } : checkLookalike(hostname);
  const hostAndPath = (hostname + u.pathname).replace(/^www\./, "");

  if (lookalike.official) {
    signals.push({
      id: "official_domain", weight: -30, severity: "good",
      text: `The address belongs to ${lookalike.official.name}'s official website (${registrable}).`,
    });
  }
  if (lookalike.impersonates) {
    signals.push({
      id: "lookalike", weight: 60, severity: "critical",
      text: `This looks like an imitation of ${lookalike.impersonates.name}: the address ${lookalike.detail}. ${lookalike.impersonates.name}'s real website is ${lookalike.impersonates.domains[0]}.`,
    });
  }
  if (lookalike.usesPunycode) {
    signals.push({
      id: "punycode", weight: 20, severity: "warning",
      text: `The address uses special (non-English) letters that can look like normal ones: it is really "${lookalike.unicodeHost}".`,
    });
  }
  if (isIp(hostname)) {
    signals.push({ id: "ip_host", weight: 30, severity: "warning", text: "The link uses a raw number address (IP) instead of a website name. Real banks and companies don't do this." });
  }
  if (u.username || u.password || /@/.test(rawUrl.split("/")[2] ?? "")) {
    signals.push({ id: "userinfo", weight: 35, severity: "warning", text: `The link contains an "@" trick: everything before the @ is ignored, so the real site is ${hostname}.` });
  }
  const isShortener = SHORTENERS.has(registrable) || SHORTENERS.has(hostname);
  if (isShortener) {
    signals.push({ id: "shortener", weight: 10, severity: "info", text: `This is a shortened link (${hostname}) that hides where it really goes.` });
  }
  if (FREE_HOSTS.has(registrable) || [...FREE_HOSTS].some((h) => hostname.endsWith("." + h))) {
    signals.push({ id: "free_host", weight: 15, severity: "info", text: `The page is on a free website builder or hosting service (${registrable}), where anyone can publish a page in minutes. Banks and government agencies don't use these.` });
  }
  const onFree = FREE_HOSTS.has(registrable) || [...FREE_HOSTS].some((h) => hostname.endsWith("." + h));
  if (onFree && looksRandom(p.subdomain ?? "")) {
    signals.push({ id: "random_subdomain", weight: 15, severity: "warning", text: "The site name looks machine-generated (random letters and numbers), typical of throwaway scam pages." });
  }
  for (const [name, re] of FORM_HOSTS) {
    if (re.test(hostAndPath)) {
      signals.push({ id: "form_host", weight: 15, severity: "info", text: `The link opens a ${name} form. Never enter bank details, BVN, PINs or passwords into a form like this.` });
      break;
    }
  }
  const tld = p.publicSuffix ?? "";
  const lastTld = tld.split(".").pop() ?? "";
  if (RISKY_TLDS.has(lastTld) && !lookalike.official) {
    signals.push({ id: "risky_tld", weight: 10, severity: "info", text: `The address ends in ".${lastTld}", a cheap ending that scam sites use often.` });
  }
  const subLabels = (p.subdomain ?? "").split(".").filter(Boolean);
  if (subLabels.length >= 3) {
    signals.push({ id: "deep_subdomain", weight: 10, severity: "info", text: "The address has an unusually long chain of parts before the real domain, a common way to hide the real site." });
  }
  if ((registrable.match(/-/g) ?? []).length >= 2) {
    signals.push({ id: "hyphens", weight: 8, severity: "info", text: "The domain name has several hyphens, which is common in fake sites." });
  }
  if (u.protocol === "http:" && !isShortener) {
    signals.push({ id: "no_https", weight: 5, severity: "info", text: "The link is not encrypted (http, not https)." });
  }
  if (!lookalike.official) {
    const lower = safeDecode(hostAndPath + u.search).toLowerCase();
    const words = SENSITIVE_WORDS.filter((w) => new RegExp(`(^|[^a-z])${w}([^a-z]|$)`).test(lower));
    if (words.length) {
      signals.push({
        id: "sensitive_words", weight: Math.min(8 * words.length, 20), severity: "info",
        text: `The address uses words scammers like: ${words.slice(0, 5).map((w) => `"${w}"`).join(", ")}.`,
      });
    }
  }
  if (/\.(apk|exe|scr|msi|bat|jar|vbs|js|zip|rar|iso|dmg)$/i.test(u.pathname)) {
    signals.push({ id: "download_link", weight: 35, severity: "critical", text: `The link downloads a file (${u.pathname.split(".").pop()}). Fake "app" downloads are a common way to steal bank details from phones.` });
  }

  return { url: rawUrl, hostname, registrable, lookalike, isShortener, signals };
}

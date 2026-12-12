// Server-only network checks: follow redirects safely, read page signals,
// domain age (RDAP / crt.sh), and threat lists (URLhaus, OpenPhish, Google
// Safe Browsing when a key is configured).

import dns from "node:dns";
import { Agent, fetch as ufetch } from "undici";
import { parse } from "tldts";
import { isAllowedPort, isBlockedHostname, isBlockedIp } from "./ssrf";
import { normaliseUrl } from "./extract";
import { brandForOfficialDomain } from "./brands";
import { URLHAUS_BLOB_KEY, URLHAUS_BLOB_STORE, type StoredFeed } from "./urlhausFeed";

const UA =
  "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36";

// Every connection re-checks the resolved IP, which also defeats DNS rebinding.
type LookupCb = (err: NodeJS.ErrnoException | null, address: string | dns.LookupAddress[], family?: number) => void;
function guardedLookup(hostname: string, options: dns.LookupOptions, cb: LookupCb) {
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return cb(err, "");
    const list = addresses as dns.LookupAddress[];
    const bad = list.find((a) => isBlockedIp(a.address));
    if (bad || list.length === 0) {
      const e = new Error(`Blocked address for ${hostname}`) as NodeJS.ErrnoException;
      e.code = "EBLOCKED";
      return cb(e, "");
    }
    if (options.all) return cb(null, list);
    cb(null, list[0].address, list[0].family);
  });
}

const agent = new Agent({
  connect: { lookup: guardedLookup as never, timeout: 6000, rejectUnauthorized: true },
  headersTimeout: 8000,
  bodyTimeout: 8000,
});
// Separate agent that tolerates bad certificates so we can still inspect the
// page; a bad certificate is itself reported as a signal.
const insecureAgent = new Agent({
  connect: { lookup: guardedLookup as never, timeout: 6000, rejectUnauthorized: false },
  headersTimeout: 8000,
  bodyTimeout: 8000,
});

export interface PageFetch {
  redirectChain: string[];
  finalUrl?: string;
  status?: number;
  contentType?: string;
  html?: string;
  certError?: boolean;
  error?: string;
  download?: string; // filename/content-type if the final response is a file
}

const MAX_BYTES = 600_000;

async function readCapped(body: ReadableStream<Uint8Array> | null): Promise<string> {
  if (!body) return "";
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (total < MAX_BYTES) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.length;
  }
  reader.cancel().catch(() => {});
  return new TextDecoder("utf-8", { fatal: false }).decode(Buffer.concat(chunks));
}

function metaRefreshTarget(html: string, base: string): string | undefined {
  const m = html.match(/<meta[^>]+http-equiv=["']?refresh["']?[^>]*content=["']?\s*\d+\s*;\s*url=([^"'>\s]+)/i);
  const js = html.length < 5000 ? html.match(/(?:window\.)?location(?:\.href)?\s*=\s*["']([^"']+)["']|location\.replace\(\s*["']([^"']+)["']\s*\)/i) : null;
  const target = m?.[1] ?? js?.[1] ?? js?.[2];
  if (!target) return undefined;
  try {
    return new URL(target, base).toString();
  } catch {
    return undefined;
  }
}

export async function fetchPage(startUrl: string, maxHops = 8): Promise<PageFetch> {
  const chain: string[] = [];
  let current = startUrl;
  let certError = false;
  for (let hop = 0; hop <= maxHops; hop++) {
    const u = new URL(current);
    if (!["http:", "https:"].includes(u.protocol)) return { redirectChain: chain, finalUrl: current, error: "Redirects to a non-web address" };
    if (isBlockedHostname(u.hostname) || !isAllowedPort(u)) {
      return { redirectChain: chain, finalUrl: current, error: "Link points to a private or unusual network address; not fetched." };
    }
    chain.push(current);
    let res;
    try {
      res = await ufetch(current, {
        redirect: "manual",
        dispatcher: certError ? insecureAgent : agent,
        headers: { "user-agent": UA, accept: "text/html,application/xhtml+xml,*/*;q=0.8", "accept-language": "en-NG,en;q=0.9" },
        signal: AbortSignal.timeout(9000),
      });
    } catch (e) {
      const msg = String((e as Error)?.cause ?? e);
      if (!certError && /certificate|CERT_|self.signed|SSL/i.test(msg)) {
        certError = true;
        chain.pop();
        hop--;
        continue;
      }
      if (/EBLOCKED/.test(msg)) return { redirectChain: chain, error: "Link resolves to a private network address; not fetched.", certError };
      if (/ENOTFOUND|EAI_AGAIN/.test(msg)) return { redirectChain: chain, error: "The website's address doesn't exist (it may have been taken down).", certError };
      return { redirectChain: chain, error: "The website did not respond.", certError };
    }
    if (res.status >= 300 && res.status < 400 && res.headers.get("location")) {
      res.body?.cancel().catch(() => {});
      current = new URL(res.headers.get("location")!, current).toString();
      continue;
    }
    const ct = res.headers.get("content-type") ?? "";
    const disp = res.headers.get("content-disposition") ?? "";
    if (/attachment/i.test(disp) || /application\/(vnd\.android|octet-stream|x-msdownload|zip|x-apk)/i.test(ct)) {
      res.body?.cancel().catch(() => {});
      return { redirectChain: chain, finalUrl: current, status: res.status, contentType: ct, download: disp || ct, certError };
    }
    const html = /html|text\/plain/i.test(ct) || ct === "" ? await readCapped(res.body as never) : "";
    if (!/html|text/i.test(ct)) res.body?.cancel().catch(() => {});
    const next = html ? metaRefreshTarget(html, current) : undefined;
    if (next && hop < maxHops && next !== current) {
      current = next;
      continue;
    }
    return { redirectChain: chain, finalUrl: current, status: res.status, contentType: ct, html, certError };
  }
  return { redirectChain: chain, finalUrl: current, error: "Too many redirects.", certError };
}

// ---------- Page signals ----------

export interface PageSignals {
  title?: string;
  hasPasswordField: boolean;
  sensitiveFields: string[]; // bvn, otp, pin, card...
  formPostsElsewhere?: string; // other domain a form submits to
  brandMentions: string[];
  apkLinks: number;
  chatLinks: number;
}

const FIELD_HINTS: Array<[string, RegExp]> = [
  ["BVN", /\bbvn\b|bank verification/i],
  ["NIN", /\bnin\b|national identification/i],
  ["OTP", /\botp\b|one[- ]?time|verification code/i],
  ["PIN", /\bpin\b|transaction pin/i],
  ["card number", /card ?number|\bpan\b|debit card|credit card|atm card/i],
  ["CVV", /\bcvv\b|\bcvc\b|security code/i],
  ["card expiry", /expir(y|ation)|mm ?\/ ?yy/i],
  ["password", /password|passcode/i],
  ["account number", /account ?(number|no)/i],
  ["seed phrase", /seed phrase|recovery phrase|mnemonic|private key|12[- ]word|24[- ]word/i],
];

function stripTags(s: string) {
  return s.replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/\s+/g, " ").trim();
}

export function pageSignals(html: string, pageUrl: string, brandNames: string[]): PageSignals {
  const title = stripTags(html.match(/<title[^>]*>([\s\S]*?)<\/title>/i)?.[1] ?? "").slice(0, 160) || undefined;
  const inputs = [...html.matchAll(/<input\b[^>]*>/gi)].map((m) => m[0]);
  const labels = [...html.matchAll(/<label\b[^>]*>([\s\S]*?)<\/label>/gi)].map((m) => stripTags(m[1]));
  const hasPasswordField = inputs.some((i) => /type=["']?password/i.test(i));
  const fieldText = [...inputs.map((i) => (i.match(/(name|id|placeholder|aria-label)=["']([^"']+)/gi) ?? []).join(" ")), ...labels].join(" | ");
  const sensitiveFields = FIELD_HINTS.filter(([, re]) => re.test(fieldText)).map(([n]) => n);
  if (hasPasswordField && !sensitiveFields.includes("password")) sensitiveFields.push("password");

  let formPostsElsewhere: string | undefined;
  const pageHost = parse(new URL(pageUrl).hostname).domain;
  for (const m of html.matchAll(/<form\b[^>]*action=["']([^"']+)["']/gi)) {
    try {
      const target = new URL(m[1], pageUrl);
      const d = parse(target.hostname).domain;
      if (d && pageHost && d !== pageHost) {
        formPostsElsewhere = target.hostname;
        break;
      }
    } catch {
      /* ignore */
    }
  }
  const text = stripTags(html.replace(/<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/gi, " ")).toLowerCase();
  const brandMentions = brandNames.filter((n) => {
    const first = n.split(/[ /]/)[0].toLowerCase();
    return first.length >= 3 && (title ?? "").toLowerCase().includes(first);
  });
  const apkLinks = (html.match(/href=["'][^"']+\.apk["']/gi) ?? []).length;
  const chatLinks = (html.match(/href=["'][^"']*(wa\.me|api\.whatsapp\.com|t\.me\/)[^"']*["']/gi) ?? []).length;
  void text;
  return { title, hasPasswordField, sensitiveFields, formPostsElsewhere, brandMentions, apkLinks, chatLinks };
}

// ---------- Domain age ----------

export async function domainAgeDays(registrable: string): Promise<{ days?: number; source?: string }> {
  try {
    const r = await ufetch(`https://rdap.org/domain/${encodeURIComponent(registrable)}`, {
      headers: { accept: "application/rdap+json" },
      signal: AbortSignal.timeout(6000),
    });
    if (r.ok) {
      const j = (await r.json()) as { events?: Array<{ eventAction: string; eventDate: string }> };
      const reg = j.events?.find((e) => e.eventAction === "registration");
      if (reg) return { days: Math.floor((Date.now() - Date.parse(reg.eventDate)) / 86_400_000), source: "RDAP" };
    }
  } catch {
    /* fall through to crt.sh */
  }
  try {
    const r = await ufetch(`https://crt.sh/?q=${encodeURIComponent(registrable)}&output=json&exclude=expired`, {
      signal: AbortSignal.timeout(7000),
    });
    if (r.ok) {
      const text = await readCapped(r.body as never);
      const dates = [...text.matchAll(/"not_before":"([^"]+)"/g)].map((m) => Date.parse(m[1])).filter((n) => !isNaN(n));
      if (dates.length) return { days: Math.floor((Date.now() - Math.min(...dates)) / 86_400_000), source: "certificate history" };
    }
  } catch {
    /* unknown */
  }
  return {};
}

// ---------- Threat lists ----------

interface FeedCache {
  urls: Set<string>;
  hosts: Set<string>;
  fetchedAt: number;
}
const feeds: Record<string, FeedCache | undefined> = {};
const FEED_TTL = 60 * 60 * 1000;
const feedErrors: Record<string, string | undefined> = {};

async function loadFeed(
  name: string,
  url: string,
  headers: Record<string, string> = {},
  parse: (text: string) => string[] = (t) => t.split("\n"),
): Promise<FeedCache | undefined> {
  const cached = feeds[name];
  if (cached && Date.now() - cached.fetchedAt < FEED_TTL) return cached;
  try {
    const r = await ufetch(url, { signal: AbortSignal.timeout(8000), headers: { "user-agent": "Clickwary/0.1", ...headers } });
    if (!r.ok) {
      feedErrors[name] = `HTTP ${r.status}`;
      return cached;
    }
    const text = await r.text();
    const urls = new Set<string>();
    const hosts = new Set<string>();
    for (const line of parse(text)) {
      const l = line.trim();
      if (!l || l.startsWith("#")) continue;
      const n = normaliseUrl(l);
      if (!n) continue;
      urls.add(n.replace(/\/$/, ""));
      try {
        hosts.add(new URL(n).hostname);
      } catch {
        /* skip */
      }
    }
    const fc = { urls, hosts, fetchedAt: Date.now() };
    feeds[name] = fc;
    feedErrors[name] = urls.size ? undefined : "empty response";
    return fc;
  } catch (e) {
    feedErrors[name] = e instanceof Error ? e.name : "fetch failed";
    return cached;
  }
}

// Read the URLhaus list that netlify/functions/refresh-urlhaus.mts stores.
async function loadUrlhaus(): Promise<FeedCache | undefined> {
  if (!process.env.URLHAUS_AUTH_KEY) return undefined;
  const cached = feeds.urlhaus;
  if (cached && Date.now() - cached.fetchedAt < 10 * 60 * 1000) return cached;
  try {
    const { getStore } = await import("@netlify/blobs");
    const data = (await Promise.race([
      getStore(URLHAUS_BLOB_STORE).get(URLHAUS_BLOB_KEY, { type: "json" }),
      new Promise((_, rej) => setTimeout(() => rej(new Error("blob read timed out")), 2500)),
    ])) as StoredFeed | null;
    if (!data) {
      feedErrors.urlhaus = "not fetched yet";
      return cached;
    }
    feedErrors.urlhaus = data.error;
    const fc = toFeedCache(data.urls);
    feeds.urlhaus = fc;
    return fc;
  } catch (e) {
    feedErrors.urlhaus = e instanceof Error ? e.message.slice(0, 80) : "blob read failed";
    return cached;
  }
}

function toFeedCache(list: string[]): FeedCache {
  const urls = new Set<string>();
  const hosts = new Set<string>();
  for (const line of list) {
    const n = normaliseUrl(line.trim());
    if (!n) continue;
    urls.add(n.replace(/\/$/, ""));
    try {
      hosts.add(new URL(n).hostname);
    } catch {
      /* skip */
    }
  }
  return { urls, hosts, fetchedAt: Date.now() };
}

export async function feedStatus(samples = 1) {
  const [urlhaus, openphish] = await Promise.all([
    loadUrlhaus(),
    loadFeed("openphish", "https://openphish.com/feed.txt"),
  ]);
  const sample = (f?: FeedCache) => (f ? [...f.urls].sort(() => Math.random() - 0.5).slice(0, samples) : []);
  return {
    urlhaus: { urls: urlhaus?.urls.size ?? 0, sample: sample(urlhaus), keySet: !!process.env.URLHAUS_AUTH_KEY, error: feedErrors.urlhaus ?? null },
    openphish: { urls: openphish?.urls.size ?? 0, sample: sample(openphish) },
    safeBrowsing: !!process.env.GOOGLE_SAFE_BROWSING_KEY,
    claude: !!process.env.ANTHROPIC_API_KEY,
  };
}

/** Threat sources that actually loaded (so we can say what was checked). */
export function loadedThreatSources(): string[] {
  const out: string[] = [];
  if (feeds.openphish?.urls.size) out.push("OpenPhish");
  if (feeds.urlhaus?.urls.size) out.push("URLhaus");
  if (process.env.GOOGLE_SAFE_BROWSING_KEY) out.push("Google Safe Browsing");
  return out;
}

export interface ThreatHit {
  source: string;
  match: "url" | "host";
}

// Big shared sites where one bad file says nothing about the rest of the site.
// Threat-list hits on these count only for the exact URL, not the whole host.
const SHARED_HOSTS = new Set([
  "githubusercontent.com", "github.com", "gitlab.com", "bitbucket.org", "google.com", "googleusercontent.com",
  "googleapis.com", "dropbox.com", "dropboxusercontent.com", "discordapp.com", "discordapp.net", "discord.com",
  "microsoft.com", "live.com", "sharepoint.com", "1drv.ms", "onedrive.com", "mediafire.com", "mega.nz",
  "amazonaws.com", "cloudfront.net", "azureedge.net", "windows.net", "sourceforge.net", "telegram.org", "t.me",
  "facebook.com", "fbcdn.net", "whatsapp.net", "box.com", "wetransfer.com", "archive.org", "pastebin.com",
]);

function isSharedHost(host: string) {
  const domain = parse(host).domain ?? host;
  return SHARED_HOSTS.has(domain) || !!brandForOfficialDomain(domain);
}

export async function threatLookup(urls: string[]): Promise<Map<string, ThreatHit[]>> {
  const out = new Map<string, ThreatHit[]>();
  const [urlhaus, openphish] = await Promise.all([
    loadUrlhaus(),
    loadFeed("openphish", "https://openphish.com/feed.txt"),
  ]);
  for (const u of urls) {
    const hits: ThreatHit[] = [];
    const key = u.replace(/\/$/, "");
    const host = new URL(u).hostname;
    for (const [src, feed] of [["URLhaus (abuse.ch)", urlhaus], ["OpenPhish", openphish]] as const) {
      if (!feed) continue;
      if (feed.urls.has(key)) hits.push({ source: src, match: "url" });
      else if (feed.hosts.has(host) && !isSharedHost(host)) hits.push({ source: src, match: "host" });
    }
    out.set(u, hits);
  }

  const key = process.env.GOOGLE_SAFE_BROWSING_KEY;
  if (key && urls.length) {
    try {
      const r = await ufetch(`https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(key)}`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          client: { clientId: "clickwary", clientVersion: "0.1" },
          threatInfo: {
            threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
            platformTypes: ["ANY_PLATFORM"],
            threatEntryTypes: ["URL"],
            threatEntries: urls.map((url) => ({ url })),
          },
        }),
        signal: AbortSignal.timeout(6000),
      });
      if (r.ok) {
        const j = (await r.json()) as { matches?: Array<{ threat: { url: string } }> };
        for (const m of j.matches ?? []) {
          const list = out.get(m.threat.url) ?? [];
          if (!list.some((h) => h.source === "Google Safe Browsing")) list.push({ source: "Google Safe Browsing", match: "url" });
          out.set(m.threat.url, list);
        }
      }
    } catch {
      /* optional source */
    }
  }
  return out;
}

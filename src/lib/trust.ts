// Turns collected evidence into: a "What we checked" list, a 0-100 trust
// score, and how confident we are in the verdict. Pure functions (testable).

import { CheckItem, Confidence, RiskLevel, Signal, SiteDetails } from "./types";

export interface UrlEvidence {
  signals: Signal[];
  level: RiskLevel;
  site: SiteDetails;
  threatSourcesChecked: string[];
  threatHit?: string; // source name if listed
  threatsSkipped?: boolean;
  pageLoaded: boolean;
  pageError?: string;
  sensitiveFields: string[];
  redirects: number; // jumps to another site
  finalHost?: string;
  isShortener: boolean;
  download: boolean;
}

const has = (sig: Signal[], ...ids: string[]) => sig.some((s) => ids.includes(s.id));
const fmtAge = (d: number) =>
  d < 60 ? `${d} day${d === 1 ? "" : "s"}` : d < 730 ? `about ${Math.round(d / 30)} months` : `${Math.floor(d / 365)} years`;

export function buildUrlChecks(e: UrlEvidence): CheckItem[] {
  const c: CheckItem[] = [];
  const sig = e.signals;

  // 1. Scam lists
  if (e.threatHit) c.push({ id: "lists", label: "Known scam lists", status: "fail", detail: `Listed by ${e.threatHit} as a scam or malware link.` });
  else if (has(sig, "threat_list_host")) c.push({ id: "lists", label: "Known scam lists", status: "warn", detail: "Other links on this website are listed as scams." });
  else if (e.threatSourcesChecked.length) c.push({ id: "lists", label: "Known scam lists", status: "pass", detail: `Not found on ${e.threatSourcesChecked.join(", ")}. New scam links can take hours to be listed.` });
  else c.push({ id: "lists", label: "Known scam lists", status: "unknown", detail: e.threatsSkipped ? "Skipped." : "The scam lists couldn't be reached just now." });

  // 2. Brand imitation
  if (has(sig, "lookalike")) c.push({ id: "brand", label: "Brand imitation", status: "fail", detail: sig.find((s) => s.id === "lookalike")!.text.split(". ")[0] + "." });
  else if (has(sig, "brand_in_title")) c.push({ id: "brand", label: "Brand imitation", status: "fail", detail: "The page uses a well-known brand's name but isn't on that brand's website." });
  else if (e.site.officialOf) c.push({ id: "brand", label: "Brand imitation", status: "pass", detail: `This is ${e.site.officialOf}'s official website.` });
  else c.push({ id: "brand", label: "Brand imitation", status: "pass", detail: "Doesn't pretend to be a bank, telco, government agency or other big brand we track." });

  // 3. Domain age
  if (e.site.freeHosting) c.push({ id: "age", label: "Website age", status: "warn", detail: "Built on a free hosting service, so its real age can't be checked. Anyone can make a page like this in minutes." });
  else if (e.site.officialOf) c.push({ id: "age", label: "Website age", status: "pass", detail: e.site.ageDays !== undefined ? `Registered ${fmtAge(e.site.ageDays)} ago.` : "Long-established official website." });
  else if (e.site.ageDays === undefined) c.push({ id: "age", label: "Website age", status: "unknown", detail: "The registration date isn't public for this domain." });
  else if (e.site.ageDays < 30) c.push({ id: "age", label: "Website age", status: "fail", detail: `Only ${fmtAge(e.site.ageDays)} old. Most scam sites are less than a month old.` });
  else if (e.site.ageDays < 180) c.push({ id: "age", label: "Website age", status: "warn", detail: `Fairly new: ${fmtAge(e.site.ageDays)} old.` });
  else c.push({ id: "age", label: "Website age", status: "pass", detail: `Registered ${fmtAge(e.site.ageDays)} ago${e.site.registeredOn ? ` (${e.site.registeredOn})` : ""}.` });

  // 4. HTTPS
  const https = e.site.https;
  if (https?.valid) c.push({ id: "https", label: "Secure connection (HTTPS)", status: "pass", detail: `Valid certificate${https.issuer ? ` from ${https.issuer}` : ""}. Note: scam sites can have this too; it only means the connection is encrypted.` });
  else if (has(sig, "bad_cert") || (https && !https.valid)) c.push({ id: "https", label: "Secure connection (HTTPS)", status: "fail", detail: "The security certificate is invalid or doesn't match the site." });
  else if (https?.valid) c.push({ id: "https", label: "Secure connection (HTTPS)", status: "pass", detail: `Valid certificate${https.issuer ? ` from ${https.issuer}` : ""}. Note: scam sites can have this too; it only means the connection is encrypted.` });
  else c.push({ id: "https", label: "Secure connection (HTTPS)", status: "unknown", detail: "Couldn't check the certificate." });

  // 5. Where the link goes
  if (e.redirects > 0) c.push({ id: "redirects", label: "Where the link really goes", status: e.isShortener ? "warn" : "warn", detail: `It jumps to another website: ${e.finalHost}.` });
  else if (e.isShortener) c.push({ id: "redirects", label: "Where the link really goes", status: "warn", detail: "Shortened link; we couldn't see where it leads." });
  else if (!e.pageLoaded) c.push({ id: "redirects", label: "Where the link really goes", status: "unknown", detail: "Couldn't open the link to follow it." });
  else c.push({ id: "redirects", label: "Where the link really goes", status: "pass", detail: "Opens the website shown in the link, with no hidden jumps." });

  // 6. Page content
  if (has(sig, "provider_warning")) c.push({ id: "content", label: "What the page asks for", status: "fail", detail: "The hosting company has already taken this page down for phishing." });
  else if (e.download) c.push({ id: "content", label: "What the page asks for", status: "fail", detail: "It downloads a file instead of opening a page." });
  else if (!e.pageLoaded) c.push({ id: "content", label: "What the page asks for", status: "unknown", detail: e.pageError ?? "Couldn't open the page." });
  else if (e.sensitiveFields.length && !e.site.officialOf) {
    const secret = e.sensitiveFields.some((f) => f !== "password" && f !== "account number");
    c.push({ id: "content", label: "What the page asks for", status: secret ? "fail" : "warn", detail: `Asks you to type your ${e.sensitiveFields.join(", ")}.` });
  } else c.push({ id: "content", label: "What the page asks for", status: "pass", detail: e.site.officialOf && e.sensitiveFields.length ? "Has a login form on the official site." : "Doesn't ask for passwords, PINs, OTPs, BVN or card details." });

  // 7. Link tricks
  const tricks = sig.filter((s) => ["ip_host", "userinfo", "punycode", "random_subdomain", "deep_subdomain"].includes(s.id));
  c.push(
    tricks.length
      ? { id: "tricks", label: "Tricks in the address", status: "warn", detail: tricks.map((t) => t.text.split(". ")[0]).join(" ") + "." }
      : { id: "tricks", label: "Tricks in the address", status: "pass", detail: "No hidden characters, raw IP addresses or disguised names." },
  );

  // 8. Hosting
  if (e.site.hostingNetwork || e.site.hostingCountry) {
    c.push({ id: "hosting", label: "Where it's hosted", status: e.site.freeHosting ? "warn" : "pass", detail: `${(e.site.hostingNetwork ?? "Unknown network").replace(/\.$/, "")}${e.site.hostingCountry ? ` (${e.site.hostingCountry})` : ""}${e.site.freeHosting ? ", on a free site builder" : ""}.` });
  }
  return c;
}

/** Trust score: 0-100. Never 100; bands match the risk level. */
export function trustScore(e: UrlEvidence, riskScore: number): number {
  let t: number;
  if (e.site.officialOf && !has(e.signals, "lookalike")) t = 95;
  else {
    t = 55;
    const age = e.site.ageDays;
    if (!e.site.freeHosting && age !== undefined) t += age > 365 * 5 ? 20 : age > 365 * 2 ? 14 : age > 365 ? 8 : age > 180 ? 3 : 0;
    if (e.site.https?.valid) t += 4;
    if (e.threatSourcesChecked.length && !e.threatHit) t += 6;
    if (e.pageLoaded && !e.sensitiveFields.length) t += 5;
    t -= riskScore;
  }
  const bands: Record<RiskLevel, [number, number]> = { high: [1, 20], suspicious: [21, 59], low: [60, e.site.officialOf ? 97 : 92] };
  const [lo, hi] = bands[e.level];
  return Math.round(Math.max(lo, Math.min(hi, t)));
}

/** How sure we are about the verdict, with a reason a user can understand. */
export function confidenceFor(e: UrlEvidence, checks: CheckItem[]): { confidence: Confidence; reason: string } {
  const decisive = has(e.signals, "threat_list_url", "lookalike", "provider_warning", "secrets_on_unofficial", "download_served", "download_link");
  const unknowns = checks.filter((c) => c.status === "unknown").length;
  if (e.level === "high") {
    if (decisive) return { confidence: "high", reason: "We found clear, specific signs of a scam." };
    return { confidence: "medium", reason: "Several warning signs add up, but none is proof on its own." };
  }
  if (e.site.officialOf && !has(e.signals, "lookalike")) {
    return { confidence: "high", reason: `The address is ${e.site.officialOf}'s real website, which we verified against our list of official domains.` };
  }
  if (e.level === "suspicious") {
    return unknowns >= 2
      ? { confidence: "low", reason: "Some warning signs, and we couldn't run every check." }
      : { confidence: "medium", reason: "Some warning signs, but nothing that proves it's a scam." };
  }
  // low risk on a site we don't know: never "high" unless lots of evidence
  const longLived = (e.site.ageDays ?? 0) > 365 * 3 && !e.site.freeHosting;
  if (longLived && e.pageLoaded && e.threatSourcesChecked.length && unknowns === 0) {
    return { confidence: "high", reason: "Every check passed and the website has been around for years." };
  }
  if (unknowns >= 2 || !e.pageLoaded) return { confidence: "low", reason: "We couldn't run all our checks, so there isn't much evidence either way." };
  return { confidence: "medium", reason: "No warning signs, but we don't know this website well. New scams appear every day." };
}

/** Checks for message text (no link). */
export function buildMessageChecks(signals: Signal[]): CheckItem[] {
  const groups: Array<[string, string, string[]]> = [
    ["secrets", "Asks for PIN, OTP, BVN or passwords", ["asks_secrets", "nin_sim"]],
    ["pressure", "Pressure or threats", ["account_threat", "urgency", "secrecy"]],
    ["money", "Money tricks (refunds, fees, prizes)", ["wrong_transfer", "fake_alert", "upfront_fee", "prize", "pay_to_account", "emergency_money"]],
    ["offers", "Too-good offers (jobs, loans, investments)", ["job_scam", "loan_scam", "investment_scam", "inheritance", "romance_military"]],
    ["impersonation", "Pretends to be an authority", ["authority_impersonation"]],
    ["channel", "Moves you to WhatsApp/Telegram", ["chat_redirect"]],
  ];
  return groups.map(([id, label, ids]) => {
    const hit = signals.filter((s) => ids.includes(s.id));
    const worst = hit.some((s) => s.severity === "critical") ? "fail" : hit.length ? "warn" : "pass";
    return { id: `msg_${id}`, label, status: worst, detail: hit.length ? hit[0].text.split(". ")[0] + "." : "Not found." };
  });
}

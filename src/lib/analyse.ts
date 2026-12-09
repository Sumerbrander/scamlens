// Orchestrates a full check: extract → static URL checks → network checks →
// message patterns → score → plain-English report.

import { parse } from "tldts";
import { extract } from "./extract";
import { analyseUrlStatic, FREE_HOSTS } from "./urlHeuristics";
import { domainAgeDays, fetchPage, pageSignals, threatLookup } from "./network";
import { scanText } from "./textPatterns";
import { maxLevel, scoreSignals, sortSignals } from "./score";
import { BRANDS, brandForOfficialDomain } from "./brands";
import { checkLookalike } from "./lookalike";
import { CheckReport, RiskLevel, Signal, UrlReport } from "./types";
import { writeWithClaude } from "./aiReport";

const MAX_URLS = 5;
const cache = new Map<string, { at: number; report: UrlReport }>();
// Cache key includes whether threat lists were used, so eval runs don't pollute real results.
const CACHE_MS = 24 * 60 * 60 * 1000;

async function analyseUrl(url: string, threatHits: Awaited<ReturnType<typeof threatLookup>>): Promise<UrlReport> {
  const ck = (threatHits.size ? "t:" : "n:") + url;
  const hit = cache.get(ck);
  if (hit && Date.now() - hit.at < CACHE_MS) return hit.report;

  const s = analyseUrlStatic(url);
  const signals: Signal[] = [...s.signals];
  const page = await fetchPage(url);
  const finalUrl = page.finalUrl;
  let finalReg = s.registrable;
  let finalOfficial = !!s.lookalike.official;

  if (finalUrl && finalUrl !== url) {
    const fu = new URL(finalUrl);
    finalReg = parse(fu.hostname).domain ?? fu.hostname;
    if (finalReg !== s.registrable) {
      const fl = checkLookalike(fu.hostname);
      finalOfficial = !!fl.official;
      // Re-assess the destination: the starting domain no longer matters much.
      const dest = analyseUrlStatic(finalUrl);
      const destSignals = dest.signals.filter((x) => !signals.some((y) => y.id === x.id));
      // Drop "official" reassurance from the start URL when it redirects off-site.
      const i = signals.findIndex((x) => x.id === "official_domain");
      if (i >= 0 && !finalOfficial) signals.splice(i, 1);
      signals.push(...destSignals.map((d) => ({ ...d, text: `Where it ends up: ${d.text}` })));
      signals.push({
        id: "redirect", weight: s.isShortener ? 5 : 10, severity: "info",
        text: `The link sends you on to a different website: ${fu.hostname}${page.redirectChain.length > 2 ? ` (after ${page.redirectChain.length - 1} jumps)` : ""}.`,
      });
    }
  }

  if (page.certError) {
    signals.push({ id: "bad_cert", weight: 15, severity: "warning", text: "The site's security certificate is invalid or doesn't match its name." });
  }
  if (page.download) {
    signals.push({ id: "download_served", weight: 40, severity: "critical", text: "Opening the link starts a file download instead of a web page. Don't install it." });
  }

  const finalHost = finalUrl ? new URL(finalUrl).hostname : s.hostname;
  const onFreeHost = FREE_HOSTS.has(finalReg) || [...FREE_HOSTS].some((h) => finalHost.endsWith("." + h));

  let pageTitle: string | undefined;
  if (page.html && finalUrl) {
    const ps = pageSignals(page.html, finalUrl, BRANDS.map((b) => b.name));
    pageTitle = ps.title;
    const title = ps.title ?? "";
    // Hosting providers (Cloudflare, Google, etc.) already replaced the page with a phishing warning.
    if (/suspected phishing|phishing (site|warning|attempt)|deceptive site|dangerous site|reported (as )?(phishing|malicious)|site (has been )?(suspended|disabled) for (abuse|phishing)/i.test(title)) {
      signals.push({ id: "provider_warning", weight: 70, severity: "critical", text: `The website's own hosting company has already replaced this page with a warning ("${title}"). It was reported as a scam.` });
    }
    const lureTitle = !finalOfficial && /\b(sign ?in|log ?in|login|verify|verification|secure|security|account|wallet|webmail|mailbox|voicemail|pdf viewer|shared (a )?document|docusign|invoice|payment|banking|bank|unlock|suspended|recovery|claim|airdrop|reward)\b/i.test(title);
    if (lureTitle && !signals.some((x) => x.id === "provider_warning")) {
      signals.push({ id: "lure_title", weight: 15, severity: "warning", text: `The page calls itself "${title}", a kind of page scammers often fake, on a site that isn't an official one.` });
    }
    if (ps.sensitiveFields.length && !finalOfficial) {
      const secrets = ps.sensitiveFields.filter((f) => ["BVN", "OTP", "PIN", "card number", "CVV", "seed phrase", "password", "card expiry"].includes(f));
      if (secrets.length) {
        const brandTitle = ps.brandMentions.length ? ` while calling itself ${ps.brandMentions[0]}` : "";
        signals.push({
          id: ps.brandMentions.length || secrets.some((x) => x !== "password") ? "secrets_on_unofficial" : "login_form",
          weight: ps.brandMentions.length ? 50 : secrets.some((x) => x !== "password") ? 35 : onFreeHost || lureTitle ? 25 : 10,
          severity: ps.brandMentions.length || secrets.some((x) => x !== "password") ? "critical" : onFreeHost || lureTitle ? "warning" : "info",
          text: `The page asks for your ${secrets.join(", ")}${brandTitle}, but it is not an official website.`,
        });
      }
    }
    if (ps.brandMentions.length && !finalOfficial && !signals.some((x) => x.id === "lookalike")) {
      const b = BRANDS.find((x) => x.name === ps.brandMentions[0])!;
      signals.push({
        id: "brand_in_title", weight: 20, severity: "warning",
        text: `The page title mentions ${b.name} ("${ps.title}"), but the site is not ${b.name}'s (${b.domains[0]}).`,
      });
    }
    if (ps.formPostsElsewhere) {
      signals.push({ id: "form_elsewhere", weight: 15, severity: "warning", text: `Anything you type on this page is sent to a different website (${ps.formPostsElsewhere}).` });
    }
    if (ps.apkLinks) {
      signals.push({ id: "apk_links", weight: 25, severity: "warning", text: "The page offers an Android app (.apk) to download outside the Play Store." });
    }
    if (ps.chatLinks && !finalOfficial) {
      signals.push({ id: "page_chat_links", weight: 5, severity: "info", text: "The page pushes you to continue on WhatsApp or Telegram." });
    }
  } else if (page.error) {
    signals.push({ id: "fetch_error", weight: 0, severity: "info", text: `We couldn't open the page: ${page.error}` });
  }

  let ageDays: number | undefined;
  // Domain age says nothing about a page on shared hosting (pages.dev is old; the page isn't).
  if (!finalOfficial && !brandForOfficialDomain(finalReg) && !onFreeHost) {
    const age = await domainAgeDays(finalReg);
    ageDays = age.days;
    if (age.days !== undefined) {
      if (age.days < 30) signals.push({ id: "very_new_domain", weight: 30, severity: "warning", text: `The website was set up only ${age.days} day${age.days === 1 ? "" : "s"} ago (from ${age.source}). Most scam sites are less than a month old.` });
      else if (age.days < 180) signals.push({ id: "new_domain", weight: 12, severity: "info", text: `The website is fairly new: about ${Math.round(age.days / 30)} months old (from ${age.source}).` });
      else if (age.days > 365 * 3) signals.push({ id: "old_domain", weight: -10, severity: "good", text: `The website has existed for over ${Math.floor(age.days / 365)} years.` });
    }
  }

  const hits = [...(threatHits.get(url) ?? []), ...(finalUrl ? threatHits.get(finalUrl) ?? [] : [])];
  const urlHit = hits.find((h) => h.match === "url");
  const hostHit = hits.find((h) => h.match === "host");
  if (urlHit) {
    signals.push({ id: "threat_list_url", weight: 80, severity: "critical", text: `This exact link is on the ${urlHit.source} list of known scam or malware links.` });
  } else if (hostHit && !finalOfficial) {
    signals.push({ id: "threat_list_host", weight: 35, severity: "warning", text: `Other links on this website are on the ${hostHit.source} list of known scam or malware links.` });
  }

  const { score, level } = scoreSignals(signals);
  const report: UrlReport = {
    inputUrl: url,
    finalUrl,
    redirectChain: page.redirectChain,
    hostname: s.hostname,
    registrable: s.registrable,
    domainAgeDays: ageDays,
    pageTitle,
    fetchError: page.error,
    signals: sortSignals(signals),
    level,
    score,
  };
  cache.set(ck, { at: Date.now(), report });
  if (cache.size > 2000) cache.delete(cache.keys().next().value!);
  return report;
}

const HEADLINES: Record<RiskLevel, string> = {
  high: "High risk: this looks like a scam",
  suspicious: "Suspicious: be careful",
  low: "No strong warning signs found",
};

function adviceFor(level: RiskLevel, ctx: { hasUrl: boolean; hasAccount: boolean; ids: Set<string> }): string[] {
  const out: string[] = [];
  if (level === "high") {
    if (ctx.hasUrl) out.push("Don't open the link, and don't enter any details if you already did.");
    out.push("Don't send money, airtime, or any codes (OTP, PIN, BVN).");
  }
  if (ctx.ids.has("lookalike") || ctx.ids.has("brand_in_title") || ctx.ids.has("secrets_on_unofficial")) {
    out.push("If you need the real organisation, type its official website yourself or use its official app, not this link.");
  }
  if (ctx.ids.has("wrong_transfer") || ctx.ids.has("fake_alert")) {
    out.push("Check your balance in your bank app. If money really arrived by mistake, let your bank reverse it; don't send it back yourself.");
  }
  if (ctx.hasAccount) out.push("Before paying any account number, call the company on a number from its official website and confirm it's theirs.");
  if (level !== "low" && (ctx.ids.has("authority_impersonation") || ctx.ids.has("account_threat") || ctx.ids.has("nin_sim"))) {
    out.push("Call your bank or the agency using the number on the back of your card or on their official website.");
  }
  if (level === "high") out.push("If you already shared details or paid, call your bank right away to block your card and accounts, then report it to the EFCC (efcc.gov.ng).");
  if (level === "suspicious") out.push("Verify with the sender through another channel you already trust before doing anything.");
  if (level === "low") {
    out.push("ScamLens didn't find warning signs, but that doesn't prove it's safe. New scams appear every day.");
    out.push("Never share your OTP, PIN or BVN with anyone, even if the site looks real.");
  }
  return [...new Set(out)];
}

export async function runCheck(input: string, opts: { useAi?: boolean; skipThreatLists?: boolean } = {}): Promise<CheckReport> {
  const text = input.slice(0, 5000);
  const ex = extract(text);
  const urls = ex.urls.slice(0, MAX_URLS);

  const threatHits = urls.length && !opts.skipThreatLists ? await threatLookup(urls) : new Map();
  const urlReports = await Promise.all(urls.map((u) => analyseUrl(u, threatHits)));
  // Threat lookups for redirect destinations not known up front
  const finals = urlReports.map((r) => r.finalUrl).filter((f): f is string => !!f && !urls.includes(f));
  if (finals.length && !opts.skipThreatLists) {
    const more = await threatLookup(finals);
    for (const r of urlReports) {
      const h = r.finalUrl ? more.get(r.finalUrl) : undefined;
      const urlHit = h?.find((x) => x.match === "url");
      if (urlHit && !r.signals.some((s) => s.id === "threat_list_url")) {
        r.signals.unshift({ id: "threat_list_url", weight: 80, severity: "critical", text: `Where it ends up is on the ${urlHit.source} list of known scam or malware links.` });
        const sc = scoreSignals(r.signals);
        r.score = sc.score;
        r.level = sc.level;
      }
    }
  }

  // Message-level signals: only meaningful when there's more than a bare link.
  const textOnly = urls.reduce((t, u) => t.replace(u, " "), text).trim();
  const isJustLink = urls.length > 0 && textOnly.replace(/https?:\/\/\S+|www\.\S+|\S+\.\S+/g, "").trim().length < 15;
  const msgSignals = isJustLink ? [] : scanText(text, { hasAccountNumber: ex.accountNumbers.length > 0, hasLink: urls.length > 0 });
  const msgScore = scoreSignals(msgSignals);

  const levels = [...urlReports.map((r) => r.level), ...(msgSignals.length ? [msgScore.level] : [])];
  const level = levels.length ? maxLevel(levels) : "low";
  const score = Math.max(msgScore.score, ...urlReports.map((r) => r.score), 0);

  const allSignals = sortSignals([
    ...msgSignals,
    ...urlReports.flatMap((r) => (urls.length > 1 ? r.signals.map((s) => ({ ...s, text: `${r.hostname}: ${s.text}` })) : r.signals)),
  ]).filter((s) => s.weight !== 0 || s.id === "fetch_error");

  const ids = new Set(allSignals.map((s) => s.id));
  const report: CheckReport = {
    level,
    score,
    headline: HEADLINES[level],
    summary: "",
    reasons: allSignals,
    whatToDo: adviceFor(level, { hasUrl: urls.length > 0, hasAccount: ex.accountNumbers.length > 0, ids }),
    urls: urlReports,
    phones: ex.phones,
    accountNumbers: ex.accountNumbers,
    emails: ex.emails,
    aiWritten: false,
    checkedAt: new Date().toISOString(),
  };
  report.summary = templateSummary(report, urls.length === 0 && text.trim().length > 0);

  if (opts.useAi !== false && process.env.ANTHROPIC_API_KEY) {
    const ai = await writeWithClaude(report, isJustLink ? undefined : text);
    if (ai) {
      report.summary = ai.summary;
      if (ai.whatToDo.length) report.whatToDo = ai.whatToDo;
      report.aiWritten = true;
    }
  }
  return report;
}

function templateSummary(r: CheckReport, messageOnly: boolean): string {
  const top = r.reasons.filter((s) => s.severity === "critical" || s.severity === "warning").slice(0, 2);
  if (r.level === "low") {
    if (!r.urls.length && messageOnly) return "We didn't find common scam patterns in this message. Stay careful with any request for money or codes.";
    return "We didn't find warning signs for this link. That isn't a guarantee: treat any request for money, codes or bank details with care.";
  }
  const lead = r.level === "high" ? "This has strong signs of a scam." : "This has some warning signs.";
  return top.length ? `${lead} ${top.map((s) => s.text.split(". ")[0].replace(/\.$/, "")).join(". ")}.` : lead;
}

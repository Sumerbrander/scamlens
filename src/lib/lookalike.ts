// Detects hostnames that imitate a known brand: brand keyword on a domain the
// brand doesn't own, homoglyphs (Cyrillic letters, rn→m, 0→o), and near-miss
// spellings of an official domain.

import { domainToUnicode } from "node:url";
import { parse } from "tldts";
import { BRANDS, Brand, brandForOfficialDomain } from "./brands";

export interface LookalikeResult {
  official?: Brand; // registrable domain is an official brand domain
  impersonates?: Brand;
  method?: "keyword" | "homoglyph" | "typo" | "subdomain";
  detail?: string;
  usesPunycode: boolean;
  unicodeHost: string;
}

const CONFUSABLES: Record<string, string> = {
  "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j", "ԁ": "d",
  "ɡ": "g", "ӏ": "l", "ѕ": "s", "к": "k", "м": "m", "т": "t", "в": "b", "н": "h", "ո": "n", "ս": "u",
  "ı": "i", "ɩ": "i", "α": "a", "ο": "o", "ρ": "p", "ν": "v", "τ": "t", "κ": "k", "ε": "e",
  "à": "a", "á": "a", "â": "a", "ä": "a", "ã": "a", "å": "a", "è": "e", "é": "e", "ê": "e", "ë": "e",
  "ì": "i", "í": "i", "î": "i", "ï": "i", "ò": "o", "ó": "o", "ô": "o", "ö": "o", "õ": "o",
  "ù": "u", "ú": "u", "û": "u", "ü": "u", "ñ": "n", "ç": "c", "ý": "y",
};

/** Map a label to a "skeleton" so visually similar strings compare equal. */
export function skeleton(label: string): string {
  let s = [...label.toLowerCase()].map((ch) => CONFUSABLES[ch] ?? ch).join("");
  s = s.replace(/rn/g, "m").replace(/vv/g, "w").replace(/cl/g, "d");
  s = s.replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/5/g, "s").replace(/\$/g, "s");
  s = s.replace(/i/g, "l"); // l / I / i look alike
  return s;
}

export function editDistance(a: string, b: string): number {
  if (a === b) return 0;
  const dp = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = dp[0];
    dp[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = dp[j];
      dp[j] = Math.min(dp[j] + 1, dp[j - 1] + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = tmp;
    }
  }
  return dp[b.length];
}

function tokens(s: string): string[] {
  return s.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
}

function keywordHit(brand: Brand, hostTokens: string[], joined: string): string | undefined {
  for (const kw of brand.keywords) {
    // Short keywords (uba, mtn, glo, cbn, ups, apple...) must be a whole token to
    // avoid matching "global", "startups", "pineapple" and so on.
    if (kw.length <= 5) {
      if (hostTokens.includes(kw)) return kw;
    } else if (joined.includes(kw)) {
      return kw;
    }
  }
  return undefined;
}

export function checkLookalike(hostname: string): LookalikeResult {
  const asciiHost = hostname.toLowerCase().replace(/\.$/, "");
  const unicodeHost = domainToUnicode(asciiHost) || asciiHost;
  const usesPunycode = asciiHost.split(".").some((l) => l.startsWith("xn--"));
  const p = parse(asciiHost);
  const registrable = p.domain ?? asciiHost;
  const result: LookalikeResult = { usesPunycode, unicodeHost };

  const official = brandForOfficialDomain(registrable);
  if (official) {
    result.official = official;
    return result;
  }

  const uParsed = parse(unicodeHost);
  const regLabel = (uParsed.domainWithoutSuffix ?? unicodeHost.split(".")[0]) || "";
  const sub = p.subdomain ?? "";
  const regJoined = regLabel.toLowerCase().replace(/[^a-z0-9]/g, "");

  // 1. Brand keyword inside the registrable label (e.g. gtbank-verify.com)
  for (const b of BRANDS) {
    const kw = keywordHit(b, tokens(regLabel), regJoined);
    if (kw) return { ...result, impersonates: b, method: "keyword", detail: `contains "${kw}" but is not ${b.name}'s domain` };
  }

  // 2. Homoglyph / typo of an official domain label
  const skel = skeleton(regLabel);
  for (const b of BRANDS) {
    for (const d of b.domains) {
      const offLabel = parse(d).domainWithoutSuffix ?? d.split(".")[0];
      if (offLabel.length < 3) continue;
      const offSkel = skeleton(offLabel);
      if (skel === offSkel && regLabel !== offLabel) {
        return { ...result, impersonates: b, method: "homoglyph", detail: `"${unicodeHost}" looks like "${d}"` };
      }
      // Short names collide with real words too often; only exact look-alikes count.
      if (offLabel.length < 6) continue;
      const dist = editDistance(skel, offSkel);
      const allowed = offLabel.length >= 10 ? 2 : 1;
      if (dist > 0 && dist <= allowed) {
        return { ...result, impersonates: b, method: "typo", detail: `"${registrable}" is one or two letters off "${d}"` };
      }
    }
  }

  // 3. Brand keyword or official domain in the subdomain (e.g. gtbank.com.secure-login.xyz)
  if (sub) {
    const subTokens = tokens(sub);
    const subJoined = sub.replace(/[^a-z0-9]/g, "");
    for (const b of BRANDS) {
      const kw = keywordHit(b, subTokens, subJoined);
      if (kw) return { ...result, impersonates: b, method: "subdomain", detail: `puts "${kw}" in front of an unrelated domain (${registrable})` };
    }
  }

  return result;
}

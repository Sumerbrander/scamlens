import { describe, expect, it } from "vitest";
import { buildUrlChecks, confidenceFor, trustScore, UrlEvidence } from "@/lib/trust";

const base: UrlEvidence = {
  signals: [], level: "low", site: { domain: "example.com" }, threatSourcesChecked: ["OpenPhish"],
  pageLoaded: true, sensitiveFields: [], redirects: 0, isShortener: false, download: false,
};

describe("trust score and confidence", () => {
  it("official sites score high with high confidence", () => {
    const e = { ...base, site: { domain: "gtbank.com", officialOf: "GTBank", https: { valid: true } } };
    const checks = buildUrlChecks(e);
    expect(trustScore(e, 0)).toBeGreaterThanOrEqual(90);
    expect(confidenceFor(e, checks).confidence).toBe("high");
  });
  it("old unknown site: good score, high confidence only with full evidence", () => {
    const e = { ...base, site: { domain: "nairaland.com", ageDays: 6000, https: { valid: true } } };
    expect(trustScore(e, 0)).toBeGreaterThanOrEqual(80);
    expect(confidenceFor(e, buildUrlChecks(e)).confidence).toBe("high");
  });
  it("unknown new-ish site with missing evidence: medium or low confidence, never 100", () => {
    const e = { ...base, pageLoaded: false, site: { domain: "x.com.ng" } };
    const t = trustScore(e, 0);
    expect(t).toBeLessThan(100);
    expect(confidenceFor(e, buildUrlChecks(e)).confidence).toBe("low");
  });
  it("high risk is capped at 20 and decisive evidence gives high confidence", () => {
    const e: UrlEvidence = { ...base, level: "high", threatHit: "OpenPhish", signals: [{ id: "threat_list_url", weight: 80, severity: "critical", text: "x" }] };
    expect(trustScore(e, 80)).toBeLessThanOrEqual(20);
    expect(confidenceFor(e, buildUrlChecks(e)).confidence).toBe("high");
    expect(buildUrlChecks(e).find((c) => c.id === "lists")?.status).toBe("fail");
  });
});

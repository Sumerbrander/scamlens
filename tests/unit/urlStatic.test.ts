import { describe, expect, it } from "vitest";
import { analyseUrlStatic } from "@/lib/urlHeuristics";
import { scoreSignals } from "@/lib/score";

const level = (u: string) => scoreSignals(analyseUrlStatic(u).signals).level;

describe("static URL analysis", () => {
  it("rates obvious bank phish high", () => {
    expect(level("http://gtbank-verify-account.xyz/login")).toBe("high");
    expect(level("https://zenithbank.com.secure-update.top/bvn")).toBe("high");
  });
  it("rates official bank pages low", () => {
    expect(level("https://ibank.gtbank.com/ibank3/login")).toBe("low");
    expect(level("https://www.cbn.gov.ng/")).toBe("low");
  });
  it("flags IP links and @ tricks", () => {
    const ids = analyseUrlStatic("http://user@185.12.3.4/login").signals.map((s) => s.id);
    expect(ids).toEqual(expect.arrayContaining(["ip_host", "userinfo"]));
  });
  it("flags apk downloads", () => {
    expect(level("https://get-free-data.site/mtn-bonus.apk")).toBe("high");
  });
  it("notes free hosting", () => {
    expect(analyseUrlStatic("https://cbn-grant-portal.netlify.app/").signals.map((s) => s.id)).toEqual(expect.arrayContaining(["free_host", "lookalike"]));
  });
});

describe("throwaway free-hosting pages", () => {
  it("spots machine-generated subdomains on free hosts", () => {
    for (const u of ["http://f4bq1-00t-ovkn-e0gwl-08122026-aa.pages.dev", "http://qeltrazoventhis-morquendolarium-plavexorinthius-zuntharix.pages.dev", "http://abc-13.zitalaisha6y7709ing9.workers.dev"]) {
      const ids = analyseUrlStatic(u).signals.map((s) => s.id);
      expect(ids, u).toContain("random_subdomain");
      expect(level(u), u).not.toBe("low");
    }
  });
  it("leaves ordinary free-hosted project names alone", () => {
    for (const u of ["https://my-portfolio.netlify.app", "https://ade-photos.pages.dev", "https://docs-site.github.io"]) {
      expect(analyseUrlStatic(u).signals.map((s) => s.id), u).not.toContain("random_subdomain");
    }
  });
});

import { csvOnlineUrls } from "@/lib/urlhausFeed";
describe("URLhaus CSV", () => {
  it("keeps only online URLs", () => {
    const csv = '# header\n"1","2026-12-09 10:00:00","http://bad.example/x.exe","online","2026","malware_download","exe","https://urlhaus.abuse.ch/url/1/","me"\n"2","2026-12-09","http://old.example/","offline","","x","","",""\n';
    expect(csvOnlineUrls(csv)).toEqual(["http://bad.example/x.exe"]);
  });
});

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

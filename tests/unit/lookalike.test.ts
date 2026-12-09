import { describe, expect, it } from "vitest";
import { checkLookalike, editDistance, skeleton } from "@/lib/lookalike";

describe("lookalike", () => {
  it("recognises official domains", () => {
    expect(checkLookalike("www.gtbank.com").official?.name).toMatch(/GTBank/);
    expect(checkLookalike("ibank.zenithbank.com").official?.name).toBe("Zenith Bank");
    expect(checkLookalike("cbn.gov.ng").official?.name).toMatch(/Central Bank/);
  });
  it("flags brand keyword on unrelated domain", () => {
    const r = checkLookalike("gtbank-verify.xyz");
    expect(r.impersonates?.name).toMatch(/GTBank/);
    expect(r.method).toBe("keyword");
  });
  it("flags brand in subdomain of unrelated domain", () => {
    const r = checkLookalike("zenithbank.com.secure-login.top");
    expect(r.impersonates?.name).toBe("Zenith Bank");
  });
  it("flags rn-for-m and digit swaps", () => {
    expect(checkLookalike("rnoniepoint.com").impersonates?.name).toBe("Moniepoint");
    expect(checkLookalike("faceb00k.com").impersonates?.name).toMatch(/Facebook/);
    expect(checkLookalike("0pay.ng").impersonates?.name).toBe("OPay");
  });
  it("flags Cyrillic homoglyphs via punycode", () => {
    // "pаypal.com" with Cyrillic а
    const host = new URL("https://pаypal.com").hostname;
    const r = checkLookalike(host);
    expect(r.usesPunycode).toBe(true);
    expect(r.impersonates?.name).toBe("PayPal");
  });
  it("flags one-letter typos of long names", () => {
    expect(checkLookalike("flutterwave.co").official).toBeUndefined();
    expect(checkLookalike("flutterwawe.com").impersonates?.name).toBe("Flutterwave");
  });
  it("does not flag ordinary words containing short brand names", () => {
    for (const h of ["global-news.com", "startups.ng", "pineapple.com", "nubank.com.br", "punchng.com", "nairaland.com", "github.com"]) {
      expect(checkLookalike(h).impersonates, h).toBeUndefined();
    }
  });
  it("skeleton and editDistance basics", () => {
    expect(skeleton("rnicrosoft")).toBe(skeleton("microsoft"));
    expect(editDistance("kitten", "sitting")).toBe(3);
  });
});

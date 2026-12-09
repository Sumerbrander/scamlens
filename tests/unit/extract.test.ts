import { describe, expect, it } from "vitest";
import { extract } from "@/lib/extract";

describe("extract", () => {
  it("finds scheme links and strips trailing punctuation", () => {
    const r = extract("Click https://example.com/a?b=1). Now!");
    expect(r.urls).toEqual(["https://example.com/a?b=1"]);
  });
  it("finds www and bare domains", () => {
    const r = extract("visit www.gtbank-update.com or gtbank-verify.xyz/login today");
    expect(r.urls).toContain("http://www.gtbank-update.com/");
    expect(r.urls).toContain("http://gtbank-verify.xyz/login");
  });
  it("finds shortened links without scheme", () => {
    expect(extract("go to bit.ly/3abcXYZ now").urls).toEqual(["http://bit.ly/3abcXYZ"]);
  });
  it("defangs hxxp links", () => {
    expect(extract("hxxps://bad.example.com/x").urls).toEqual(["https://bad.example.com/x"]);
  });
  it("does not treat the domain part of an email as a link", () => {
    const r = extract("Email support@zenithbank.com for help");
    expect(r.urls).toEqual([]);
    expect(r.emails).toEqual(["support@zenithbank.com"]);
  });
  it("finds Nigerian phone numbers in different formats", () => {
    const r = extract("Call 08031234567 or +234 803 123 4568 or 234-701-234-5678");
    expect(r.phones.sort()).toEqual(["08031234567", "08031234568", "07012345678"].sort());
  });
  it("finds 10-digit account numbers but not phone numbers", () => {
    const r = extract("Pay into 0123456789 (Access Bank) and call 08031234567");
    expect(r.accountNumbers).toEqual(["0123456789"]);
    expect(r.phones).toEqual(["08031234567"]);
  });
  it("ignores ordinary sentences", () => {
    expect(extract("I will see you tomorrow at the market.").urls).toEqual([]);
  });
});

import { describe, expect, it } from "vitest";
import { scanText } from "@/lib/textPatterns";
import { scoreSignals } from "@/lib/score";

const ctx = { hasAccountNumber: false, hasLink: false };
const ids = (t: string, c = ctx) => scanText(t, c).map((s) => s.id);

describe("message patterns", () => {
  it("catches requests for OTP/BVN", () => {
    expect(ids("Kindly send the OTP sent to your phone to verify your account")).toContain("asks_secrets");
  });
  it("does not flag bank safety tips", () => {
    expect(ids("Never share your OTP, PIN or BVN with anyone. GTBank will never ask for them.")).not.toContain("asks_secrets");
  });
  it("catches wrong-transfer scam", () => {
    const r = scanText("I mistakenly sent 20k to your account, please refund", { hasAccountNumber: true, hasLink: false });
    expect(scoreSignals(r).level).toBe("high");
  });
  it("catches investment scheme", () => {
    expect(ids("Invest 50k and get guaranteed returns of 30% weekly. Double your money!")).toContain("investment_scam");
  });
  it("catches advance fee", () => {
    expect(ids("Your loan of N500,000 is approved. Pay processing fee of N5,000 to release it")).toEqual(expect.arrayContaining(["upfront_fee", "loan_scam"]));
  });
  it("keeps an ordinary message low", () => {
    const r = scanText("Hi mum, I'll be home by 7pm. Please keep some rice for me.", ctx);
    expect(scoreSignals(r).level).toBe("low");
  });
});

describe("message patterns: regressions from evals", () => {
  it("catches 'send the code we sent you'", () => {
    expect(ids("Send the 6-digit code we sent you to verify your account.")).toContain("asks_secrets");
  });
  it("catches 'by error' wrong transfer", () => {
    expect(ids("I sent N70,000 to your Palmpay by error, kindly refund")).toContain("wrong_transfer");
  });
  it("catches emergency money requests", () => {
    expect(ids("I'm stranded at the airport, please send N30,000")).toContain("emergency_money");
  });
});

it("catches 'your BVN is blocked'", () => {
  expect(ids("Your BVN is blocked, verify now")).toContain("account_threat");
});

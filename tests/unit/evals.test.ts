// Offline eval: static URL analysis on legitimate sites, and message patterns on
// labelled scam / genuine messages. Targets from the playbook:
// catch ≥90% of scams, flag ≤2% of legitimate links.
import { describe, expect, it } from "vitest";
import fs from "node:fs";
import path from "node:path";
import { analyseUrlStatic } from "@/lib/urlHeuristics";
import { scanText } from "@/lib/textPatterns";
import { extract } from "@/lib/extract";
import { maxLevel, scoreSignals } from "@/lib/score";
import type { RiskLevel } from "@/lib/types";

const root = path.resolve(import.meta.dirname, "../../evals");

function offlineLevel(text: string): RiskLevel {
  const ex = extract(text);
  const levels = ex.urls.map((u) => scoreSignals(analyseUrlStatic(u).signals).level);
  const msg = scanText(text, { hasAccountNumber: ex.accountNumbers.length > 0, hasLink: ex.urls.length > 0 });
  if (msg.length) levels.push(scoreSignals(msg).level);
  return levels.length ? maxLevel(levels) : "low";
}

describe("evals (offline)", () => {
  it("flags at most 2% of legitimate links", () => {
    const urls = fs.readFileSync(path.join(root, "legit-domains.txt"), "utf8").split("\n").filter(Boolean);
    const flagged = urls.filter((u) => scoreSignals(analyseUrlStatic(u).signals).level !== "low");
    console.log(`legit links flagged: ${flagged.length}/${urls.length}`, flagged);
    expect(flagged.length / urls.length).toBeLessThanOrEqual(0.02);
  });

  it("catches at least 90% of scam messages and flags at most 10% of genuine ones", () => {
    const data = JSON.parse(fs.readFileSync(path.join(root, "messages.json"), "utf8")) as { scam: string[]; genuine: string[] };
    const missed = data.scam.filter((m) => offlineLevel(m) === "low");
    const falseAlarms = data.genuine.filter((m) => offlineLevel(m) !== "low");
    console.log(`scams caught: ${data.scam.length - missed.length}/${data.scam.length}`, missed);
    console.log(`genuine flagged: ${falseAlarms.length}/${data.genuine.length}`, falseAlarms);
    expect(missed.length / data.scam.length).toBeLessThanOrEqual(0.1);
    expect(falseAlarms.length / data.genuine.length).toBeLessThanOrEqual(0.1);
  });
});

import { RiskLevel, Signal } from "./types";

// Any one of these is enough for "high" on its own.
const DECISIVE = new Set(["threat_list_url", "lookalike", "secrets_on_unofficial", "asks_secrets", "download_link", "download_served", "wrong_transfer", "provider_warning"]);

export function scoreSignals(signals: Signal[]): { score: number; level: RiskLevel } {
  const score = Math.max(0, Math.min(100, signals.reduce((s, x) => s + x.weight, 0)));
  const decisive = signals.some((s) => DECISIVE.has(s.id));
  const official = signals.some((s) => s.id === "official_domain");
  let level: RiskLevel;
  if (decisive || score >= 55) level = "high";
  else if (score >= 25) level = "suspicious";
  else level = "low";
  // Official domain with nothing alarming: keep it low even if it has e.g. "login" in the path.
  if (official && !decisive && score < 55) level = score >= 40 ? "suspicious" : "low";
  return { score, level };
}

export function sortSignals(signals: Signal[]): Signal[] {
  const rank = { critical: 0, warning: 1, info: 2, good: 3 } as const;
  return [...signals].sort((a, b) => rank[a.severity] - rank[b.severity] || b.weight - a.weight);
}

export function maxLevel(levels: RiskLevel[]): RiskLevel {
  if (levels.includes("high")) return "high";
  if (levels.includes("suspicious")) return "suspicious";
  return "low";
}

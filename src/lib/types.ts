export type Severity = "good" | "info" | "warning" | "critical";

export interface Signal {
  id: string;
  weight: number; // positive = more risky, negative = reassuring
  severity: Severity;
  text: string; // plain-English reason shown to the user
}

export type RiskLevel = "low" | "suspicious" | "high";

export type CheckStatus = "pass" | "warn" | "fail" | "unknown";

/** One row of the "What we checked" list. */
export interface CheckItem {
  id: string;
  label: string;
  status: CheckStatus;
  detail: string;
}

export type Confidence = "high" | "medium" | "low";

export interface SiteDetails {
  domain: string;
  finalHost?: string;
  registeredOn?: string;
  expiresOn?: string;
  ageDays?: number;
  ageSource?: string;
  registrar?: string;
  registrantCountry?: string;
  hostingNetwork?: string;
  hostingCountry?: string;
  ip?: string;
  https?: { valid: boolean; issuer?: string; validTo?: string; daysOld?: number };
  officialOf?: string;
  freeHosting?: boolean;
}

export interface UrlReport {
  inputUrl: string;
  finalUrl?: string;
  redirectChain: string[];
  hostname: string;
  registrable: string;
  domainAgeDays?: number;
  pageTitle?: string;
  fetchError?: string;
  signals: Signal[];
  level: RiskLevel;
  score: number;
  trustScore: number; // 0-100, higher = more trustworthy
  confidence: Confidence;
  confidenceReason: string;
  checks: CheckItem[];
  site: SiteDetails;
}

export interface CheckReport {
  trustScore: number;
  confidence: Confidence;
  confidenceReason: string;
  checks: CheckItem[];
  level: RiskLevel;
  score: number;
  headline: string;
  summary: string;
  reasons: Signal[];
  whatToDo: string[];
  urls: UrlReport[];
  phones: string[];
  accountNumbers: string[];
  emails: string[];
  aiWritten: boolean;
  checkedAt: string;
}

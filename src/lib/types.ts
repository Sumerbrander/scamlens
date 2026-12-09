export type Severity = "good" | "info" | "warning" | "critical";

export interface Signal {
  id: string;
  weight: number; // positive = more risky, negative = reassuring
  severity: Severity;
  text: string; // plain-English reason shown to the user
}

export type RiskLevel = "low" | "suspicious" | "high";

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
}

export interface CheckReport {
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

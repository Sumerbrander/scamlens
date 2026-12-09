// Scam-message patterns common in Nigeria (SMS, WhatsApp, email). Each rule is
// a set of regexes; a rule fires once if any regex matches.

import { Signal } from "./types";

interface Rule {
  id: string;
  weight: number;
  severity: Signal["severity"];
  patterns: RegExp[];
  text: string;
  negatable?: boolean; // ignore matches preceded by "never", "do not"... (bank safety tips)
}

const RULES: Rule[] = [
  {
    id: "asks_secrets", weight: 40, severity: "critical",
    patterns: [
      /\b(send|share|provide|enter|confirm|forward|give|reply with|update)\b[^.\n]{0,40}\b(bvn|otp|pin|password|cvv|card details|card number|atm card|token|login details|one[- ]time)/i,
      /\b(bvn|otp|pin|cvv|password)\b[^.\n]{0,30}\b(to|for)\b[^.\n]{0,20}\b(verify|verification|unlock|reactivate|activate|update|continue)/i,
      /\b(send|share|forward|give|tell|reply with)\b[^.\n]{0,20}\b(\d[- ]?digit\s+)?(code|verification code)\b[^.\n]{0,30}\b(sent|received|texted)\b/i,
    ],
    negatable: true,
    text: "It asks for your BVN, PIN, OTP, password or card details. No real bank, telco or government agency will ever ask for these by message or link.",
  },
  {
    id: "account_threat", weight: 25, severity: "warning",
    patterns: [
      /\b(account|line|sim|card|wallet|profile|bvn|nin)\b[^.\n]{0,40}\b(will be|has been|is|have been)\b[^.\n]{0,20}\b(blocked|suspended|restricted|deactivated|frozen|barred|closed|disabled|locked)/i,
      /\b(blocked|suspended|restricted|deactivated|frozen|barred)\b[^.\n]{0,30}\b(account|line|sim|bvn|card)/i,
    ],
    text: "It threatens that your account, card or SIM will be blocked. Scammers use fear to make you act before you think.",
  },
  {
    id: "urgency", weight: 12, severity: "info",
    patterns: [
      /\b(within|in the next)\s+\d+\s*(hours?|hrs?|minutes?|mins?)\b/i,
      /\b(urgent(ly)?|immediately|right now|asap|final (notice|warning|reminder)|last chance|act now|today only|expires? (today|soon))\b/i,
    ],
    text: "It pushes you to act fast, a classic pressure tactic.",
  },
  {
    id: "wrong_transfer", weight: 35, severity: "critical",
    patterns: [
      /\b(sent|transferred|credited|paid)\b[^.\n]{0,40}\b(by mistake|mistakenly|in error|by error|wrongly|erroneously)\b/i,
      /\b(mistakenly|wrongly|erroneously)\b[^.\n]{0,40}\b(sent|transferred|credited)\b/i,
      /\bplease (help me )?(refund|return|reverse|send (it|the money) back)\b/i,
    ],
    text: "It claims money was sent to you by mistake and asks you to send it back. Check your real balance in your bank app first: the \"credit alert\" is usually fake, or the money came from a stolen account.",
  },
  {
    id: "fake_alert", weight: 15, severity: "warning",
    patterns: [/\b(credit alert|cr alert|acct?:?\s*\*{0,}\d|amt:?\s*(ngn|₦|n|usd|\$|£|€|gbp|eur|kes|ghs|zar)\s?[\d,]+|avail(able)? bal)/i],
    text: "It looks like a bank credit alert. Alerts can be faked easily: only trust the balance in your bank app.",
  },
  {
    id: "authority_impersonation", weight: 20, severity: "warning",
    patterns: [
      /\b(cbn|central bank|efcc|icpc|police|dss|nimc|firs|interpol|customs|ncc|ndic|federal government|presidency)\b/i,
    ],
    text: "It mentions a government agency (CBN, EFCC, NIMC, police...). Agencies don't contact people by SMS or WhatsApp to demand money or details.",
  },
  {
    id: "prize", weight: 25, severity: "warning",
    patterns: [
      /\b(you (have )?won|winner|lucky (winner|number|draw)|congratulations?|congrats)\b[^\n]{0,80}\b(prize|cash|reward|₦|naira|n\d|car|phone|bonus|gift)/i,
      /\b(claim|collect|redeem)\s+(your\s+)?(prize|reward|winnings|gift|bonus)\b/i,
      /\bfree\s+(data|airtime|recharge|\d+\s?gb)\b/i,
    ],
    text: "It says you won a prize or free gift. You can't win a draw you never entered.",
  },
  {
    id: "upfront_fee", weight: 30, severity: "critical",
    patterns: [
      /\b(pay|send|transfer)\b[^.\n]{0,40}\b(fee|charge|levy|tax)\b[^.\n]{0,40}\b(to|before|so)\b[^.\n]{0,30}\b(release|receive|claim|process|deliver|activate|unlock|clear)/i,
      /\b(processing|registration|clearance|delivery|activation|release|insurance|transfer|verification|customs)\s+fee\b/i,
    ],
    text: "It asks you to pay a small fee to receive something bigger (prize, loan, job, parcel). That is advance-fee fraud.",
  },
  {
    id: "job_scam", weight: 20, severity: "warning",
    patterns: [
      /\b(earn|make)\b[^.\n]{0,20}(₦|n|ngn|\$)\s?[\d,]+[k]?\b[^.\n]{0,20}\b(daily|per day|a day|weekly|per week)/i,
      /\b(work from home|part[- ]time job|no experience (needed|required)|like and (earn|get paid)|task(s)? (and|to) earn)\b/i,
    ],
    text: "It offers easy money for simple online tasks. These \"jobs\" end with you paying to unlock your earnings.",
  },
  {
    id: "loan_scam", weight: 20, severity: "warning",
    patterns: [/\b(loan|credit)\b[^.\n]{0,40}\b(approved|without collateral|no collateral|instant|disbursed)\b/i],
    text: "It offers an instant or pre-approved loan. Fake lenders collect a fee or your details and disappear.",
  },
  {
    id: "investment_scam", weight: 30, severity: "warning",
    patterns: [
      /\b(double|triple)\s+your\s+(money|investment|funds)\b/i,
      /\b(guaranteed|fixed|assured)\s+(returns?|profit|roi|income)\b/i,
      /\b\d{2,3}\s?%\s*(roi|returns?|profit|interest)?\s*(daily|weekly|monthly|in \d+ (days|hours|weeks))\b/i,
      /\b(forex|crypto|bitcoin|usdt|trading)\b[^.\n]{0,40}\b(profit|returns|invest)\b/i,
    ],
    text: "It promises guaranteed or very high returns. No honest investment can guarantee profit; this is how Ponzi schemes recruit.",
  },
  {
    id: "secrecy", weight: 15, severity: "warning",
    patterns: [/\b(don'?t|do not)\s+(tell|share|inform)\b[^.\n]{0,30}\b(anyone|anybody|bank|family)\b/i, /\b(keep (this|it) (confidential|secret|private))\b/i],
    text: "It asks you to keep it secret. Scammers don't want you to check with anyone.",
  },
  {
    id: "nin_sim", weight: 20, severity: "warning",
    patterns: [/\b(link|update|verify)\s+(your\s+)?(nin|bvn)\b/i, /\b(line|sim)\b[^.\n]{0,30}\b(barred|blocked|disconnected)\b/i],
    text: "It asks you to link or update your NIN or BVN. Do this only at a bank branch, the official app, or the telco's USSD code (e.g. *996#), never through a link.",
  },
  {
    id: "inheritance", weight: 25, severity: "warning",
    patterns: [/\b(next of kin|inheritance|beneficiary|unclaimed (funds|deposit)|barrister|consignment|diplomat)\b/i],
    text: "It talks about an inheritance, unclaimed funds, a consignment or a diplomat. These are well-known advance-fee scams.",
  },
  {
    id: "chat_redirect", weight: 10, severity: "info",
    patterns: [/\b(wa\.me|t\.me|chat\.whatsapp\.com|telegram)\b/i, /\b(chat|message|contact)\b[^.\n]{0,20}\b(on|via)\s+(whatsapp|telegram)\b/i],
    text: "It moves the conversation to WhatsApp or Telegram, where scammers can't be traced or reported as easily.",
  },
  {
    id: "emergency_money", weight: 20, severity: "warning",
    patterns: [/\b(stranded|stuck at|emergency|in the hospital|had an accident|been arrested|lost my (phone|wallet))\b[^\n]{0,80}\b(send|transfer|borrow)\b/i],
    text: "It's an urgent request for money from someone in trouble. Scammers pretend to be friends or family; call the person on the number you already have before sending anything.",
  },
  {
    id: "romance_military", weight: 15, severity: "info",
    patterns: [/\b(us army|soldier|peacekeeping|military doctor|oil rig|deployed (in|to))\b/i],
    text: "It mentions a soldier, oil-rig worker or overseas doctor, common romance-scam stories.",
  },
];

const NEGATION = /\b(never|not|don'?t|won'?t|will not|cannot|can'?t|nobody|no one)\b[^.\n]{0,25}$/i;

function matches(re: RegExp, text: string, negatable: boolean): boolean {
  if (!negatable) return re.test(text);
  const g = new RegExp(re.source, re.flags.includes("g") ? re.flags : re.flags + "g");
  for (const m of text.matchAll(g)) {
    const before = text.slice(Math.max(0, (m.index ?? 0) - 40), m.index ?? 0);
    if (!NEGATION.test(before)) return true;
  }
  return false;
}

export function scanText(text: string, ctx: { hasAccountNumber: boolean; hasLink: boolean }): Signal[] {
  const out: Signal[] = [];
  for (const r of RULES) {
    if (r.patterns.some((re) => matches(re, text, !!r.negatable))) {
      out.push({ id: r.id, weight: r.weight, severity: r.severity, text: r.text });
    }
  }
  if (ctx.hasAccountNumber && /\b(pay|send|transfer|deposit)\b/i.test(text)) {
    out.push({
      id: "pay_to_account", weight: 15, severity: "warning",
      text: "It asks you to pay into a personal account number. Real companies take payment through official channels in their own name.",
    });
  }
  return out;
}

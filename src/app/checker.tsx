"use client";

import { useEffect, useRef, useState } from "react";
import type { CheckItem, CheckReport, CheckStatus, Confidence, RiskLevel, Severity, UrlReport } from "@/lib/types";

const LEVEL_STYLE: Record<RiskLevel, { band: string; chip: string; label: string }> = {
  high: { band: "bg-red-700 text-white", chip: "bg-red-100 text-red-800", label: "High risk" },
  suspicious: { band: "bg-amber-400 text-amber-950", chip: "bg-amber-100 text-amber-900", label: "Suspicious" },
  low: { band: "bg-emerald-800 text-white", chip: "bg-emerald-100 text-emerald-900", label: "Low risk" },
};

const SEV_DOT: Record<Severity, string> = {
  critical: "bg-red-600",
  warning: "bg-amber-500",
  info: "bg-stone-400",
  good: "bg-emerald-600",
};

const EXAMPLES = [
  "https://gtbank-verify-account.xyz/login",
  "Your parcel is on hold at customs. Pay the $2.99 release fee within 24 hours at http://bit.ly/parcel-release or it will be returned.",
  "Hello, I mistakenly sent 450 dollars to your account. Please kindly send it back, I will give you the account details. God bless you.",
];

// Android "Share to Clickwary" opens /?title=..&text=..&url=..
function sharedFromLocation(): string {
  const sp = new URLSearchParams(window.location.search);
  const parts = ["title", "text", "url"].map((k) => sp.get(k) ?? "").filter(Boolean);
  return parts.filter((v, i) => !parts.slice(0, i).some((p) => p.includes(v))).join("\n");
}

export function Checker() {
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [report, setReport] = useState<CheckReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const resultRef = useRef<HTMLDivElement>(null);
  const ran = useRef(false);

  async function check(text = input) {
    if (!text.trim()) return;
    setLoading(true);
    setError(null);
    setReport(null);
    try {
      const r = await fetch("/api/check", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ input: text }),
      });
      const j = await r.json();
      if (!r.ok) throw new Error(j.error ?? "Something went wrong.");
      setReport(j as CheckReport);
      setTimeout(() => resultRef.current?.scrollIntoView({ behavior: "smooth", block: "start" }), 50);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Something went wrong.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (ran.current) return;
    ran.current = true;
    const shared = sharedFromLocation();
    if (shared) {
      // Reading the share-target URL can only happen in the browser, after mount.
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setInput(shared);
      window.history.replaceState(null, "", "/");
      check(shared);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return (
    <div className="mx-auto w-full max-w-xl px-4 pt-8 sm:pt-14">
      <header className="mb-6">
        <div className="flex items-center gap-2">
          <img src="/icon-192.png" alt="" width={28} height={28} className="rounded-lg" />
          <span className="text-lg font-semibold tracking-tight">Clickwary</span>
          <span className="rounded-full bg-emerald-100 px-2 py-0.5 text-[11px] font-medium text-emerald-900">Free</span>
        </div>
        <h1 className="mt-4 text-[1.7rem] font-semibold leading-tight tracking-tight sm:text-3xl">Is this link legit? Check it before you click.</h1>
        <p className="mt-2 text-[15px] leading-relaxed text-stone-600">
          Paste a suspicious link, SMS, WhatsApp message or email. In seconds you get a trust score, how sure we are, and every check we ran: scam lists, fake bank websites, website age, hidden redirects and pages that ask for your password, PIN or one-time code.
        </p>
      </header>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          check();
        }}
        className="rounded-2xl border border-stone-300 bg-white p-3 shadow-sm focus-within:border-emerald-800"
      >
        <label htmlFor="input" className="sr-only">Link or message to check</label>
        <textarea
          id="input"
          value={input}
          onChange={(e) => setInput(e.target.value)}
          rows={5}
          maxLength={5000}
          placeholder="Paste a link or the whole message here"
          className="w-full resize-y bg-transparent p-1 text-[16px] leading-relaxed outline-none placeholder:text-stone-400"
        />
        <div className="mt-2 flex items-center justify-between gap-3">
          <button
            type="button"
            onClick={async () => {
              try {
                const t = await navigator.clipboard.readText();
                if (t) setInput(t);
              } catch {
                /* clipboard blocked */
              }
            }}
            className="rounded-lg px-3 py-2 text-sm text-stone-600 hover:bg-stone-100"
          >
            Paste
          </button>
          <button
            type="submit"
            disabled={loading || !input.trim()}
            className="rounded-xl bg-emerald-900 px-5 py-2.5 text-[15px] font-medium text-white disabled:opacity-40"
          >
            {loading ? "Checking…" : "Check it"}
          </button>
        </div>
      </form>

      {!report && !loading && !error && (
        <div className="mt-5">
          <p className="mb-2 text-xs font-medium uppercase tracking-wide text-stone-500">Try an example</p>
          <div className="flex flex-col gap-2">
            {EXAMPLES.map((ex) => (
              <button
                key={ex}
                onClick={() => {
                  setInput(ex);
                  check(ex);
                }}
                className="truncate rounded-lg border border-stone-200 bg-white/60 px-3 py-2 text-left text-sm text-stone-700 hover:border-stone-400"
              >
                {ex}
              </button>
            ))}
          </div>
        </div>
      )}

      {loading && (
        <div className="mt-6 animate-pulse rounded-2xl border border-stone-200 bg-white p-5 text-sm text-stone-600" aria-live="polite">
          Following the link, checking scam lists and reading the page. This takes up to 20 seconds…
        </div>
      )}

      {error && (
        <div className="mt-6 rounded-2xl border border-red-200 bg-red-50 p-4 text-sm text-red-800" role="alert">
          {error}
        </div>
      )}

      {report && <Result report={report} refEl={resultRef} />}

    </div>
  );
}

const STATUS_ICON: Record<CheckStatus, { icon: string; cls: string; sr: string }> = {
  pass: { icon: "✓", cls: "bg-emerald-100 text-emerald-800", sr: "Passed" },
  warn: { icon: "!", cls: "bg-amber-100 text-amber-900", sr: "Warning" },
  fail: { icon: "✕", cls: "bg-red-100 text-red-800", sr: "Failed" },
  unknown: { icon: "?", cls: "bg-stone-200 text-stone-600", sr: "Couldn't check" },
};

const CONF_LABEL: Record<Confidence, string> = { high: "High confidence", medium: "Medium confidence", low: "Low confidence" };

function TrustMeter({ score, level }: { score: number; level: RiskLevel }) {
  const bar = level === "high" ? "bg-red-600" : level === "suspicious" ? "bg-amber-500" : "bg-emerald-600";
  return (
    <div>
      <div className="flex items-baseline gap-1">
        <span className="text-4xl font-semibold tabular-nums">{score}</span>
        <span className="text-sm text-stone-500">/ 100</span>
      </div>
      <div className="mt-1 text-xs font-medium uppercase tracking-wide text-stone-500">Trust score</div>
      <div className="mt-2 h-2 w-full overflow-hidden rounded-full bg-stone-200" role="meter" aria-valuenow={score} aria-valuemin={0} aria-valuemax={100} aria-label="Trust score">
        <div className={`h-full ${bar}`} style={{ width: `${Math.max(3, score)}%` }} />
      </div>
    </div>
  );
}

function ConfidenceBox({ confidence, reason }: { confidence: Confidence; reason: string }) {
  const dots = confidence === "high" ? 3 : confidence === "medium" ? 2 : 1;
  return (
    <div>
      <div className="flex items-center gap-1.5" aria-hidden>
        {[1, 2, 3].map((i) => (
          <span key={i} className={`h-2.5 w-6 rounded-full ${i <= dots ? "bg-stone-800" : "bg-stone-200"}`} />
        ))}
      </div>
      <div className="mt-2 text-sm font-semibold">{CONF_LABEL[confidence]}</div>
      <p className="mt-0.5 text-[13px] leading-snug text-stone-600">{reason}</p>
    </div>
  );
}

function Checks({ checks }: { checks: CheckItem[] }) {
  const passed = checks.filter((c) => c.status === "pass").length;
  return (
    <div>
      <h3 className="mb-2 flex items-baseline justify-between text-sm font-semibold">
        <span>What we checked</span>
        <span className="text-xs font-normal text-stone-500">{passed} of {checks.length} passed</span>
      </h3>
      <ul className="divide-y divide-stone-100 rounded-xl border border-stone-200">
        {checks.map((c) => {
          const st = STATUS_ICON[c.status];
          return (
            <li key={c.id} className="flex gap-3 px-3 py-2.5">
              <span className={`mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full text-[13px] font-bold ${st.cls}`}>
                <span aria-hidden>{st.icon}</span>
                <span className="sr-only">{st.sr}</span>
              </span>
              <div className="min-w-0">
                <div className="text-[14px] font-medium">{c.label}</div>
                <div className="text-[13px] leading-snug text-stone-600">{c.detail}</div>
              </div>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function fmtAge(d?: number) {
  if (d === undefined) return undefined;
  if (d < 60) return `${d} days`;
  if (d < 730) return `${Math.round(d / 30)} months`;
  return `${Math.floor(d / 365)} years`;
}

function SiteCard({ u }: { u: UrlReport }) {
  const s = u.site;
  const rows: Array<[string, string | undefined]> = [
    ["Website", s.finalHost ?? u.hostname],
    ["Official site of", s.officialOf],
    ["Opened link", u.inputUrl],
    ["Ends up at", u.finalUrl && u.finalUrl !== u.inputUrl ? u.finalUrl : undefined],
    ["Redirect jumps", u.redirectChain.length > 1 ? String(u.redirectChain.length - 1) : undefined],
    ["Page title", u.pageTitle],
    ["Age", s.freeHosting ? "Unknown (free hosting)" : fmtAge(s.ageDays)],
    ["Registered on", s.registeredOn],
    ["Expires on", s.expiresOn],
    ["Registrar", s.registrar],
    ["Owner country", s.registrantCountry],
    ["Hosted by", s.hostingNetwork ? `${s.hostingNetwork}${s.hostingCountry ? ` (${s.hostingCountry})` : ""}` : undefined],
    ["Server IP", s.ip],
    ["HTTPS certificate", s.https ? `${s.https.valid ? "Valid" : "Invalid"}${s.https.issuer ? `, issued by ${s.https.issuer}` : ""}${s.https.validTo ? `, until ${s.https.validTo}` : ""}` : undefined],
  ];
  return (
    <details className="rounded-xl bg-stone-50 p-3 text-sm" open>
      <summary className="cursor-pointer font-semibold">About this website</summary>
      <dl className="mt-2 grid grid-cols-[8.5rem_1fr] gap-x-2 gap-y-1.5 text-[13px]">
        {rows
          .filter(([, v]) => v)
          .map(([k, v]) => (
            <div key={k} className="contents">
              <dt className="text-stone-500">{k}</dt>
              <dd className="break-all">{v}</dd>
            </div>
          ))}
      </dl>
    </details>
  );
}

function Result({ report, refEl }: { report: CheckReport; refEl: React.RefObject<HTMLDivElement | null> }) {
  const st = LEVEL_STYLE[report.level];
  const [showAll, setShowAll] = useState(false);
  const reasons = report.reasons.filter((r) => r.id !== "fetch_error" || report.reasons.length === 1);
  const shown = showAll ? reasons : reasons.slice(0, 4);

  const shareText =
    `Clickwary check: ${st.label.toUpperCase()} (trust score ${report.trustScore}/100, ${CONF_LABEL[report.confidence].toLowerCase()})\n${report.summary}\n\n` +
    report.whatToDo.slice(0, 3).map((w) => `• ${w}`).join("\n") +
    (typeof window !== "undefined" ? `\n\nCheck any link free: ${window.location.origin}` : "");

  return (
    <section ref={refEl} className="mt-6 scroll-mt-4 overflow-hidden rounded-2xl border border-stone-200 bg-white shadow-sm" aria-live="polite">
      <div className={`px-5 py-4 ${st.band}`}>
        <p className="text-xs font-semibold uppercase tracking-widest opacity-80">{st.label}</p>
        <h2 className="mt-1 text-xl font-semibold leading-snug">{report.headline}</h2>
      </div>
      <div className="space-y-5 p-5">
        <div className="grid grid-cols-2 gap-5 rounded-xl border border-stone-200 p-4">
          <TrustMeter score={report.trustScore} level={report.level} />
          <ConfidenceBox confidence={report.confidence} reason={report.confidenceReason} />
        </div>

        <p className="text-[15px] leading-relaxed">{report.summary}</p>

        {report.checks.length > 0 && <Checks checks={report.checks} />}

        {reasons.length > 0 && (
          <div>
            <h3 className="mb-2 text-sm font-semibold">Why we rated it this way</h3>
            <ul className="space-y-2">
              {shown.map((r, i) => (
                <li key={r.id + i} className="flex gap-2.5 text-[14px] leading-relaxed text-stone-700">
                  <span className={`mt-2 h-2 w-2 shrink-0 rounded-full ${SEV_DOT[r.severity]}`} aria-hidden />
                  <span>{r.text}</span>
                </li>
              ))}
            </ul>
            {reasons.length > 4 && (
              <button onClick={() => setShowAll(!showAll)} className="mt-2 text-sm text-emerald-900 underline">
                {showAll ? "Show fewer" : `Show all ${reasons.length} reasons`}
              </button>
            )}
          </div>
        )}

        <div>
          <h3 className="mb-2 text-sm font-semibold">What to do</h3>
          <ol className="list-decimal space-y-1.5 pl-5 text-[14px] leading-relaxed text-stone-700">
            {report.whatToDo.map((w) => (
              <li key={w}>{w}</li>
            ))}
          </ol>
        </div>

        {report.urls.map((u) => (
          <SiteCard key={u.inputUrl} u={u} />
        ))}

        {(report.phones.length > 0 || report.accountNumbers.length > 0) && (
          <p className="text-[13px] text-stone-600">
            Found in the message:{" "}
            {[...report.phones.map((p) => `phone ${p}`), ...report.accountNumbers.map((a) => `account no. ${a}`)].join(", ")}.
            Don&apos;t call or pay these until you&apos;ve confirmed them through an official channel.
          </p>
        )}

        <div className="flex flex-wrap gap-2 pt-1">
          <a
            href={`https://wa.me/?text=${encodeURIComponent(shareText)}`}
            target="_blank"
            rel="noopener noreferrer"
            className="rounded-xl bg-[#1f7a4d] px-4 py-2 text-sm font-medium text-white"
          >
            Share result on WhatsApp
          </a>
          <button onClick={() => navigator.clipboard?.writeText(shareText)} className="rounded-xl border border-stone-300 px-4 py-2 text-sm">
            Copy result
          </button>
        </div>
        <p className="text-[11px] leading-relaxed text-stone-400">
          Checked {new Date(report.checkedAt).toLocaleString()}. The trust score is an estimate from the checks above, not a guarantee.
          {report.aiWritten ? " Summary written with Claude from these checks." : ""}
        </p>
      </div>
    </section>
  );
}

"use client";

import { useEffect, useRef, useState } from "react";
import type { CheckReport, RiskLevel, Severity } from "@/lib/types";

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
  "Dear customer, your BVN has been blocked. Click http://bit.ly/cbn-unlock and enter your OTP within 24 hours to avoid permanent restriction.",
  "Hello, I mistakenly sent ₦45,000 to your account. Please kindly send it back to 0123456789 Access Bank. God bless you.",
];

// Android "Share to ScamLens" opens /?title=..&text=..&url=..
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
    <main className="mx-auto w-full max-w-xl px-4 pb-16 pt-8 sm:pt-14">
      <header className="mb-6">
        <div className="flex items-center gap-2">
          <img src="/icon-192.png" alt="" width={32} height={32} className="rounded-lg" />
          <h1 className="text-2xl font-semibold tracking-tight">ScamLens</h1>
        </div>
        <p className="mt-2 text-[15px] leading-relaxed text-stone-600">
          Got a link, SMS, WhatsApp message or email that feels off? Paste it here and see the warning signs before you click, pay or reply.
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

      <footer className="mt-12 text-xs leading-relaxed text-stone-500">
        ScamLens gives a risk estimate, not a guarantee. It never calls anything &quot;safe&quot;. Your message text is checked and then discarded; it isn&apos;t stored.
        Threat data: URLhaus (abuse.ch), OpenPhish community feed, RDAP and crt.sh.
      </footer>
    </main>
  );
}

function Result({ report, refEl }: { report: CheckReport; refEl: React.RefObject<HTMLDivElement | null> }) {
  const st = LEVEL_STYLE[report.level];
  const [showAll, setShowAll] = useState(false);
  const reasons = report.reasons.filter((r) => r.id !== "fetch_error" || report.reasons.length === 1);
  const shown = showAll ? reasons : reasons.slice(0, 5);

  const shareText =
    `ScamLens check: ${st.label.toUpperCase()}\n${report.summary}\n\n` +
    report.whatToDo.slice(0, 3).map((w) => `• ${w}`).join("\n") +
    (typeof window !== "undefined" ? `\n\nCheck yours: ${window.location.origin}` : "");

  return (
    <section ref={refEl} className="mt-6 scroll-mt-4 overflow-hidden rounded-2xl border border-stone-200 bg-white shadow-sm" aria-live="polite">
      <div className={`px-5 py-4 ${st.band}`}>
        <p className="text-xs font-semibold uppercase tracking-widest opacity-80">{st.label}</p>
        <h2 className="mt-1 text-xl font-semibold leading-snug">{report.headline}</h2>
      </div>
      <div className="space-y-5 p-5">
        <p className="text-[15px] leading-relaxed">{report.summary}</p>

        {reasons.length > 0 && (
          <div>
            <h3 className="mb-2 text-sm font-semibold">Why</h3>
            <ul className="space-y-2">
              {shown.map((r, i) => (
                <li key={r.id + i} className="flex gap-2.5 text-[14px] leading-relaxed text-stone-700">
                  <span className={`mt-2 h-2 w-2 shrink-0 rounded-full ${SEV_DOT[r.severity]}`} aria-hidden />
                  <span>{r.text}</span>
                </li>
              ))}
            </ul>
            {reasons.length > 5 && (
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

        {report.urls.length > 0 && (
          <details className="rounded-xl bg-stone-50 p-3 text-sm">
            <summary className="cursor-pointer font-medium">Link details</summary>
            <div className="mt-2 space-y-3">
              {report.urls.map((u) => (
                <dl key={u.inputUrl} className="grid grid-cols-[7rem_1fr] gap-x-2 gap-y-1 break-all text-[13px]">
                  <dt className="text-stone-500">Link</dt>
                  <dd className="font-mono">{u.inputUrl}</dd>
                  {u.finalUrl && u.finalUrl !== u.inputUrl && (
                    <>
                      <dt className="text-stone-500">Ends up at</dt>
                      <dd className="font-mono">{u.finalUrl}</dd>
                    </>
                  )}
                  {u.redirectChain.length > 1 && (
                    <>
                      <dt className="text-stone-500">Jumps</dt>
                      <dd>{u.redirectChain.length - 1}</dd>
                    </>
                  )}
                  {u.pageTitle && (
                    <>
                      <dt className="text-stone-500">Page title</dt>
                      <dd>{u.pageTitle}</dd>
                    </>
                  )}
                  {u.domainAgeDays !== undefined && (
                    <>
                      <dt className="text-stone-500">Domain age</dt>
                      <dd>{u.domainAgeDays < 60 ? `${u.domainAgeDays} days` : `${Math.round(u.domainAgeDays / 30)} months`}</dd>
                    </>
                  )}
                  <dt className="text-stone-500">Rating</dt>
                  <dd>
                    <span className={`rounded px-1.5 py-0.5 text-xs ${LEVEL_STYLE[u.level].chip}`}>{LEVEL_STYLE[u.level].label}</span>
                  </dd>
                </dl>
              ))}
            </div>
          </details>
        )}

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
          <button
            onClick={() => navigator.clipboard?.writeText(shareText)}
            className="rounded-xl border border-stone-300 px-4 py-2 text-sm"
          >
            Copy result
          </button>
        </div>
        {report.aiWritten && <p className="text-[11px] text-stone-400">Summary written with Claude from the signals above.</p>}
      </div>
    </section>
  );
}

// Live eval: how many current phishing URLs does ScamLens catch WITHOUT the
// blocklists (i.e. from lookalike, page, domain-age signals alone)?
// Usage: node evals/live-phish.mjs https://linkverdict.netlify.app 30
const base = process.argv[2] ?? "http://localhost:3000";
const n = Number(process.argv[3] ?? 30);
const health = await (await fetch(`${base}/api/health?samples=${n}`)).json();
const urls = [...health.openphish.sample, ...health.urlhaus.sample];
let caught = 0;
const misses = [];
for (const u of urls) {
  const r = await fetch(`${base}/api/check`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ input: u, skipThreatLists: true }),
  });
  if (r.status === 429) { await new Promise((s) => setTimeout(s, 61_000)); continue; }
  const j = await r.json();
  if (j.level !== "low") caught++;
  else misses.push({ u, reasons: j.reasons?.map((x) => x.id), err: j.urls?.[0]?.fetchError, title: j.urls?.[0]?.pageTitle });
  await new Promise((s) => setTimeout(s, 6500)); // stay under the 10/min limit
}
console.log(`caught without blocklists: ${caught}/${urls.length - 0}`);
console.log(JSON.stringify(misses, null, 1));

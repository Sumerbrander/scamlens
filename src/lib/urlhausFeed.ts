import { getStore } from "@netlify/blobs";
// URLhaus (abuse.ch) export: the key goes in the path, and recent.csv lists
// recently added URLs with their status. The file is too slow to download
// inside a user's request, so a scheduled function refreshes it into
// Netlify Blobs and requests read the stored list.

export const URLHAUS_BLOB_STORE = "threat-feeds";
export const URLHAUS_BLOB_KEY = "urlhaus-online";

export function urlhausExportUrl(key: string) {
  return `https://urlhaus-api.abuse.ch/v2/files/exports/${encodeURIComponent(key.trim())}/recent.csv`;
}

// URLhaus CSV rows: "id","dateadded","url","url_status",... Keep online URLs only.
export function csvOnlineUrls(text: string): string[] {
  const out: string[] = [];
  for (const line of text.split("\n")) {
    if (!line || line.startsWith("#")) continue;
    const cols = [...line.matchAll(/"((?:[^"]|"")*)"/g)].map((m) => m[1].replace(/""/g, '"'));
    if (cols.length >= 4 && cols[3] === "online") out.push(cols[2]);
  }
  return out;
}

export interface StoredFeed {
  fetchedAt: string;
  urls: string[];
  error?: string;
}

// Download the export and store the online URLs. minAgeMs skips the download
// when the stored copy is newer than that (abuse.ch asks for at most every 5 min).
export async function refreshUrlhaus(minAgeMs = 0) {
  const key = process.env.URLHAUS_AUTH_KEY;
  if (!key) return new Response("no key", { status: 200 });
  const store = getStore(URLHAUS_BLOB_STORE);
  if (minAgeMs) {
    const prev = (await store.get(URLHAUS_BLOB_KEY, { type: "json" }).catch(() => null)) as StoredFeed | null;
    const age = prev?.fetchedAt ? Date.now() - Date.parse(prev.fetchedAt) : Infinity;
    if (age < minAgeMs) return new Response(`fresh ${prev?.urls.length ?? 0}`);
  }
  try {
    // The export is ~30 MB, newest rows first. Stream it and keep only online
    // URLs, stopping before the function's 30 s limit; rows from the cut-off
    // part are old and almost all offline anyway.
    const deadline = Date.now() + 20_000;
    const r = await fetch(urlhausExportUrl(key), { headers: { "user-agent": "Clickwary/0.1" } });
    if (!r.ok || !r.body) throw new Error(`HTTP ${r.status}`);
    const urls: string[] = [];
    const decoder = new TextDecoder();
    const reader = r.body.getReader();
    let buf = "";
    let bytes = 0;
    let complete = false;
    while (Date.now() < deadline) {
      const { done, value } = await reader.read();
      if (done) {
        complete = true;
        break;
      }
      bytes += value.length;
      buf += decoder.decode(value, { stream: true });
      const cut = buf.lastIndexOf("\n");
      if (cut < 0) continue;
      urls.push(...csvOnlineUrls(buf.slice(0, cut)));
      buf = buf.slice(cut + 1);
    }
    if (complete) urls.push(...csvOnlineUrls(buf));
    else await reader.cancel().catch(() => {});
    console.log("urlhaus refresh: bytes", bytes, "complete", complete, "online", urls.length);
    const data: StoredFeed = { fetchedAt: new Date().toISOString(), urls: [...new Set(urls)] };
    await store.setJSON(URLHAUS_BLOB_KEY, data);
    return new Response(`ok ${data.urls.length}`);
  } catch (e) {
    const prev = (await store.get(URLHAUS_BLOB_KEY, { type: "json" }).catch(() => null)) as StoredFeed | null;
    const msg = e instanceof Error ? e.message || e.name : "fetch failed";
    await store.setJSON(URLHAUS_BLOB_KEY, { fetchedAt: prev?.fetchedAt ?? "", urls: prev?.urls ?? [], error: msg });
    return new Response(`error ${msg}`, { status: 200 });
  }
}


import { NextRequest, NextResponse } from "next/server";
import { runCheck } from "@/lib/analyse";


// Best-effort per-IP limit (per function instance). Durable limits come with Supabase.
const hits = new Map<string, number[]>();
const WINDOW_MS = 60_000;
const MAX_PER_WINDOW = 10;

function limited(ip: string): boolean {
  const now = Date.now();
  const list = (hits.get(ip) ?? []).filter((t) => now - t < WINDOW_MS);
  list.push(now);
  hits.set(ip, list);
  if (hits.size > 5000) hits.delete(hits.keys().next().value!);
  return list.length > MAX_PER_WINDOW;
}

export async function POST(req: NextRequest) {
  const ip = req.headers.get("x-nf-client-connection-ip") ?? req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? "unknown";
  if (limited(ip)) {
    return NextResponse.json({ error: "Too many checks in a minute. Please wait a little and try again." }, { status: 429 });
  }
  let body: { input?: unknown; skipThreatLists?: unknown };
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid request." }, { status: 400 });
  }
  const input = typeof body.input === "string" ? body.input.trim() : "";
  if (!input) return NextResponse.json({ error: "Paste a link or message to check." }, { status: 400 });
  if (input.length > 5000) return NextResponse.json({ error: "That's too long. Paste up to 5,000 characters." }, { status: 400 });

  try {
    // skipThreatLists lets the eval script measure detection without the blocklists.
    const report = await runCheck(input, { skipThreatLists: body.skipThreatLists === true });
    return NextResponse.json(report, { headers: { "cache-control": "no-store" } });
  } catch (e) {
    console.error("check failed", e);
    return NextResponse.json({ error: "Something went wrong while checking. Please try again." }, { status: 500 });
  }
}

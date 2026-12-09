import { NextResponse } from "next/server";
import { connection } from "next/server";
import { feedStatus } from "@/lib/network";

// Reports whether the threat feeds load and which optional services are on.
// ?samples=N (max 50) returns random feed entries for the live eval script.
export async function GET(req: Request) {
  await connection();
  const n = Math.min(50, Math.max(1, Number(new URL(req.url).searchParams.get("samples")) || 1));
  return NextResponse.json(await feedStatus(n), { headers: { "cache-control": "no-store" } });
}

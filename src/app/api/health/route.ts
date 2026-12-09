import { NextResponse } from "next/server";
import { connection } from "next/server";
import { feedStatus } from "@/lib/network";

// Reports whether the threat feeds load and which optional services are on.
export async function GET() {
  await connection();
  return NextResponse.json(await feedStatus(), { headers: { "cache-control": "no-store" } });
}

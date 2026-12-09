import type { Config } from "@netlify/functions";
import { refreshUrlhaus } from "../../src/lib/urlhausFeed";

// Refreshes the stored URLhaus list every 30 minutes.
export default async function refresh() {
  return refreshUrlhaus();
}

export const config: Config = { schedule: "*/30 * * * *" };

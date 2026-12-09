import type { Config } from "@netlify/functions";
import { refreshUrlhaus } from "../../src/lib/urlhausFeed";

// Manual refresh, e.g. right after a deploy. Skips the download if the stored
// list is under 5 minutes old (abuse.ch's own limit), so it can't be abused.
export default async function refreshNow() {
  return refreshUrlhaus(5 * 60 * 1000);
}

export const config: Config = { path: "/feeds/refresh" };

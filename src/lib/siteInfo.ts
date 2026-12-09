// Server-only "About this website" details: registration (RDAP), hosting
// network (RDAP on the server IP) and HTTPS certificate.

import dns from "node:dns/promises";
import tls from "node:tls";
import { fetch as ufetch } from "undici";
import { isBlockedIp } from "./ssrf";

export interface DomainInfo {
  registeredOn?: string;
  expiresOn?: string;
  ageDays?: number;
  registrar?: string;
  registrantCountry?: string;
  ageSource?: string;
}

export interface HostingInfo {
  ip?: string;
  network?: string; // e.g. CLOUDFLARENET
  country?: string; // ISO code
}

export interface CertInfo {
  valid: boolean;
  issuer?: string;
  validFrom?: string;
  validTo?: string;
  daysOld?: number;
  error?: string;
}

type RdapEntity = { roles?: string[]; vcardArray?: [string, Array<[string, Record<string, unknown>, string, unknown]>]; entities?: RdapEntity[] };

function vcardField(e: RdapEntity, field: string): string | undefined {
  const row = e.vcardArray?.[1]?.find((r) => r[0] === field);
  if (!row) return undefined;
  const v = row[3];
  if (field === "adr") {
    const country = Array.isArray(v) ? (v[6] as string) : undefined;
    const label = (row[1] as { label?: string })?.label;
    return country || (typeof label === "string" ? label.split("\n").pop() : undefined) || undefined;
  }
  return typeof v === "string" ? v : undefined;
}

function findRole(entities: RdapEntity[] | undefined, role: string): RdapEntity | undefined {
  for (const e of entities ?? []) {
    if (e.roles?.includes(role)) return e;
    const nested = findRole(e.entities, role);
    if (nested) return nested;
  }
  return undefined;
}

const DAY = 86_400_000;

export async function domainInfo(registrable: string): Promise<DomainInfo> {
  const out: DomainInfo = {};
  try {
    const r = await ufetch(`https://rdap.org/domain/${encodeURIComponent(registrable)}`, {
      headers: { accept: "application/rdap+json" },
      signal: AbortSignal.timeout(6000),
    });
    if (r.ok) {
      const j = (await r.json()) as { events?: Array<{ eventAction: string; eventDate: string }>; entities?: RdapEntity[] };
      const reg = j.events?.find((e) => e.eventAction === "registration");
      const exp = j.events?.find((e) => e.eventAction === "expiration");
      if (reg) {
        out.registeredOn = reg.eventDate.slice(0, 10);
        out.ageDays = Math.floor((Date.now() - Date.parse(reg.eventDate)) / DAY);
        out.ageSource = "domain registry";
      }
      if (exp) out.expiresOn = exp.eventDate.slice(0, 10);
      const registrar = findRole(j.entities, "registrar");
      if (registrar) out.registrar = vcardField(registrar, "fn");
      const registrant = findRole(j.entities, "registrant");
      const country = registrant ? vcardField(registrant, "adr") : undefined;
      if (country && !/redacted|privacy/i.test(country)) out.registrantCountry = country;
    }
  } catch {
    /* fall through */
  }
  if (out.ageDays === undefined) {
    try {
      const r = await ufetch(`https://crt.sh/?q=${encodeURIComponent(registrable)}&output=json&exclude=expired`, {
        signal: AbortSignal.timeout(7000),
      });
      if (r.ok) {
        const text = (await r.text()).slice(0, 600_000);
        const dates = [...text.matchAll(/"not_before":"([^"]+)"/g)].map((m) => Date.parse(m[1])).filter((n) => !isNaN(n));
        if (dates.length) {
          const first = Math.min(...dates);
          out.ageDays = Math.floor((Date.now() - first) / DAY);
          out.registeredOn = new Date(first).toISOString().slice(0, 10);
          out.ageSource = "certificate history";
        }
      }
    } catch {
      /* unknown */
    }
  }
  return out;
}

export async function hostingInfo(hostname: string): Promise<HostingInfo> {
  try {
    const { address } = await dns.lookup(hostname);
    if (isBlockedIp(address)) return {};
    const out: HostingInfo = { ip: address };
    try {
      const r = await ufetch(`https://rdap.org/ip/${address}`, { headers: { accept: "application/rdap+json" }, signal: AbortSignal.timeout(5000) });
      if (r.ok) {
        const j = (await r.json()) as { name?: string; country?: string; entities?: RdapEntity[] };
        const reg = findRole(j.entities, "registrant");
        out.network = (reg && vcardField(reg, "fn")) || j.name;
        out.country = j.country;
      }
    } catch {
      /* optional */
    }
    return out;
  } catch {
    return {};
  }
}

export function certInfo(hostname: string): Promise<CertInfo> {
  return new Promise((resolve) => {
    let done = false;
    const finish = (c: CertInfo) => {
      if (done) return;
      done = true;
      socket.destroy();
      resolve(c);
    };
    const socket = tls.connect({
      host: hostname,
      port: 443,
      servername: hostname,
      rejectUnauthorized: false,
      timeout: 5000,
      lookup: (h, opts, cb) =>
        dns.lookup(h, { all: true }).then(
          (list) => {
            const bad = list.find((a) => isBlockedIp(a.address));
            if (bad || !list.length) return cb(new Error("blocked"), "", 4);
            if ((opts as { all?: boolean }).all) return (cb as unknown as (e: null, l: typeof list) => void)(null, list);
            cb(null, list[0].address, list[0].family);
          },
          (e) => cb(e, "", 4),
        ),
    });
    socket.once("secureConnect", () => {
      const c = socket.getPeerCertificate();
      const issuer = (c.issuer?.O as string | undefined) ?? (c.issuer?.CN as string | undefined);
      const from = c.valid_from ? new Date(c.valid_from) : undefined;
      finish({
        valid: socket.authorized,
        issuer,
        validFrom: from?.toISOString().slice(0, 10),
        validTo: c.valid_to ? new Date(c.valid_to).toISOString().slice(0, 10) : undefined,
        daysOld: from ? Math.floor((Date.now() - from.getTime()) / DAY) : undefined,
        error: socket.authorized ? undefined : String(socket.authorizationError ?? "invalid"),
      });
    });
    socket.once("timeout", () => finish({ valid: false, error: "timeout" }));
    socket.once("error", (e) => finish({ valid: false, error: e.message }));
  });
}

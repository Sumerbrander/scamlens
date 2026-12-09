import { describe, expect, it } from "vitest";
import { isBlockedHostname, isBlockedIp } from "@/lib/ssrf";

describe("ssrf guard", () => {
  it("blocks private, loopback, link-local and metadata IPs", () => {
    for (const ip of ["127.0.0.1", "10.1.2.3", "172.16.5.4", "192.168.0.1", "169.254.169.254", "0.0.0.0", "100.64.1.1", "::1", "fd00::1", "fe80::1", "::ffff:127.0.0.1"]) {
      expect(isBlockedIp(ip), ip).toBe(true);
    }
  });
  it("allows public IPs", () => {
    for (const ip of ["8.8.8.8", "1.1.1.1", "102.89.1.1", "2606:4700::1111"]) expect(isBlockedIp(ip), ip).toBe(false);
  });
  it("blocks local hostnames and numeric host tricks", () => {
    for (const h of ["localhost", "foo.localhost", "printer.local", "metadata.google.internal", "[::1]", "2130706433", "0x7f000001"]) {
      expect(isBlockedHostname(h), h).toBe(true);
    }
    expect(isBlockedHostname("example.com")).toBe(false);
  });
  it("URL parsing normalises decimal IPs so they are caught", () => {
    expect(isBlockedHostname(new URL("http://2130706433/").hostname)).toBe(true);
  });
});

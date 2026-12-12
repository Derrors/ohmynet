import { describe, expect, it, vi } from "vitest";
import {
  buildDeviceIPMap,
  getDeviceDisplayName,
  isValidIP,
  matchesDeviceSearch,
  normalizeIP,
  resolveDeviceByIP,
} from "./device-ip";
import type { DeviceDTO } from "./traffic-types";

const SAMPLE_DEVICES: DeviceDTO[] = [
  {
    id: "dev-nas",
    name: "Home NAS",
    kind: "host",
    mac: "02:00:00:00:00:01",
    ips: ["192.0.2.20", "2001:0db8:0000:0000:0000:0000:0000:0020"],
    notes: "Storage server",
    created: "2026-12-10T00:00:00Z",
    updated: "2026-12-10T00:00:00Z",
  },
  {
    id: "dev-tv",
    name: "Living Room TV",
    kind: "client",
    mac: "02:00:00:00:00:02",
    ips: ["192.0.2.55"],
    notes: "Media box",
    created: "2026-12-10T00:00:00Z",
    updated: "2026-12-10T00:00:00Z",
  },
];

describe("device-ip normalization and frontend merging (M2b §4)", () => {
  it("normalizes IPv4, compressed/expanded IPv6, uppercase IPv6, and IPv4-mapped IPv6", () => {
    expect(normalizeIP("192.0.2.20")).toBe("192.0.2.20");
    expect(normalizeIP("2001:0db8:0000:0000:0000:0000:0000:0001")).toBe(
      "2001:db8::1",
    );
    expect(normalizeIP("2001:DB8:0:0::1")).toBe("2001:db8::1");
    expect(normalizeIP("[2001:db8::1]")).toBe("2001:db8::1");
    expect(normalizeIP("::ffff:192.0.2.55")).toBe("192.0.2.55");
    expect(normalizeIP("::FFFF:192.0.2.55")).toBe("192.0.2.55");
  });

  it("validates IP literals and rejects zone IDs, CIDRs, and malformed inputs", () => {
    expect(isValidIP("192.0.2.1")).toBe(true);
    expect(isValidIP("2001:db8::1")).toBe(true);
    expect(isValidIP("fe80::1%eth0")).toBe(false);
    expect(isValidIP("192.0.2.1/24")).toBe(false);
    expect(isValidIP("192.0.2.999")).toBe(false);
    expect(isValidIP("example.com")).toBe(false);
    expect(isValidIP("")).toBe(false);
  });

  it("matches single device with multiple IPs (IPv4 + expanded/compressed IPv6) and unnamed fallback", () => {
    const map = buildDeviceIPMap(SAMPLE_DEVICES);

    // IPv4 exact match
    expect(resolveDeviceByIP("192.0.2.20", map)?.name).toBe("Home NAS");
    // Compressed IPv6 matches expanded IPv6 stored on the same multi-IP device
    expect(resolveDeviceByIP("2001:db8::20", map)?.name).toBe("Home NAS");
    expect(resolveDeviceByIP("2001:DB8::0020", map)?.name).toBe("Home NAS");
    // IPv4-mapped IPv6 resolves to the IPv4 device
    expect(resolveDeviceByIP("::ffff:192.0.2.55", map)?.name).toBe(
      "Living Room TV",
    );

    // Unnamed device falls back to original IP
    expect(getDeviceDisplayName("198.51.100.9", map)).toEqual({
      name: "198.51.100.9",
      ip: "198.51.100.9",
      device: undefined,
    });
    expect(getDeviceDisplayName("2001:db8::20", map).name).toBe("Home NAS");
  });

  it("supports searching by device name, IP, equivalent IPv6 form, MAC, and notes", () => {
    const map = buildDeviceIPMap(SAMPLE_DEVICES);

    expect(matchesDeviceSearch("192.0.2.20", "home nas", map)).toBe(true);
    expect(matchesDeviceSearch("192.0.2.20", "192.0.2", map)).toBe(true);
    expect(
      matchesDeviceSearch(
        "2001:db8::20",
        "2001:0db8:0000:0000:0000:0000:0000:0020",
        map,
      ),
    ).toBe(true);
    expect(matchesDeviceSearch("192.0.2.20", "storage", map)).toBe(true);
    expect(matchesDeviceSearch("192.0.2.20", "02:00:00:00:00:01", map)).toBe(
      true,
    );
    expect(matchesDeviceSearch("198.51.100.9", "home nas", map)).toBe(false);
    expect(matchesDeviceSearch("198.51.100.9", "198.51.100", map)).toBe(true);
  });

  it("strips %zone in normalizeIP while rejecting %zone in isValidIP, and keeps first device on duplicate IP (S7)", () => {
    // normalizeIP strips %zone for lookup tolerance, while isValidIP strictly rejects zone IDs
    expect(normalizeIP("fe80::1%eth0")).toBe("fe80::1");
    expect(normalizeIP("[FE80:0000::0001%en0]")).toBe("fe80::1");
    expect(isValidIP("fe80::1%eth0")).toBe(false);
    expect(isValidIP("192.168.01.1")).toBe(false);

    const warnSpy = vi.spyOn(console, "warn").mockImplementation(() => {});
    const map = buildDeviceIPMap([
      ...SAMPLE_DEVICES,
      {
        id: "dev-dup",
        name: "Duplicate NAS",
        kind: "host",
        mac: "",
        ips: ["192.0.2.20", "2001:db8::20"],
        notes: "",
        created: "2026-12-10T00:00:00Z",
        updated: "2026-12-10T00:00:00Z",
      },
    ]);
    expect(resolveDeviceByIP("192.0.2.20", map)?.id).toBe("dev-nas");
    expect(resolveDeviceByIP("2001:db8::20", map)?.id).toBe("dev-nas");
    expect(warnSpy).toHaveBeenCalledTimes(2);
    warnSpy.mockRestore();
  });

  it("includes discovered_ips in IP-to-device lookup while keeping manual ips authoritative (M5 §2)", () => {
    const map = buildDeviceIPMap([
      ...SAMPLE_DEVICES,
      {
        id: "dev-phone",
        name: "Phone",
        kind: "client",
        mac: "02:00:00:00:00:09",
        ips: [],
        discovered_ips: [
          {
            ip: "2001:db8::99",
            family: 6,
            last_seen: "2026-12-12T10:00:00Z",
            sources: ["neighbor"],
          },
          // Conflicts with Home NAS manual IP 192.0.2.20 -> manual must win
          {
            ip: "192.0.2.20",
            family: 4,
            last_seen: "2026-12-12T10:00:00Z",
            sources: ["neighbor"],
          },
        ],
        notes: "",
        created: "2026-12-12T00:00:00Z",
        updated: "2026-12-12T00:00:00Z",
      },
    ]);

    expect(resolveDeviceByIP("2001:0db8::0099", map)?.id).toBe("dev-phone");
    expect(resolveDeviceByIP("192.0.2.20", map)?.id).toBe("dev-nas");
  });
});

import { describe, expect, it } from "vitest";
import { isDeviceOnline } from "./device-status";

const FIFTEEN_MINUTES_MS = 15 * 60 * 1000;

describe("isDeviceOnline", () => {
  const nowMs = Date.parse("2026-12-20T18:30:00Z");

  it("treats adapter_status.state === 'ok' as online regardless of last_seen", () => {
    expect(
      isDeviceOnline(
        { adapter_status: { state: "ok" }, last_seen: null },
        nowMs,
      ),
    ).toBe(true);
    expect(
      isDeviceOnline(
        {
          adapter_status: { state: "ok" },
          last_seen: "2026-12-19T00:00:00Z",
        },
        nowMs,
      ),
    ).toBe(true);
  });

  it("treats devices seen within 15 minutes (inclusive) as online", () => {
    const within = new Date(nowMs - 5 * 60 * 1000).toISOString();
    const exactBoundary = new Date(nowMs - FIFTEEN_MINUTES_MS).toISOString();

    expect(isDeviceOnline({ last_seen: within }, nowMs)).toBe(true);
    expect(isDeviceOnline({ last_seen: exactBoundary }, nowMs)).toBe(true);
    // SQLite UTC timestamp without 'T' / 'Z'
    expect(isDeviceOnline({ last_seen: "2026-12-20 18:20:00" }, nowMs)).toBe(
      true,
    );
  });

  it("treats devices older than 15 minutes as offline", () => {
    const expired = new Date(nowMs - FIFTEEN_MINUTES_MS - 1000).toISOString();
    expect(isDeviceOnline({ last_seen: expired }, nowMs)).toBe(false);
  });

  it("treats missing last_seen or invalid timestamps safely as offline", () => {
    expect(
      isDeviceOnline(
        { adapter_status: { state: "error" }, last_seen: "" },
        nowMs,
      ),
    ).toBe(false);
    expect(isDeviceOnline({}, nowMs)).toBe(false);
    expect(() =>
      isDeviceOnline({ last_seen: "not-a-valid-date" }, nowMs),
    ).not.toThrow();
    expect(isDeviceOnline({ last_seen: "not-a-valid-date" }, nowMs)).toBe(
      false,
    );
  });
});

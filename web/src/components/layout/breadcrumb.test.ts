import { describe, expect, it } from "vitest";
import { buildBreadcrumb } from "./breadcrumb";

describe("buildBreadcrumb", () => {
  it("returns single overview crumb for root path", () => {
    expect(buildBreadcrumb("/")).toEqual([{ labelKey: "nav.overview" }]);
  });

  it("resolves two-level module child routes", () => {
    expect(buildBreadcrumb("/devices/topology")).toEqual([
      { labelKey: "nav.devices", to: "/devices" },
      { labelKey: "nav.devicesSub.topology" },
    ]);

    expect(buildBreadcrumb("/devices")).toEqual([
      { labelKey: "nav.devices", to: "/devices" },
      { labelKey: "nav.devicesSub.list" },
    ]);

    expect(buildBreadcrumb("/proxy/nodes")).toEqual([
      { labelKey: "nav.proxy", to: "/proxy" },
      { labelKey: "nav.proxySub.nodes" },
    ]);

    expect(buildBreadcrumb("/traffic")).toEqual([
      { labelKey: "nav.traffic", to: "/traffic" },
      { labelKey: "nav.trafficSub.overview" },
    ]);
  });

  it("resolves settings sub-routes via settings-nav metadata", () => {
    expect(buildBreadcrumb("/settings/mihomo")).toEqual([
      { labelKey: "nav.settings", to: "/settings" },
      { labelKey: "settings.tabs.mihomo" },
    ]);

    expect(buildBreadcrumb("/settings/appearance")).toEqual([
      { labelKey: "nav.settings", to: "/settings" },
      { labelKey: "settings.tabs.appearance" },
    ]);

    expect(buildBreadcrumb("/settings")).toEqual([
      { labelKey: "nav.settings" },
    ]);
  });

  it("normalizes trailing slashes and falls back safely for unknown routes", () => {
    expect(buildBreadcrumb("/devices/topology/")).toEqual([
      { labelKey: "nav.devices", to: "/devices" },
      { labelKey: "nav.devicesSub.topology" },
    ]);

    expect(() => buildBreadcrumb("/some/unknown")).not.toThrow();
    expect(buildBreadcrumb("/some/unknown")).toEqual([
      { labelKey: "nav.overview" },
    ]);
  });
});

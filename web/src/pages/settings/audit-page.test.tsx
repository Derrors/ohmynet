import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import i18n from "@/i18n";
import { systemApi } from "@/lib/api/system-api";
import { AuditPage } from "./audit-page";
import { auditActionToI18nKey, KNOWN_ACTION_GROUPS } from "./audit-actions";

const KNOWN_ACTIONS = KNOWN_ACTION_GROUPS.flatMap((g) => g.actions);

describe("AuditPage & KNOWN_ACTIONS", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("covers all key action domains with localized labels in both zh and en", async () => {
    expect(KNOWN_ACTIONS).toContain("system.update.apply");
    expect(KNOWN_ACTIONS).toContain("mcp.tool_call");
    expect(KNOWN_ACTIONS).toContain("netdiag.inbound.probe");
    expect(KNOWN_ACTIONS).toContain("agent.pair");
    expect(KNOWN_ACTIONS).toContain("exposure.apply");
    expect(KNOWN_ACTIONS).toContain("device.port_mapping.apply");
    expect(KNOWN_ACTIONS).toContain("proxy.apply");
    expect(KNOWN_ACTIONS).toContain("ddns.sync");
    expect(KNOWN_ACTIONS).toContain("acme.cert.create");
    expect(KNOWN_ACTIONS).toContain("ingress.route.create");
    expect(KNOWN_ACTIONS).toContain("tunnel.server.start");
    expect(KNOWN_ACTIONS).toContain("secret.create");
    expect(KNOWN_ACTIONS).toContain("auth.login.success");

    for (const lang of ["zh", "en"] as const) {
      await i18n.changeLanguage(lang);
      for (const action of KNOWN_ACTIONS) {
        const key = `settings.audit.actions.${auditActionToI18nKey(action)}`;
        expect(i18n.exists(key), `missing ${lang} i18n key ${key}`).toBe(true);
      }
    }
  });

  it("renders localized labels alongside canonical action names in the audit log table", async () => {
    vi.spyOn(systemApi, "queryAudit").mockResolvedValue({
      page: 1,
      perPage: 15,
      totalItems: 2,
      totalPages: 1,
      items: [
        {
          id: "log-1",
          time: "2026-12-12T10:00:00Z",
          actor: "u-admin",
          action: "system.update.apply",
          target: "v1.0.1",
          result: "ok",
          detail: {},
          ip: "127.0.0.1",
        },
        {
          id: "log-2",
          time: "2026-12-12T09:50:00Z",
          actor: "mcp:token-1",
          action: "mcp.tool_call",
          target: "list_devices",
          result: "ok",
          detail: {},
          ip: "127.0.0.1",
        },
      ],
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <AuditPage />
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText("应用系统更新")).toBeInTheDocument();
      expect(screen.getByText("system.update.apply")).toBeInTheDocument();
      expect(screen.getByText("调用 MCP 工具")).toBeInTheDocument();
      expect(screen.getByText("mcp.tool_call")).toBeInTheDocument();
    });
  });
});

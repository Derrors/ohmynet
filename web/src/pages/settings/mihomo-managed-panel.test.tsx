import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "@/i18n";
import { m3aApi } from "@/lib/m3a-api";
import type { MihomoInstanceDTO } from "@/lib/traffic-types";
import { MihomoManagedPanel } from "./mihomo-managed-panel";

const MOCK_INSTANCE: MihomoInstanceDTO = {
  id: "inst-1",
  name: "test-mihomo",
  controller_url: "http://127.0.0.1:19090",
  secret: "sec-1",
  secret_name: "mihomo-tok",
  config_path: "/tmp/mihomo/config.yaml",
  reload_path: "",
  manage_config: true,
  enabled: true,
  collect_traffic: true,
  created: "2026-12-10T00:00:00Z",
  updated: "2026-12-10T00:00:00Z",
};

function renderPanel(inst: MihomoInstanceDTO = MOCK_INSTANCE) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MihomoManagedPanel instance={inst} />
    </QueryClientProvider>,
  );
}

describe("MihomoManagedPanel", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("displays drift alerts, enforces read-only on owned_by entries, and previews & applies plan", async () => {
    const user = userEvent.setup();

    vi.spyOn(m3aApi, "listManagedEntries").mockResolvedValue({
      items: [
        {
          id: "e1",
          instance: "inst-1",
          kind: "rule_direct",
          value: "app.example.com",
          owned_by: "",
          note: "manual direct",
          enabled: true,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
        {
          id: "e2",
          instance: "inst-1",
          kind: "fake_ip_filter",
          value: "+.nas.example.com",
          owned_by: "exposure:exp-1",
          note: "managed by exposure",
          enabled: true,
          created: "2026-12-10T00:00:00Z",
          updated: "2026-12-10T00:00:00Z",
        },
      ],
    });

    vi.spyOn(m3aApi, "observeManagedDrift").mockResolvedValue({
      instance_id: "inst-1",
      instance_name: "test-mihomo",
      config_path: "/tmp/mihomo/config.yaml",
      manage_config: true,
      file_sha256: "aaaa1111bbbb2222",
      file_entries: [],
      drifts: [
        {
          type: "missing_in_file",
          section: "rules",
          kind: "rule_direct",
          value: "app.example.com",
          rendered: "DOMAIN,app.example.com,DIRECT",
          message: "missing in config.yaml",
        },
        {
          type: "orphan_in_file",
          section: "rules",
          kind: "rule_direct",
          value: "stale.example.com",
          rendered: "DOMAIN,stale.example.com,DIRECT",
          message: "stale managed line",
        },
      ],
      in_sync: false,
    });

    vi.spyOn(m3aApi, "listManagedSnapshots").mockResolvedValue({
      items: [
        {
          id: "snap-1",
          target: "mihomo:test-mihomo:config",
          content_hash: "1111222233334444",
          encrypted: true,
          parent: "",
          created_by: "admin-1",
          note: "before apply (+1 / -0)",
          created: "2026-12-10T01:00:00Z",
        },
      ],
    });

    const previewSpy = vi
      .spyOn(m3aApi, "previewManagedApply")
      .mockResolvedValue({
        plan_id: "plan-managed-42",
        instance_id: "inst-1",
        instance_name: "test-mihomo",
        target: "mihomo:test-mihomo:config",
        mode: "apply",
        before_sha256: "aaaa1111bbbb2222",
        after_sha256: "cccc3333dddd4444",
        noop: false,
        changes: [
          {
            section: "rules",
            kind: "rule_direct",
            action: "add",
            value: "app.example.com",
            rendered: "DOMAIN,app.example.com,DIRECT",
          },
          {
            section: "rules",
            kind: "rule_direct",
            action: "remove",
            value: "stale.example.com",
            rendered: "DOMAIN,stale.example.com,DIRECT",
          },
        ],
        warnings: [
          "Reloading mihomo rebuilds listeners and briefly interrupts TUN traffic.",
        ],
      });

    const applySpy = vi.spyOn(m3aApi, "applyManagedPlan").mockResolvedValue({
      plan_id: "plan-managed-42",
      status: "applied",
      steps: [],
    });

    renderPanel();

    // Entries loaded and drift alert shown
    expect(await screen.findByText("app.example.com")).toBeInTheDocument();
    expect(screen.getByText("+.nas.example.com")).toBeInTheDocument();
    expect(screen.getByText(/exposure:exp-1/)).toBeInTheDocument();

    // Drift banner displays both missing & orphan drifts
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("DOMAIN,app.example.com,DIRECT");
    expect(alert.textContent).toContain("DOMAIN,stale.example.com,DIRECT");

    // owned_by entry edit/delete buttons are disabled
    const editButtons = screen.getAllByRole("button", {
      name: /编辑条目|Edit Entry/,
    });
    expect(editButtons[0]).toBeEnabled();
    expect(editButtons[1]).toBeDisabled();

    // Click Preview -> Plan modal renders warnings + add/remove entry changes
    await user.click(
      screen.getByRole("button", { name: /预览变更|Preview Changes/ }),
    );
    await waitFor(() => expect(previewSpy).toHaveBeenCalledWith("inst-1"));

    expect(
      await screen.findByText(/briefly interrupts TUN traffic/i),
    ).toBeInTheDocument();
    expect(
      screen.getAllByText("DOMAIN,app.example.com,DIRECT").length,
    ).toBeGreaterThan(0);

    // Click Confirm Apply -> sends plan_id
    await user.click(
      screen.getByRole("button", { name: /确认应用并重载|Confirm Apply & Reload/ }),
    );
    await waitFor(() =>
      expect(applySpy).toHaveBeenCalledWith("inst-1", "plan-managed-42"),
    );
  });

  it("disables Preview button when manage_config is false", async () => {
    vi.spyOn(m3aApi, "listManagedEntries").mockResolvedValue({ items: [] });
    vi.spyOn(m3aApi, "observeManagedDrift").mockResolvedValue({
      instance_id: "inst-1",
      instance_name: "test-mihomo",
      config_path: "/tmp/mihomo/config.yaml",
      manage_config: false,
      file_entries: [],
      drifts: [],
      in_sync: true,
    });
    vi.spyOn(m3aApi, "listManagedSnapshots").mockResolvedValue({ items: [] });

    renderPanel({ ...MOCK_INSTANCE, manage_config: false });

    const previewBtn = await screen.findByRole("button", {
      name: /预览变更|Preview Changes/,
    });
    expect(previewBtn).toBeDisabled();
  });
});

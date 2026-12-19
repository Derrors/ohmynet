import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import i18n from "@/i18n";
import { APIError } from "@/lib/http-client";
import { mihomoManagedApi } from "@/lib/api/mihomo-managed-api";
import type { MihomoInstanceDTO } from "@/lib/api/traffic-types";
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
  afterEach(async () => {
    cleanup();
    vi.restoreAllMocks();
    await i18n.changeLanguage("zh");
  });

  it("displays drift alerts, enforces read-only on owned_by entries, and previews & applies plan", async () => {
    const user = userEvent.setup();
    await i18n.changeLanguage("en");

    vi.spyOn(mihomoManagedApi, "listManagedEntries").mockResolvedValue({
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

    vi.spyOn(mihomoManagedApi, "observeManagedDrift").mockResolvedValue({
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
          code: "mihomo.drift.missing_in_file",
          params: { rendered: "DOMAIN,app.example.com,DIRECT" },
        },
        {
          type: "orphan_in_file",
          section: "rules",
          kind: "rule_direct",
          value: "stale.example.com",
          rendered: "DOMAIN,stale.example.com,DIRECT",
          code: "mihomo.drift.orphan_in_file",
          params: { rendered: "DOMAIN,stale.example.com,DIRECT" },
        },
      ],
      in_sync: false,
    });

    vi.spyOn(mihomoManagedApi, "listManagedSnapshots").mockResolvedValue({
      items: [
        {
          id: "snap-1",
          target: "mihomo_config:inst-1",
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
      .spyOn(mihomoManagedApi, "previewManagedApply")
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
          { code: "mihomo.reload_tun_interrupt" },
          {
            code: "mihomo.unmanaged_duplicate_skipped",
            params: { section: "rules", entry: "DOMAIN,dup.example.com,DIRECT" },
          },
        ],
      });

    const applySpy = vi.spyOn(mihomoManagedApi, "applyManagedPlan").mockResolvedValue({
      plan_id: "plan-managed-42",
      status: "applied",
      steps: [],
    });

    renderPanel();

    // Entries loaded and drift alert shown in English (structured codes, no hardcoded Chinese)
    expect(await screen.findByText("app.example.com")).toBeInTheDocument();
    expect(screen.getByText("+.nas.example.com")).toBeInTheDocument();
    expect(screen.getByText(/exposure:exp-1/)).toBeInTheDocument();

    // Drift banner displays translated English drift messages
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("DOMAIN,app.example.com,DIRECT");
    expect(alert.textContent).toContain("is missing from config.yaml");
    expect(alert.textContent).toContain("Orphaned managed line");
    expect(alert.textContent).not.toMatch(/[一-鿿]/);

    // owned_by entry edit/delete buttons are disabled
    const editButtons = screen.getAllByRole("button", {
      name: /Edit Entry/,
    });
    expect(editButtons[0]).toBeEnabled();
    expect(editButtons[1]).toBeDisabled();

    // Click Preview -> Plan modal renders translated English warnings + add/remove entry changes
    await user.click(
      screen.getByRole("button", { name: /Preview Changes/ }),
    );
    await waitFor(() => expect(previewSpy).toHaveBeenCalledWith("inst-1"));

    expect(
      await screen.findByText(/briefly interrupts active proxy connections/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/An equivalent unmanaged entry "DOMAIN,dup\.example\.com,DIRECT"/),
    ).toBeInTheDocument();
    expect(
      screen.getAllByText("DOMAIN,app.example.com,DIRECT").length,
    ).toBeGreaterThan(0);

    // Click Confirm Apply -> sends plan_id
    await user.click(
      screen.getByRole("button", { name: /Confirm Apply & Reload/ }),
    );
    await waitFor(() =>
      expect(applySpy).toHaveBeenCalledWith("inst-1", "plan-managed-42"),
    );
  });

  it("warns explicitly on full-file rollback when managed changes are empty but !noop", async () => {
    const user = userEvent.setup();
    await i18n.changeLanguage("en");

    vi.spyOn(mihomoManagedApi, "listManagedEntries").mockResolvedValue({ items: [] });
    vi.spyOn(mihomoManagedApi, "observeManagedDrift").mockResolvedValue({
      instance_id: "inst-1",
      instance_name: "test-mihomo",
      config_path: "/tmp/mihomo/config.yaml",
      manage_config: true,
      file_sha256: "aaaa1111bbbb2222",
      file_entries: [],
      drifts: [],
      in_sync: true,
    });
    vi.spyOn(mihomoManagedApi, "listManagedSnapshots").mockResolvedValue({
      items: [
        {
          id: "snap-rb-1",
          target: "mihomo_config:inst-1",
          content_hash: "9999888877776666",
          encrypted: true,
          parent: "",
          created_by: "admin-1",
          note: "manual snapshot",
          created: "2026-12-10T01:00:00Z",
        },
      ],
    });
    vi.spyOn(mihomoManagedApi, "previewManagedRollback").mockResolvedValue({
      plan_id: "plan-rb-99",
      instance_id: "inst-1",
      instance_name: "test-mihomo",
      target: "mihomo:test-mihomo:config",
      mode: "rollback",
      rollback_snapshot_id: "snap-rb-1",
      before_sha256: "aaaa1111bbbb2222",
      after_sha256: "9999888877776666",
      noop: false,
      unmanaged_changed_lines: 3,
      changes: [],
      warnings: [
        { code: "mihomo.reload_tun_interrupt" },
        { code: "mihomo.rollback_reverts_unmanaged", params: { lines: 3 } },
        { code: "mihomo.rollback_db_out_of_sync" },
      ],
    });

    renderPanel();

    const rbBtn = await screen.findByRole("button", {
      name: /Rollback to This Version/,
    });
    await user.click(rbBtn);

    // Must NOT show "already up to date"; must show explicit full-file revert notice & DB out-of-sync warning
    expect(
      await screen.findByText(/replace the entire file and revert 3 manually edited/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/out of sync with the managed entries stored in the database/i),
    ).toBeInTheDocument();
    expect(
      screen.queryByText(/already up to date/i),
    ).not.toBeInTheDocument();
  });

  it("disables Preview button when manage_config is false", async () => {
    vi.spyOn(mihomoManagedApi, "listManagedEntries").mockResolvedValue({ items: [] });
    vi.spyOn(mihomoManagedApi, "observeManagedDrift").mockResolvedValue({
      instance_id: "inst-1",
      instance_name: "test-mihomo",
      config_path: "/tmp/mihomo/config.yaml",
      manage_config: false,
      file_entries: [],
      drifts: [],
      in_sync: true,
    });
    vi.spyOn(mihomoManagedApi, "listManagedSnapshots").mockResolvedValue({ items: [] });

    renderPanel({ ...MOCK_INSTANCE, manage_config: false });

    const previewBtn = await screen.findByRole("button", {
      name: /预览变更|Preview Changes/,
    });
    expect(previewBtn).toBeDisabled();
  });

  it("translates apply step warning_codes and verify/manual-action error_codes in English UI", async () => {
    const user = userEvent.setup();
    await i18n.changeLanguage("en");

    vi.spyOn(mihomoManagedApi, "listManagedEntries").mockResolvedValue({ items: [] });
    vi.spyOn(mihomoManagedApi, "observeManagedDrift").mockResolvedValue({
      instance_id: "inst-1",
      instance_name: "test-mihomo",
      config_path: "/tmp/mihomo/config.yaml",
      manage_config: true,
      file_sha256: "aaaa1111bbbb2222",
      file_entries: [],
      drifts: [],
      in_sync: true,
    });
    vi.spyOn(mihomoManagedApi, "listManagedSnapshots").mockResolvedValue({ items: [] });
    vi.spyOn(mihomoManagedApi, "previewManagedApply").mockResolvedValue({
      plan_id: "plan-r3-1",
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
          value: "r3.example.com",
          rendered: "DOMAIN,r3.example.com,DIRECT",
        },
      ],
      warnings: [{ code: "mihomo.reload_tun_interrupt" }],
    });

    const applySpy = vi
      .spyOn(mihomoManagedApi, "applyManagedPlan")
      .mockResolvedValueOnce({
        plan_id: "plan-r3-1",
        success: true,
        steps: [
          {
            status: "applied",
            warning_codes: [
              {
                code: "mihomo.selector_option_missing",
                params: { group: "ProxyGroup", option: "OldNode" },
              },
              {
                code: "mihomo.selector_restore_failed",
                params: {
                  group: "ProxyGroup",
                  option: "NodeB",
                  error: "502 bad gateway",
                },
              },
              {
                code: "mihomo.proxy_apply_state_save_failed",
                params: {
                  error: "sqlite busy",
                },
              },
            ],
          },
        ],
      })
      .mockRejectedValueOnce(
        new APIError("verify failed", 502, undefined, {
          error_code: "mihomo.verify_missing_direct_rules",
          error_params: { missing: "r3.example.com" },
          result: {
            plan_id: "plan-r3-1",
            success: false,
            steps: [
              {
                status: "revert_failed",
                error_code: "mihomo.verify_missing_direct_rules",
                error_params: { missing: "r3.example.com" },
              },
            ],
            manual_actions: [
              {
                reason: "fallback",
                code: "mihomo.manual_rollback_external_edit",
                params: { snapshot_id: "snap-xyz" },
              },
            ],
          },
        }),
      );

    renderPanel();

    // 1. Apply succeeds with structured step warning_codes -> translated English, zero Chinese
    await user.click(
      await screen.findByRole("button", { name: /Preview Changes/ }),
    );
    await user.click(
      await screen.findByRole("button", { name: /Confirm Apply & Reload/ }),
    );
    await waitFor(() => expect(applySpy).toHaveBeenCalledTimes(1));

    expect(
      await screen.findByText(/Previous option "OldNode" in proxy group "ProxyGroup" no longer exists/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/Failed to restore proxy group "ProxyGroup" to "NodeB": 502 bad gateway/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/saving the deployed proxy state failed \(sqlite busy\)/i),
    ).toBeInTheDocument();
    expect(
      screen.getByText(/preview and apply again to refresh the baseline/i),
    ).toBeInTheDocument();

    // 2. Apply fails with error_code + manual_actions -> translated English error + manual rollback guidance
    await user.click(screen.getByRole("button", { name: /Preview Changes/ }));
    await user.click(
      await screen.findByRole("button", { name: /Confirm Apply & Reload/ }),
    );
    await waitFor(() => expect(applySpy).toHaveBeenCalledTimes(2));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/Direct rules missing from mihomo after reload: r3\.example\.com/i);
    expect(alert.textContent).toMatch(/Restore manually from encrypted snapshot snap-xyz/i);
    expect(alert.textContent).not.toMatch(/[一-鿿]/);
  });

  it("allows applying noop preview to clear persisted warnings and invalidates proxy status", async () => {
    const user = userEvent.setup();
    await i18n.changeLanguage("en");

    vi.spyOn(mihomoManagedApi, "listManagedEntries").mockResolvedValue({ items: [] });
    vi.spyOn(mihomoManagedApi, "observeManagedDrift").mockResolvedValue({
      instance_id: "inst-1",
      instance_name: "test-mihomo",
      config_path: "/tmp/mihomo/config.yaml",
      manage_config: true,
      file_sha256: "aaaa1111bbbb2222",
      file_entries: [],
      drifts: [],
      in_sync: true,
    });
    vi.spyOn(mihomoManagedApi, "listManagedSnapshots").mockResolvedValue({ items: [] });
    vi.spyOn(mihomoManagedApi, "previewManagedApply").mockResolvedValue({
      plan_id: "plan-noop-clear",
      instance_id: "inst-1",
      instance_name: "test-mihomo",
      target: "mihomo:test-mihomo:config",
      mode: "apply",
      before_sha256: "aaaa1111bbbb2222",
      after_sha256: "aaaa1111bbbb2222",
      noop: true,
      changes: [],
      warnings: [],
    });
    const applySpy = vi.spyOn(mihomoManagedApi, "applyManagedPlan").mockResolvedValue({
      plan_id: "plan-noop-clear",
      success: true,
      steps: [{ status: "applied" }],
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const invalidateSpy = vi.spyOn(qc, "invalidateQueries");
    render(
      <QueryClientProvider client={qc}>
        <MihomoManagedPanel instance={MOCK_INSTANCE} />
      </QueryClientProvider>,
    );

    await user.click(
      await screen.findByRole("button", { name: /Preview Changes/ }),
    );
    const confirmBtn = await screen.findByRole("button", {
      name: /Confirm Apply & Reload/,
    });
    expect(confirmBtn).toBeEnabled();

    await user.click(confirmBtn);
    await waitFor(() =>
      expect(applySpy).toHaveBeenCalledWith("inst-1", "plan-noop-clear"),
    );
    expect(invalidateSpy).toHaveBeenCalledWith({
      queryKey: ["proxy", "status", "inst-1"],
    });
  });
});

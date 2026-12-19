import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import i18n from "@/i18n";
import * as authModule from "@/lib/auth";
import { trafficApi } from "@/lib/api/traffic-api";
import * as proxyApi from "@/lib/api/proxy-api";
import type { MihomoInstanceDTO } from "@/lib/api/traffic-types";
import ProxyLayout from "./proxy-layout";
import ProxyTakeoverPage from "./proxy-takeover-page";
import ProxySourcesPage from "./proxy-sources-page";
import ProxyNodesPage from "./proxy-nodes-page";
import ProxyGroupsPage from "./proxy-groups-page";
import ProxyRulesPage from "./proxy-rules-page";

function mockRole(role: "admin" | "viewer") {
  vi.spyOn(authModule, "useAuth").mockReturnValue({
    initialized: true,
    user: {
      id: role === "admin" ? "u-admin" : "u-viewer",
      email: `${role}@example.com`,
      name: role,
      role,
    },
    loading: false,
    login: vi.fn(),
    setup: vi.fn(),
    logout: vi.fn(),
    refresh: vi.fn(),
  });
}

const SAMPLE_INSTANCES: MihomoInstanceDTO[] = [
  {
    id: "inst-1",
    name: "nas-mihomo",
    controller_url: "http://192.168.1.2:9090",
    secret: "sec-1",
    config_path: "/data/mihomo/config.yaml",
    reload_path: "/root/.config/mihomo/config.yaml",
    manage_config: true,
    auto_apply_owned: true,
    collect_traffic: true,
    enabled: true,
    created: "2026-12-11T08:00:00Z",
    updated: "2026-12-11T08:00:00Z",
  },
];

const BASE_STATUS: proxyApi.InstanceProxyStatus = {
  instance_id: "inst-1",
  instance_name: "nas-mihomo",
  manage_config: true,
  proxy_mode: "full",
  auto_apply_subscriptions: false,
  last_proxy_apply_sha256: "abc123",
  current_config_sha256: "abc123",
  externally_modified: false,
  can_enable_full: true,
  latest_import_id: "imp-1",
  latest_import_at: "2026-12-11T09:00:00Z",
  latest_round_trip_ok: true,
  counts: {
    manual_nodes: 1,
    sources: 2,
    groups: 2,
    rule_providers: 1,
    rules: 2,
    managed_rules: 1,
  },
  has_pending_changes: false,
};

function renderProxyRoute(initialPath: string) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[initialPath]}>
        <Routes>
          <Route path="/proxy" element={<ProxyLayout />}>
            <Route path="takeover" element={<ProxyTakeoverPage />} />
            <Route path="sources" element={<ProxySourcesPage />} />
            <Route path="nodes" element={<ProxyNodesPage />} />
            <Route path="groups" element={<ProxyGroupsPage />} />
            <Route path="rules" element={<ProxyRulesPage />} />
          </Route>
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Proxy Pages", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
    mockRole("admin");
    vi.spyOn(trafficApi, "listMihomoInstances").mockResolvedValue({
      items: SAMPLE_INSTANCES,
    });
    vi.spyOn(proxyApi, "getProxyInstanceStatus").mockResolvedValue(BASE_STATUS);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("TakeoverPage renders round-trip diffs, unknown provider files, copy-protected redacted diff, and two-step full_file rollback", async () => {
    vi.spyOn(proxyApi, "getProxyInstanceStatus").mockResolvedValue({
      ...BASE_STATUS,
      proxy_mode: "off",
      can_enable_full: false,
      latest_round_trip_ok: false,
    });
    vi.spyOn(proxyApi, "listProxyImports").mockResolvedValue([
      {
        id: "imp-1",
        instance: "inst-1",
        imported_at: "2026-12-11T09:00:00Z",
        source_sha256: "abc123",
        round_trip_ok: false,
        created: "2026-12-11T09:00:00Z",
        report: {
          source_sha256: "abc123",
          counts: BASE_STATUS.counts,
          unreferenced_files: ["providers/unused-old.yaml"],
          preserved_extra_fields: ["proxy-groups[0].custom-flag"],
          lost_comment_count: 2,
          is_git_repo: true,
          git_repo_warning: "config directory is tracked by git",
          round_trip: {
            equivalent: false,
            allowed_diffs: [
              {
                kind: "comment",
                path: "rules",
                message: "comments inside managed section are not preserved",
              },
            ],
            disallowed_diffs: [
              {
                kind: "group_field",
                path: "proxy-groups[0].include-all",
                message: "unsupported group field include-all",
              },
            ],
          },
        },
      },
    ]);
    vi.spyOn(proxyApi, "listProxyConfigSnapshots").mockResolvedValue([
      {
        id: "snap-1",
        target: "mihomo:inst-1",
        content_hash: "1122334455667788",
        encrypted: false,
        parent: "",
        created_by: "admin",
        applied_at: "2026-12-11T08:30:00Z",
        note: "initial apply",
        created: "2026-12-11T08:30:00Z",
      },
    ]);
    const previewSpy = vi
      .spyOn(proxyApi, "previewProxyApply")
      .mockResolvedValue({
        plan_id: "plan-1",
        instance_id: "inst-1",
        instance_name: "nas-mihomo",
        mode: "apply",
        scope: "proxy_keys",
        noop: false,
        before_config_sha256: "aaa",
        after_config_sha256: "bbb",
        externally_modified: false,
        summary: {
          sources: [
            {
              source_name: "sub-a",
              filename: "sub-a.yaml",
              action: "update",
              before_count: 4,
              after_count: 5,
            },
          ],
          rule_count_from: 10,
          rule_count_to: 11,
        },
        redacted_config_diff: "- password: «redacted:11223344»\n+ password: «redacted:55667788»",
        warnings: [
          {
            code: "unknown_provider_dir_files",
            message: "unknown files in ohmynet-providers/: user-keep.yaml",
          },
        ],
        auto_apply: {
          enabled: false,
          eligible: true,
          applied: false,
        },
        expires_at: "2026-12-11T10:00:00Z",
      });
    const rollbackPreviewSpy = vi
      .spyOn(proxyApi, "previewProxyRollback")
      .mockResolvedValue({
        plan_id: "plan-rb",
        instance_id: "inst-1",
        instance_name: "nas-mihomo",
        mode: "rollback",
        scope: "full_file",
        rollback_snapshot_id: "snap-1",
        noop: false,
        before_config_sha256: "bbb",
        after_config_sha256: "aaa",
        externally_modified: false,
        summary: { sources: [], rule_count_from: 11, rule_count_to: 10 },
        redacted_config_diff: "--- a\n+++ b",
        expires_at: "2026-12-11T10:00:00Z",
      });

    renderProxyRoute("/proxy/takeover?instance=inst-1");

    // 往返差异 + 未引用文件 + git 提示
    await screen.findByText("unsupported group field include-all");
    expect(screen.getByText("providers/unused-old.yaml")).toBeTruthy();
    expect(screen.getByText("config directory is tracked by git")).toBeTruthy();

    // 不能开启 full 模式
    const enableBtn = screen.getByRole("button", { name: /开启完整接管/ });
    expect((enableBtn as HTMLButtonElement).disabled).toBe(true);

    // 切换到 full 模式后验证预览、未知文件告警、脱敏 diff 防复制与回滚（默认 proxy_keys vs 二次确认 full_file）
    cleanup();
    vi.spyOn(proxyApi, "getProxyInstanceStatus").mockResolvedValue(BASE_STATUS);
    renderProxyRoute("/proxy/takeover?instance=inst-1");
    const proxyKeysRollbackBtn = await screen.findByRole("button", {
      name: "仅回滚代理键",
    });
    await waitFor(() =>
      expect((proxyKeysRollbackBtn as HTMLButtonElement).disabled).toBe(false),
    );

    // 1. 默认代理键回滚
    fireEvent.click(proxyKeysRollbackBtn);
    await waitFor(() => {
      expect(rollbackPreviewSpy).toHaveBeenCalledWith(
        "inst-1",
        "snap-1",
        "proxy_keys",
      );
    });

    // 2. 整文件回滚二次确认（勾选框前按钮禁用，勾选后触发 full_file）
    fireEvent.click(screen.getByRole("button", { name: "整文件回滚" }));
    await screen.findByText(/整文件回滚将覆盖整个 config.yaml/);
    const confirmFullBtn = screen.getByRole("button", {
      name: "生成整文件回滚预览",
    });
    expect((confirmFullBtn as HTMLButtonElement).disabled).toBe(true);

    const confirmCheckbox = screen.getByRole("checkbox", {
      name: /我已知晓此操作将覆盖/,
    });
    fireEvent.click(confirmCheckbox);
    expect((confirmFullBtn as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(confirmFullBtn);
    await waitFor(() => {
      expect(rollbackPreviewSpy).toHaveBeenCalledWith(
        "inst-1",
        "snap-1",
        "full_file",
      );
    });

    // 3. 点击生成预览，验证未知文件告警 + 脱敏 diff 防复制
    fireEvent.click(screen.getByRole("button", { name: "生成预览" }));
    await waitFor(() => expect(previewSpy).toHaveBeenCalledWith("inst-1"));

    await screen.findByText(
      /unknown files in ohmynet-providers\/: user-keep.yaml/,
    );
    const diffPre = screen.getByText(/«redacted:11223344»/);
    expect(diffPre.className).toContain("select-none");
    const copyEvent = new Event("copy", { bubbles: true, cancelable: true });
    diffPre.dispatchEvent(copyEvent);
    expect(copyEvent.defaultPrevented).toBe(true);
  });

  it("SourcesPage renders traffic bar, refresh result, and snapshots history", async () => {
    vi.spyOn(proxyApi, "listProxySources").mockResolvedValue([
      {
        id: "src-1",
        instance: "inst-1",
        name: "airport-a",
        kind: "subscription",
        has_url: true,
        has_headers: false,
        user_agent: "clash.meta",
        allow_private: false,
        refresh_interval_sec: 3600,
        filter: "",
        exclude_filter: "",
        rename_rules: [],
        name_prefix: "",
        enabled: true,
        order: 0,
        last_fetch_at: "2026-12-11T09:00:00Z",
        consecutive_failures: 0,
        node_count: 12,
        userinfo: {
          upload: 1024 * 1024 * 1024,
          download: 3 * 1024 * 1024 * 1024,
          total: 10 * 1024 * 1024 * 1024,
          expire: 1800000000,
        },
        created: "2026-12-11T08:00:00Z",
        updated: "2026-12-11T09:00:00Z",
      },
    ]);
    const refreshSpy = vi
      .spyOn(proxyApi, "refreshProxySource")
      .mockResolvedValue({
        source_id: "src-1",
        source_name: "airport-a",
        snapshot_id: "ss-2",
        status: "ok",
        node_count: 13,
        prev_node_count: 12,
        changed: true,
        consecutive_failures: 0,
        notified: false,
        auto_apply: {
          enabled: true,
          eligible: true,
          applied: true,
          plan_id: "p-auto",
        },
      });
    vi.spyOn(proxyApi, "listProxySourceSnapshots").mockResolvedValue([
      {
        id: "ss-1",
        source: "src-1",
        fetched_at: "2026-12-11T09:00:00Z",
        status: "ok",
        sha256: "abcdef0123456789",
        node_count: 12,
        created: "2026-12-11T09:00:00Z",
      },
    ]);

    renderProxyRoute("/proxy/sources?instance=inst-1");
    await screen.findByText("airport-a");
    expect(screen.getByText(/4\.00 GB \/ 10\.00 GB \(40%\)/)).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "立即刷新" }));
    await waitFor(() => expect(refreshSpy).toHaveBeenCalledWith("src-1"));
    await screen.findByText(/已自动应用并重载/);

    fireEvent.click(screen.getByRole("button", { name: "抓取快照" }));
    await screen.findByText("abcdef012345");
  });

  it("NodesPage preserves nested redacted placeholders when editing a manual node", async () => {
    vi.spyOn(proxyApi, "listProxySources").mockResolvedValue([]);
    vi.spyOn(proxyApi, "listProxyManualNodes").mockResolvedValue([
      {
        id: "mn-1",
        instance: "inst-1",
        name: "my-ss",
        type: "ss",
        server: "203.0.113.1",
        port: 443,
        definition: {
          name: "my-ss",
          type: "ss",
          server: "203.0.113.1",
          port: 443,
          cipher: "aes-128-gcm",
          password: "«redacted:aaaa1111»",
          plugin: "shadow-tls",
          "plugin-opts": {
            host: "a.example.com",
            password: "«redacted:bbbb2222»",
          },
        },
        order: 0,
        enabled: true,
        created: "2026-12-11T08:00:00Z",
        updated: "2026-12-11T08:00:00Z",
      },
    ]);
    const updateSpy = vi
      .spyOn(proxyApi, "updateProxyManualNode")
      .mockResolvedValue({
        id: "mn-1",
        instance: "inst-1",
        name: "my-ss",
        type: "ss",
        server: "203.0.113.2",
        port: 443,
        definition: { name: "my-ss", type: "ss", server: "203.0.113.2", port: 443 },
        order: 0,
        enabled: true,
        created: "2026-12-11T08:00:00Z",
        updated: "2026-12-11T09:00:00Z",
      });

    renderProxyRoute("/proxy/nodes?instance=inst-1");
    const manualTab = await screen.findByRole("tab", { name: /手动节点/ });
    fireEvent.mouseDown(manualTab);
    fireEvent.click(manualTab);

    await screen.findByText("my-ss");
    fireEvent.click(screen.getByRole("button", { name: "编辑" }));
    await screen.findByText(/保留 «redacted:...» 占位符不变/);

    const textarea = screen.getByLabelText("节点定义 (JSON)") as HTMLTextAreaElement;
    const edited = textarea.value.replace("203.0.113.1", "203.0.113.2");
    fireEvent.change(textarea, { target: { value: edited } });
    fireEvent.click(screen.getByRole("button", { name: "保存" }));

    await waitFor(() => expect(updateSpy).toHaveBeenCalledTimes(1));
    const sent = updateSpy.mock.calls[0][1];
    expect(sent.definition.server).toBe("203.0.113.2");
    expect(sent.definition.password).toBe("«redacted:aaaa1111»");
    expect(
      (sent.definition["plugin-opts"] as Record<string, unknown>).password,
    ).toBe("«redacted:bbbb2222»");
  });

  it("GroupsPage supports reordering, region preset click, and member filter preview", async () => {
    vi.spyOn(proxyApi, "listProxyGroups").mockResolvedValue([
      {
        id: "g-1",
        instance: "inst-1",
        name: "Proxy",
        type: "select",
        members: ["HK-Auto", "DIRECT"],
        use: [],
        filter: "",
        exclude_filter: "",
        order: 0,
        created: "2026-12-11T08:00:00Z",
        updated: "2026-12-11T08:00:00Z",
      },
      {
        id: "g-2",
        instance: "inst-1",
        name: "HK-Auto",
        type: "url-test",
        members: [],
        use: ["sub-a"],
        filter: "HK",
        exclude_filter: "",
        order: 1,
        created: "2026-12-11T08:00:00Z",
        updated: "2026-12-11T08:00:00Z",
      },
    ]);
    vi.spyOn(proxyApi, "listProxySources").mockResolvedValue([
      {
        id: "src-1",
        instance: "inst-1",
        name: "sub-a",
        kind: "subscription",
        has_url: true,
        has_headers: false,
        user_agent: "",
        allow_private: false,
        refresh_interval_sec: 0,
        filter: "",
        exclude_filter: "",
        rename_rules: [],
        name_prefix: "",
        enabled: true,
        order: 0,
        consecutive_failures: 0,
        node_count: 3,
        created: "",
        updated: "",
      },
    ]);
    vi.spyOn(proxyApi, "listProxyRegionPresets").mockResolvedValue([
      { code: "JP", display_name: "日本", regex: "(?i)JP|Japan|日本" },
    ]);
    const reorderSpy = vi
      .spyOn(proxyApi, "reorderProxyGroups")
      .mockResolvedValue({ ok: true });
    const previewMembersSpy = vi
      .spyOn(proxyApi, "previewProxyGroupMembers")
      .mockResolvedValue({ members: ["JP-01", "JP-02"], count: 2 });

    renderProxyRoute("/proxy/groups?instance=inst-1");
    await screen.findByText("HK-Auto");

    const moveDownBtns = screen.getAllByRole("button", { name: "下移" });
    fireEvent.click(moveDownBtns[0]);
    await waitFor(() =>
      expect(reorderSpy).toHaveBeenCalledWith("inst-1", ["g-2", "g-1"]),
    );

    fireEvent.click(screen.getByRole("button", { name: "新增代理组" }));
    await screen.findByRole("button", { name: "日本" });
    fireEvent.click(screen.getByRole("button", { name: "日本" }));
    const subCheck = screen.getByRole("checkbox", { name: "sub-a" });
    fireEvent.click(subCheck);

    fireEvent.click(screen.getByRole("button", { name: "预览匹配成员" }));
    await waitFor(() => expect(previewMembersSpy).toHaveBeenCalled());
    await screen.findByText("JP-01");
  });

  it("RulesPage displays read-only managed rules with owner badge and validates rule syntax", async () => {
    vi.spyOn(proxyApi, "listProxyManagedRules").mockResolvedValue([
      { value: "app.example.com", owned_by: "exposure:exp1" },
    ]);
    vi.spyOn(proxyApi, "listProxyRules").mockResolvedValue([
      {
        id: "r-1",
        instance: "inst-1",
        order: 0,
        raw: "DOMAIN-SUFFIX,example.com,Proxy",
        enabled: true,
        note: "",
        created: "",
        updated: "",
      },
      {
        id: "r-2",
        instance: "inst-1",
        order: 1,
        raw: "MATCH,DIRECT",
        enabled: true,
        note: "",
        created: "",
        updated: "",
      },
    ]);
    vi.spyOn(proxyApi, "listProxyRuleProviders").mockResolvedValue([]);
    const validateSpy = vi
      .spyOn(proxyApi, "validateProxyRule")
      .mockResolvedValue({
        valid: true,
        parsed: {
          raw: "DOMAIN-SUFFIX,example.org,Proxy",
          type: "DOMAIN-SUFFIX",
          payload: "example.org",
          policy: "Proxy",
        },
      });
    const reorderSpy = vi
      .spyOn(proxyApi, "reorderProxyRules")
      .mockResolvedValue({ ok: true });

    renderProxyRoute("/proxy/rules?instance=inst-1");
    await screen.findByText("DOMAIN-SUFFIX,app.example.com,DIRECT");
    expect(screen.getByText("由 exposure:exp1 管理")).toBeTruthy();

    const moveDownBtns = screen.getAllByRole("button", { name: "下移" });
    fireEvent.click(moveDownBtns[0]);
    await waitFor(() =>
      expect(reorderSpy).toHaveBeenCalledWith("inst-1", ["r-2", "r-1"]),
    );

    fireEvent.click(screen.getByRole("button", { name: "新增规则" }));
    const input = await screen.findByLabelText("规则文本");
    fireEvent.change(input, {
      target: { value: "DOMAIN-SUFFIX,example.org,Proxy" },
    });
    fireEvent.click(screen.getByRole("button", { name: "校验语法" }));
    await waitFor(() =>
      expect(validateSpy).toHaveBeenCalledWith(
        "DOMAIN-SUFFIX,example.org,Proxy",
      ),
    );
    await screen.findByText(/语法有效/);
  });

  it("Viewer role hides write actions on TakeoverPage", async () => {
    mockRole("viewer");
    vi.spyOn(proxyApi, "listProxyImports").mockResolvedValue([]);
    vi.spyOn(proxyApi, "listProxyConfigSnapshots").mockResolvedValue([]);

    renderProxyRoute("/proxy/takeover?instance=inst-1");
    await screen.findByText("导入现有配置与往返等价校验");
    expect(screen.queryByRole("button", { name: "导入当前配置" })).toBeNull();
    expect(screen.queryByRole("button", { name: "生成预览" })).toBeNull();
  });

  it("TakeoverPage renders persisted background auto-apply warnings with timestamp and recovery hint", async () => {
    vi.spyOn(proxyApi, "getProxyInstanceStatus").mockResolvedValue({
      ...BASE_STATUS,
      last_apply_warnings: [
        {
          code: "mihomo.proxy_apply_state_save_failed",
          params: { error: "disk full" },
        },
        {
          code: "proxy.deployed_artifact_save_failed",
          params: { error: "vault busy" },
        },
      ],
      last_apply_warnings_at: "2026-12-16T08:30:00Z",
    });
    vi.spyOn(proxyApi, "listProxyImports").mockResolvedValue([]);
    vi.spyOn(proxyApi, "listProxyConfigSnapshots").mockResolvedValue([]);

    renderProxyRoute("/proxy/takeover?instance=inst-1");
    const alert = await screen.findByTestId("proxy-persisted-apply-warnings");
    expect(alert).toHaveTextContent(/最近一次后台自动应用产生告警/);
    expect(alert).toHaveTextContent(/保存代理已部署状态失败（disk full）/);
    expect(alert).toHaveTextContent(/保存已部署产物快照失败（vault busy）/);
    expect(alert).toHaveTextContent(/成功完成一次无告警应用后该提示将自动清除/);
  });

  it("TakeoverPage shows mode-accurate warning hint in proxy_mode=off and clears banner after clean apply", async () => {
    vi.spyOn(proxyApi, "getProxyInstanceStatus").mockResolvedValue({
      ...BASE_STATUS,
      manage_config: true,
      proxy_mode: "off",
      last_apply_warnings: [
        {
          code: "mihomo.selector_restore_failed",
          params: { group: "PROXY", option: "Node-1", error: "timeout" },
        },
      ],
      last_apply_warnings_at: "2026-12-16T08:30:00Z",
    });
    vi.spyOn(proxyApi, "listProxyImports").mockResolvedValue([]);
    vi.spyOn(proxyApi, "listProxyConfigSnapshots").mockResolvedValue([]);

    const { unmount } = renderProxyRoute("/proxy/takeover?instance=inst-1");
    const offAlert = await screen.findByTestId(
      "proxy-persisted-apply-warnings",
    );
    expect(offAlert).toHaveTextContent(/mihomo 设置/);
    expect(offAlert).not.toHaveTextContent(/在此页面重新生成预览并执行一次应用/);
    const settingsLink = offAlert.querySelector('a[href="/settings/mihomo"]');
    expect(settingsLink).not.toBeNull();
    unmount();

    // 完整接管模式下执行一次无告警手动应用后，状态刷新不再包含告警，提示横幅应动态消失。
    const statusSpy = vi
      .spyOn(proxyApi, "getProxyInstanceStatus")
      .mockResolvedValueOnce({
        ...BASE_STATUS,
        manage_config: true,
        proxy_mode: "full",
        last_apply_warnings: [
          {
            code: "mihomo.proxy_apply_state_save_failed",
            params: { error: "disk full" },
          },
        ],
        last_apply_warnings_at: "2026-12-16T08:30:00Z",
      })
      .mockResolvedValue({
        ...BASE_STATUS,
        manage_config: true,
        proxy_mode: "full",
        last_apply_warnings: [],
        last_apply_warnings_at: "",
      });
    vi.spyOn(proxyApi, "previewProxyApply").mockResolvedValue({
      plan_id: "plan-clean-1",
      instance_id: "inst-1",
      instance_name: "home-mihomo",
      mode: "apply",
      scope: "proxy_keys",
      noop: false,
      before_config_sha256: "aaa",
      after_config_sha256: "bbb",
      externally_modified: false,
      summary: {
        sources: [],
        rule_count_from: 1,
        rule_count_to: 1,
      },
      redacted_config_diff: "",
      warnings: [],
      expires_at: "2026-12-16T08:40:00Z",
    });
    vi.spyOn(proxyApi, "applyProxyPlan").mockResolvedValue({
      plan_id: "plan-clean-1",
      instance_id: "inst-1",
      mode: "apply",
      success: true,
      after_config_sha256: "bbb",
      warnings: [],
      warning_codes: [],
    });

    renderProxyRoute("/proxy/takeover?instance=inst-1");
    await screen.findByTestId("proxy-persisted-apply-warnings");
    fireEvent.click(screen.getByRole("button", { name: "生成预览" }));
    const applyBtn = await screen.findByRole("button", { name: "确认应用" });
    fireEvent.click(applyBtn);

    await waitFor(() => {
      expect(statusSpy.mock.calls.length).toBeGreaterThanOrEqual(2);
      expect(
        screen.queryByTestId("proxy-persisted-apply-warnings"),
      ).toBeNull();
    });
  });

  it("SourcesPage renders structured auto_apply.warning_codes with localized messages", async () => {
    vi.spyOn(proxyApi, "listProxySources").mockResolvedValue([
      {
        id: "src-warn",
        instance: "inst-1",
        name: "airport-warn",
        kind: "subscription",
        has_url: true,
        has_headers: false,
        user_agent: "clash.meta",
        allow_private: false,
        refresh_interval_sec: 3600,
        filter: "",
        exclude_filter: "",
        rename_rules: [],
        name_prefix: "",
        enabled: true,
        order: 0,
        last_fetch_at: "2026-12-16T09:00:00Z",
        consecutive_failures: 0,
        node_count: 10,
        created: "2026-12-16T08:00:00Z",
        updated: "2026-12-16T09:00:00Z",
      },
    ]);
    vi.spyOn(proxyApi, "refreshProxySource").mockResolvedValue({
      source_id: "src-warn",
      source_name: "airport-warn",
      snapshot_id: "ss-warn",
      status: "ok",
      node_count: 11,
      prev_node_count: 10,
      changed: true,
      consecutive_failures: 0,
      notified: false,
      auto_apply: {
        enabled: true,
        eligible: true,
        applied: true,
        plan_id: "p-auto-warn",
        reason: "applied_with_state_save_warning",
        warning_codes: [
          {
            code: "mihomo.proxy_apply_state_save_failed",
            params: { error: "sqlite locked" },
          },
        ],
      },
    });

    renderProxyRoute("/proxy/sources?instance=inst-1");
    await screen.findByText("airport-warn");

    fireEvent.click(screen.getByRole("button", { name: "立即刷新" }));
    expect(
      await screen.findByText(/保存代理已部署状态失败（sqlite locked）/),
    ).toBeInTheDocument();
  });

  it("keeps copyable filter regex placeholders semantically identical across zh and en while localizing hints", async () => {
    const compileMihomoRegex = (raw: string): RegExp => {
      if (raw.startsWith("(?i)")) {
        return new RegExp(raw.slice(4), "i");
      }
      return new RegExp(raw);
    };

    const syntheticNodes = [
      "HK-01",
      "Hong Kong IEPL",
      "香港 BGP",
      "SG-01",
      "JP-Tokyo",
      "2x 倍率节点",
      "套餐过期提醒",
      "官网地址",
      "剩余流量 20GB",
      "expire notice",
    ];

    vi.spyOn(proxyApi, "listProxyGroups").mockResolvedValue([]);
    vi.spyOn(proxyApi, "listProxySources").mockResolvedValue([]);

    const collectGroupRegexAndHints = async (lang: "zh" | "en") => {
      await i18n.changeLanguage(lang);
      const { unmount } = renderProxyRoute("/proxy/groups?instance=inst-1");
      const addLabel = lang === "zh" ? "新增代理组" : "Add Group";
      fireEvent.click(await screen.findByRole("button", { name: addLabel }));
      const filterInput = (await screen.findByLabelText(
        lang === "zh" ? "包含正则 (filter)" : "Include regex (filter)",
      )) as HTMLInputElement;
      const excludeInput = screen.getByLabelText(
        lang === "zh"
          ? "排除正则 (exclude-filter)"
          : "Exclude regex (exclude-filter)",
      ) as HTMLInputElement;
      const filterHint =
        filterInput.parentElement?.querySelector("p")?.textContent ?? "";
      const excludeHint =
        excludeInput.parentElement?.querySelector("p")?.textContent ?? "";
      const result = {
        filterPlaceholder: filterInput.placeholder,
        excludePlaceholder: excludeInput.placeholder,
        filterHint,
        excludeHint,
      };
      unmount();
      return result;
    };

    const collectSourceRegexAndHint = async (lang: "zh" | "en") => {
      await i18n.changeLanguage(lang);
      const { unmount } = renderProxyRoute("/proxy/sources?instance=inst-1");
      const addLabel = lang === "zh" ? "新增来源" : "Add Source";
      fireEvent.click(await screen.findByRole("button", { name: addLabel }));
      const excludeInput = (await screen.findByLabelText(
        lang === "zh" ? "排除正则 (exclude)" : "Exclude regex",
      )) as HTMLInputElement;
      const excludeHint =
        excludeInput.parentElement?.querySelector("p")?.textContent ?? "";
      const result = {
        excludePlaceholder: excludeInput.placeholder,
        excludeHint,
      };
      unmount();
      return result;
    };

    const zhGroup = await collectGroupRegexAndHints("zh");
    const enGroup = await collectGroupRegexAndHints("en");
    const zhSource = await collectSourceRegexAndHint("zh");
    const enSource = await collectSourceRegexAndHint("en");

    // 同一组合成节点名在中英文示例正则下的匹配集合完全一致
    const zhGroupFilterMatches = syntheticNodes.filter((n) =>
      compileMihomoRegex(zhGroup.filterPlaceholder).test(n),
    );
    const enGroupFilterMatches = syntheticNodes.filter((n) =>
      compileMihomoRegex(enGroup.filterPlaceholder).test(n),
    );
    expect(zhGroupFilterMatches).toEqual([
      "HK-01",
      "Hong Kong IEPL",
      "香港 BGP",
    ]);
    expect(enGroupFilterMatches).toEqual(zhGroupFilterMatches);
    expect(enGroupFilterMatches).not.toContain("SG-01");

    const zhGroupExcludeMatches = syntheticNodes.filter((n) =>
      compileMihomoRegex(zhGroup.excludePlaceholder).test(n),
    );
    const enGroupExcludeMatches = syntheticNodes.filter((n) =>
      compileMihomoRegex(enGroup.excludePlaceholder).test(n),
    );
    expect(zhGroupExcludeMatches).toEqual(["2x 倍率节点", "套餐过期提醒"]);
    expect(enGroupExcludeMatches).toEqual(zhGroupExcludeMatches);

    const zhSourceExcludeMatches = syntheticNodes.filter((n) =>
      compileMihomoRegex(zhSource.excludePlaceholder).test(n),
    );
    const enSourceExcludeMatches = syntheticNodes.filter((n) =>
      compileMihomoRegex(enSource.excludePlaceholder).test(n),
    );
    expect(zhSourceExcludeMatches).toEqual(["官网地址", "剩余流量 20GB"]);
    expect(enSourceExcludeMatches).toEqual(zhSourceExcludeMatches);

    // 周边说明文本已按语言本地化
    expect(zhGroup.filterHint).not.toBe("");
    expect(enGroup.filterHint).not.toBe("");
    expect(zhGroup.filterHint).not.toBe(enGroup.filterHint);
    expect(zhGroup.excludeHint).not.toBe(enGroup.excludeHint);
    expect(zhSource.excludeHint).not.toBe(enSource.excludeHint);
  });
});

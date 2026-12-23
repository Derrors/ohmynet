import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import { APIError } from "@/lib/http-client";
import { secretsApi } from "@/lib/api/secrets-api";
import { agentApi, type AgentDTO } from "@/lib/api/agent-api";
import * as authModule from "@/lib/auth";
import AgentsSettingsPage from "./agents-settings-page";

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

function renderAgentsPage() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={["/settings/agents"]}>
        <AgentsSettingsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const SAMPLE_AGENTS: AgentDTO[] = [
  {
    id: "ag-online",
    name: "vps-edge-1",
    url: "https://vps1.example.com:9443",
    spki_sha256: "sha256:11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff",
    token_secret_id: "sec-ag-1",
    has_pending_token: false,
    enabled: true,
    status: "online",
    last_seen: "2026-12-11T09:00:00Z",
    version: "v0.1.0",
    frp_version: "0.72.0",
    public_ips: { ipv4: ["203.0.113.10"], ipv4_available: true, ipv6_available: false },
    allow_private_probe_targets: true,
    self_addr_configured: false,
    in_container: true,
    frps_ca_cert_configured: true,
    frps_ca_changed_at: "2026-12-11T08:50:00Z",
    last_frps_status: {
      running: true,
      config_version: "2",
      generation: 2,
      bind_addr: "0.0.0.0",
      bind_port: 7000,
      client_counts: 1,
      cur_conns: 2,
      today_traffic_in: 4096,
      today_traffic_out: 2048,
      proxies: [
        {
          name: "web-tcp",
          type: "tcp",
          status: "online",
          remote_port: 18080,
          cur_conns: 1,
          today_traffic_in: 2048,
          today_traffic_out: 1024,
        },
      ],
    },
    desired_frps_config: {
      config: {
        bind_port: 7000,
        vhost_http_port: 80,
        vhost_https_port: 443,
        tls_force: true,
        log_level: "info",
      },
      auth_token_secret_id: "sec-frp-1",
      applied_config: {
        bind_port: 7000,
        tls_force: true,
        log_level: "info",
      },
      applied_auth_token_secret_id: "sec-frp-1",
      applied_version: "2",
      last_applied_at: "2026-12-11T08:00:00Z",
    },
    created: "2026-12-11T00:00:00Z",
    updated: "2026-12-11T09:00:00Z",
  },
  {
    id: "ag-fp",
    name: "vps-fp-mismatch",
    url: "https://vps2.example.com:9443",
    spki_sha256: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    has_pending_token: false,
    enabled: true,
    status: "fingerprint_mismatch",
    last_error: "SPKI fingerprint mismatch",
    public_ips: { ipv4_available: false, ipv6_available: false },
    allow_private_probe_targets: false,
    self_addr_configured: true,
    in_container: true,
    frps_ca_cert_configured: true,
    created: "2026-12-11T00:00:00Z",
    updated: "2026-12-11T09:00:00Z",
  },
  {
    id: "ag-auth",
    name: "vps-auth-fail",
    url: "https://vps3.example.com:9443",
    spki_sha256: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    has_pending_token: false,
    enabled: true,
    status: "auth_failed",
    last_error: "agent authentication failed",
    public_ips: { ipv4_available: false, ipv6_available: false },
    allow_private_probe_targets: false,
    self_addr_configured: true,
    in_container: true,
    frps_ca_cert_configured: true,
    created: "2026-12-11T00:00:00Z",
    updated: "2026-12-11T09:00:00Z",
  },
];

describe("AgentsSettingsPage", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
  });

  afterEach(async () => {
    cleanup();
    vi.restoreAllMocks();
    await i18n.changeLanguage("zh");
  });

  it("renders distinct status badges, CA rotation notice, private probe warning, live frps stats, and preview/apply flow", async () => {
    mockRole("admin");
    vi.spyOn(agentApi, "list").mockResolvedValue({ items: SAMPLE_AGENTS });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({
      items: [
        {
          id: "sec-frp-1",
          name: "frps-edge-token",
          kind: "frp",
          description: "",
          key_version: 1,
          created: "2026-12-11T00:00:00Z",
          updated: "2026-12-11T00:00:00Z",
        },
      ],
    });
    vi.spyOn(agentApi, "listSnapshots").mockResolvedValue({
      items: [
        {
          id: "snap-1",
          module: "agent_frps",
          target: "agent_frps:ag-online",
          encrypted: true,
          created_by: "system:agent",
          note: "applied v1 (apply)",
          created: "2026-12-11T07:00:00Z",
        },
      ],
    });
    const saveSpy = vi
      .spyOn(agentApi, "saveFRPSConfig")
      .mockResolvedValue(SAMPLE_AGENTS[0].desired_frps_config!);
    const previewSpy = vi.spyOn(agentApi, "previewFRPS").mockResolvedValue({
      plan_id: "plan-123",
      agent_id: "ag-online",
      agent_name: "vps-edge-1",
      target: "agent_frps:ag-online",
      mode: "apply",
      current_version: "2",
      current_configured: true,
      noop: false,
      diffs: [
        { field: "bind_port", action: "update", before: 7000, after: 7001 },
        { field: "tls_force", action: "update", before: true, after: false },
        {
          field: "allow_ports",
          action: "add",
          after: [{ start: 16000, end: 16100 }, { single: 8080 }],
        },
        { field: "auth_token", action: "unchanged", before: "set", after: "unchanged" },
      ],
    });
    const applySpy = vi.spyOn(agentApi, "applyFRPS").mockResolvedValue({
      plan_id: "plan-123",
      success: true,
    });

    renderAgentsPage();

    // Distinct status badges (online, fingerprint_mismatch, auth_failed)
    expect(await screen.findByText("在线")).toBeTruthy();
    expect(screen.getByText("指纹不符")).toBeTruthy();
    expect(screen.getByText("认证失败")).toBeTruthy();

    // CA rotation notice, container missing --self-addr warning & private probe test-mode warning
    expect(
      screen.getByText(/agent 的 frps 证书已更换/),
    ).toBeTruthy();
    expect(screen.getByText("测试模式：允许私网探测")).toBeTruthy();
    expect(screen.getByText("未配置 --self-addr")).toBeTruthy();
    expect(
      screen.getByText(/容器内且未配置 --self-addr/),
    ).toBeTruthy();

    // Metrics scope note & online proxy row (selectedAgent updates in effect)
    expect(
      await screen.findByText(/今日累计（自 agent 进程启动以来/),
    ).toBeTruthy();
    expect(screen.getByText("web-tcp")).toBeTruthy();

    // Snapshot list rendered
    expect(await screen.findByText("applied v1 (apply)")).toBeTruthy();

    // Trigger Save & Preview Apply flow
    fireEvent.click(screen.getByRole("button", { name: "保存并预览应用" }));
    await waitFor(() => {
      expect(saveSpy).toHaveBeenCalledTimes(1);
      expect(previewSpy).toHaveBeenCalledWith("ag-online");
    });

    // Diff dialog shows typed bind_port, boolean tls_force, and formatted allow_ports array
    expect(await screen.findByText("bind_port")).toBeTruthy();
    expect(screen.getByText("false")).toBeTruthy();
    expect(screen.getByText("16000-16100, 8080")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "确认应用" }));
    await waitFor(() => {
      expect(applySpy).toHaveBeenCalledWith("ag-online", "plan-123");
    });
  });

  it("displays 409 referencing frp_servers list on unpair conflict and enforces viewer read-only mode", async () => {
    mockRole("admin");
    vi.spyOn(agentApi, "list").mockResolvedValue({ items: [SAMPLE_AGENTS[0]] });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(agentApi, "listSnapshots").mockResolvedValue({ items: [] });
    vi.spyOn(agentApi, "remove").mockRejectedValue(
      new APIError("agent is still referenced by frp servers", 409, undefined, {
        references: ["frp_server:edge-primary"],
      }),
    );

    renderAgentsPage();
    expect(await screen.findByText("vps-edge-1")).toBeTruthy();

    fireEvent.click(screen.getByTitle("解除配对"));
    const confirmBtns = await screen.findAllByRole("button", {
      name: "解除配对",
    });
    fireEvent.click(confirmBtns[confirmBtns.length - 1]);

    expect(await screen.findByText("frp_server:edge-primary")).toBeTruthy();

    // Switch to viewer role -> write controls must be hidden
    cleanup();
    vi.restoreAllMocks();
    mockRole("viewer");
    vi.spyOn(agentApi, "list").mockResolvedValue({ items: [SAMPLE_AGENTS[0]] });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(agentApi, "listSnapshots").mockResolvedValue({ items: [] });

    renderAgentsPage();
    expect(await screen.findByText("vps-edge-1")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "配对新 Agent" })).toBeNull();
    expect(screen.queryByRole("button", { name: "保存并预览应用" })).toBeNull();
  });

  it("renders structured expected and actual SPKI fields on fingerprint_mismatch", async () => {
    mockRole("admin");
    vi.spyOn(agentApi, "list").mockResolvedValue({ items: [] });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(agentApi, "pair").mockRejectedValue(
      new APIError("peer SPKI SHA-256 fingerprint mismatch", 502, undefined, {
        code: "fingerprint_mismatch",
        expected_spki: "sha256:0000expected",
        actual_spki: "sha256:9999observed",
      }),
    );

    renderAgentsPage();
    const pairBtns = await screen.findAllByRole("button", {
      name: "配对新 Agent",
    });
    fireEvent.click(pairBtns[0]);

    fireEvent.change(screen.getByLabelText("名称"), {
      target: { value: "edge-x" },
    });
    fireEvent.change(screen.getByLabelText("Agent HTTPS 地址"), {
      target: { value: "https://203.0.113.10:9443" },
    });
    fireEvent.change(screen.getByLabelText("SPKI SHA-256 指纹"), {
      target: { value: "sha256:0000expected" },
    });
    const pairCodeInput = screen.getByLabelText(
      "一次性配对码",
    ) as HTMLInputElement;
    expect(pairCodeInput.type).toBe("password");
    fireEvent.change(pairCodeInput, {
      target: { value: "PAIR-CODE-1234" },
    });
    fireEvent.click(screen.getByRole("button", { name: "验证指纹并配对" }));

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toMatch(/SPKI 公钥指纹不匹配/);
    expect(alert.textContent).toContain("sha256:0000expected");
    expect(alert.textContent).toContain("sha256:9999observed");
    // 敏感配对码不得回显在错误提示或可见文本中
    expect(alert.textContent).not.toContain("PAIR-CODE-1234");
    expect(document.body.textContent).not.toContain("PAIR-CODE-1234");
  });

  it("keeps pair dialog zero-write on cancel and never echoes secret pair code on auth failure", async () => {
    mockRole("admin");
    vi.spyOn(agentApi, "list").mockResolvedValue({ items: [] });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    const pairSpy = vi
      .spyOn(agentApi, "pair")
      .mockRejectedValue(new APIError("pair code rejected", 401));

    renderAgentsPage();
    const pairBtns = await screen.findAllByRole("button", {
      name: "配对新 Agent",
    });
    fireEvent.click(pairBtns[0]);

    fireEvent.change(screen.getByLabelText("名称"), {
      target: { value: "edge-cancel" },
    });
    fireEvent.change(screen.getByLabelText("Agent HTTPS 地址"), {
      target: { value: "https://203.0.113.11:9443" },
    });
    fireEvent.change(screen.getByLabelText("SPKI SHA-256 指纹"), {
      target: { value: "sha256:1111expected" },
    });
    fireEvent.change(screen.getByLabelText("一次性配对码"), {
      target: { value: "SECRET-PAIR-9999" },
    });

    // 取消时不发起任何配对写请求
    fireEvent.click(screen.getByRole("button", { name: "取消" }));
    expect(pairSpy).not.toHaveBeenCalled();

    // 重新打开并提交后，即使后端报错也不回显敏感配对码
    fireEvent.click(pairBtns[0]);
    fireEvent.click(screen.getByRole("button", { name: "验证指纹并配对" }));

    const alert = await screen.findByRole("alert");
    expect(pairSpy).toHaveBeenCalledTimes(1);
    expect(alert.textContent).toBeTruthy();
    expect(alert.textContent).not.toContain("SECRET-PAIR-9999");
    expect(document.body.textContent).not.toContain("SECRET-PAIR-9999");
  });

  it("preserves user-edited dirty frps config fields across background agent list refreshes", async () => {
    mockRole("admin");
    const listSpy = vi.spyOn(agentApi, "list").mockResolvedValue({
      items: [SAMPLE_AGENTS[0]],
    });
    vi.spyOn(secretsApi, "listSecrets").mockResolvedValue({ items: [] });
    vi.spyOn(agentApi, "listSnapshots").mockResolvedValue({ items: [] });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <AgentsSettingsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );

    const bindInput = (await screen.findByLabelText(
      "服务端口（bindPort）",
    )) as HTMLInputElement;
    await waitFor(() => {
      expect(bindInput.value).toBe("7000");
    });

    // 用户编辑端口
    fireEvent.change(bindInput, { target: { value: "7443" } });
    expect(bindInput.value).toBe("7443");

    // 模拟 30 秒后台轮询返回新的对象引用
    listSpy.mockResolvedValueOnce({
      items: [
        {
          ...SAMPLE_AGENTS[0],
          last_seen: "2026-12-12T10:05:00Z",
        },
      ],
    });
    await qc.invalidateQueries({ queryKey: ["agents"] });
    await waitFor(() => {
      expect(listSpy).toHaveBeenCalledTimes(2);
    });

    // 用户正在编辑的字段不得被后台刷新覆盖
    expect(bindInput.value).toBe("7443");
  });
});

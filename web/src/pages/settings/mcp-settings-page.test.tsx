import type { ReactNode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import { systemApi } from "@/lib/api/system-api";
import * as authModule from "@/lib/auth";
import {
  ALL_MCP_CATEGORIES,
  isPlaintextHttpDisallowedByCLI,
  mcpApi,
  type MCPTokenDTO,
} from "@/lib/api/mcp-api";
import MCPSettingsPage from "./mcp-settings-page";

function mockRole(role: "admin" | "viewer") {
  vi.spyOn(authModule, "useAuth").mockReturnValue({
    initialized: true,
    user: {
      id: `u-${role}`,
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

function renderWithProviders(ui: ReactNode) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={["/settings/mcp"]}>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const SAMPLE_TOKEN: MCPTokenDTO = {
  id: "tok-1",
  name: "claude-home",
  token_prefix: "omn_mcp_Ab12",
  categories: ["diagnostics", "link", "audit"],
  enabled: true,
  last_used_at: "2026-12-12T10:00:00Z",
  created_by: "u-admin",
  created: "2026-12-12T09:00:00Z",
  updated: "2026-12-12T10:00:00Z",
};

describe("Settings -> MCP UI", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("blocks viewer with 403 guard without calling MCP admin APIs", async () => {
    await i18n.changeLanguage("zh");
    mockRole("viewer");
    const listSpy = vi.spyOn(mcpApi, "listTokens");

    renderWithProviders(<MCPSettingsPage />);
    expect(screen.getByText(/403/)).toBeInTheDocument();
    expect(listSpy).not.toHaveBeenCalled();
  });

  it("requires data-sharing confirmation checkbox before creation and displays plaintext token once", async () => {
    await i18n.changeLanguage("zh");
    mockRole("admin");

    vi.spyOn(mcpApi, "listTokens").mockResolvedValue({
      items: [],
      categories: [...ALL_MCP_CATEGORIES],
    });
    vi.spyOn(systemApi, "queryAudit").mockResolvedValue({
      page: 1,
      perPage: 50,
      totalItems: 0,
      totalPages: 0,
      items: [],
    });
    const createSpy = vi.spyOn(mcpApi, "createToken").mockResolvedValue({
      token: SAMPLE_TOKEN,
      plaintext_token: "omn_mcp_ONETIME_PLAINTEXT_TOKEN_1234567890",
    });

    const user = userEvent.setup();
    renderWithProviders(<MCPSettingsPage />);

    // Verify primary snippets recommend --token-file (0600) and NEVER pass --token flag
    const claudeSnippet = await screen.findByTestId("mcp-claude-snippet");
    expect(claudeSnippet.textContent).toContain("--token-file ~/.config/ohmynet/mcp-token");
    expect(claudeSnippet.textContent).not.toContain("--token ");
    expect(claudeSnippet.textContent).not.toContain("OHMYNET_MCP_TOKEN");
    const jsonSnippet = screen.getByTestId("mcp-json-snippet");
    expect(jsonSnippet.textContent).toContain("--token-file");
    expect(jsonSnippet.textContent).not.toContain("OHMYNET_MCP_TOKEN");
    // Secondary env-var alternative retains OHMYNET_MCP_TOKEN alongside risk warning
    const envSnippet = screen.getByTestId("mcp-env-snippet");
    expect(envSnippet.textContent).toContain("OHMYNET_MCP_TOKEN");
    expect(screen.getByTestId("mcp-env-risk-warning")).toHaveTextContent(
      "Shell 历史记录",
    );

    await user.click(screen.getByTestId("mcp-create-token-btn"));

    // Data-sharing warning copy visible & submit disabled until checkbox ticked
    const notice = await screen.findByTestId("mcp-data-sharing-notice");
    expect(notice).toHaveTextContent(
      "AI 客户端读取的内容（包括设备名、内网和公网地址、域名、访问记录）可能会发送给 AI 服务商",
    );

    await user.type(screen.getByTestId("mcp-token-name-input"), "claude-home");
    const submitBtn = screen.getByTestId("mcp-create-submit-btn");
    expect(submitBtn).toBeDisabled();

    await user.click(screen.getByTestId("mcp-ack-checkbox"));
    expect(submitBtn).not.toBeDisabled();

    await user.click(submitBtn);
    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledWith(
        expect.objectContaining({
          name: "claude-home",
          acknowledge_data_sharing: true,
          categories: ALL_MCP_CATEGORIES,
        }),
      );
    });

    // Plaintext token shown once with close warning
    const tokenInput = (await screen.findByTestId(
      "mcp-plaintext-token-input",
    )) as HTMLInputElement;
    expect(tokenInput.value).toBe("omn_mcp_ONETIME_PLAINTEXT_TOKEN_1234567890");
    expect(screen.getByText(/关闭后无法再次查看/)).toBeInTheDocument();
  });

  it("renders token list, recent mcp.tool_call audit entries, and confirms revocation", async () => {
    await i18n.changeLanguage("zh");
    mockRole("admin");

    vi.spyOn(mcpApi, "listTokens").mockResolvedValue({
      items: [SAMPLE_TOKEN],
      categories: [...ALL_MCP_CATEGORIES],
    });
    vi.spyOn(systemApi, "queryAudit").mockResolvedValue({
      page: 1,
      perPage: 50,
      totalItems: 1,
      totalPages: 1,
      items: [
        {
          id: "aud-1",
          time: "2026-12-12T10:05:00Z",
          actor: "mcp:claude-home",
          action: "mcp.tool_call",
          target: "get_network_profile",
          result: "ok",
          detail: { item_count: 1, truncated: false },
          ip: "127.0.0.1",
        },
      ],
    });
    const deleteSpy = vi.spyOn(mcpApi, "deleteToken").mockResolvedValue();

    const user = userEvent.setup();
    renderWithProviders(<MCPSettingsPage />);

    expect(await screen.findByTestId("mcp-token-row-tok-1")).toBeInTheDocument();
    expect(screen.getByText("claude-home")).toBeInTheDocument();
    expect(screen.getByText("omn_mcp_Ab12…")).toBeInTheDocument();
    expect(screen.getByText("get_network_profile")).toBeInTheDocument();
    expect(screen.getByText("mcp:claude-home")).toBeInTheDocument();

    // Revoke flow with AlertDialog confirmation
    await user.click(screen.getByTestId("mcp-revoke-btn-tok-1"));
    const confirmBtn = await screen.findByTestId("mcp-revoke-confirm-btn");
    await user.click(confirmBtn);
    await waitFor(() => {
      expect(deleteSpy).toHaveBeenCalledWith("tok-1");
    });
  });

  it("warns when admin UI origin uses plaintext http:// with dotted hostname or non-private IP", async () => {
    // Pure helper matrix aligned with CLI ValidateServerURL
    expect(isPlaintextHttpDisallowedByCLI("http://nas.lan:8787")).toBe(true);
    expect(isPlaintextHttpDisallowedByCLI("http://ohmynet.example.com")).toBe(true);
    expect(isPlaintextHttpDisallowedByCLI("http://203.0.113.10:8787")).toBe(true);
    expect(isPlaintextHttpDisallowedByCLI("http://100.64.1.2:8787")).toBe(true);

    expect(isPlaintextHttpDisallowedByCLI("http://127.0.0.1:8787")).toBe(false);
    expect(isPlaintextHttpDisallowedByCLI("http://[::1]:8787")).toBe(false);
    expect(isPlaintextHttpDisallowedByCLI("http://localhost:8787")).toBe(false);
    expect(isPlaintextHttpDisallowedByCLI("http://nas:8787")).toBe(false);
    expect(isPlaintextHttpDisallowedByCLI("http://192.168.1.10:8787")).toBe(false);
    expect(isPlaintextHttpDisallowedByCLI("http://[fd00::1]:8787")).toBe(false);
    expect(isPlaintextHttpDisallowedByCLI("https://nas.example.com")).toBe(false);

    await i18n.changeLanguage("zh");
    mockRole("admin");
    vi.spyOn(mcpApi, "listTokens").mockResolvedValue({
      items: [],
      categories: [...ALL_MCP_CATEGORIES],
    });
    vi.spyOn(systemApi, "queryAudit").mockResolvedValue({
      page: 1,
      perPage: 50,
      totalItems: 0,
      totalPages: 0,
      items: [],
    });

    const origLocation = window.location;
    Object.defineProperty(window, "location", {
      configurable: true,
      value: { ...origLocation, origin: "http://nas.lan:8787" },
    });
    try {
      renderWithProviders(<MCPSettingsPage />);
      const warning = await screen.findByTestId("mcp-http-origin-warning");
      expect(warning).toHaveTextContent("http://nas.lan:8787");
      expect(warning).toHaveTextContent("HTTPS");
    } finally {
      Object.defineProperty(window, "location", {
        configurable: true,
        value: origLocation,
      });
    }
  });
});

import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor, act } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import {
  QueryClient,
  QueryClientProvider,
  useQuery,
} from "@tanstack/react-query";
import { AuthProvider, useAuth } from "./auth";
import { authApi, type UserInfo } from "./api/auth-api";
import { setStoredToken } from "./http-client";

const userA: UserInfo = {
  id: "user_a",
  email: "alice@example.com",
  name: "Alice",
  role: "admin",
};

const userB: UserInfo = {
  id: "user_b",
  email: "bob@example.com",
  name: "Bob",
  role: "admin",
};

function TestHarness({
  fetchSecretData,
}: {
  fetchSecretData: () => Promise<string>;
}) {
  const { user, login, logout, refresh } = useAuth();
  const { data } = useQuery({
    queryKey: ["user-private-data"],
    queryFn: fetchSecretData,
    enabled: Boolean(user),
    // 使用 Infinity 模拟在 staleTime 窗口内切换账号的场景：若缓存未清空将直接回显上一用户数据。
    staleTime: Infinity,
  });

  return (
    <div>
      <div data-testid="current-user">{user ? user.email : "anonymous"}</div>
      <div data-testid="cached-data">{data ?? "empty"}</div>
      <button
        type="button"
        onClick={() => {
          void login("alice@example.com", "pass-a");
        }}
      >
        login-a
      </button>
      <button
        type="button"
        onClick={() => {
          void login("bob@example.com", "pass-b");
        }}
      >
        login-b
      </button>
      <button
        type="button"
        onClick={() => {
          void logout();
        }}
      >
        logout
      </button>
      <button
        type="button"
        onClick={() => {
          void refresh();
        }}
      >
        refresh
      </button>
    </div>
  );
}

describe("AuthProvider React Query cache isolation", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    setStoredToken(null);
  });

  it("clears React Query cache across logout and re-login as another user", async () => {
    vi.spyOn(authApi, "authStatus").mockResolvedValue({
      initialized: true,
    });
    vi.spyOn(authApi, "logout").mockResolvedValue(undefined);
    vi.spyOn(authApi, "login").mockImplementation(async ({ email }) => {
      if (email === userA.email) {
        return { token: "tok-a", user: userA };
      }
      return { token: "tok-b", user: userB };
    });

    let activeBackendData = "secret-from-user-A";
    let resolveUserBQuery: ((val: string) => void) | null = null;
    const fetchSecretData = vi.fn(() => {
      if (activeBackendData === "pending-user-B") {
        return new Promise<string>((resolve) => {
          resolveUserBQuery = resolve;
        });
      }
      return Promise.resolve(activeBackendData);
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <TestHarness fetchSecretData={fetchSecretData} />
        </AuthProvider>
      </QueryClientProvider>,
    );

    const user = userEvent.setup();

    await user.click(screen.getByRole("button", { name: "login-a" }));
    await waitFor(() => {
      expect(screen.getByTestId("current-user")).toHaveTextContent(
        "alice@example.com",
      );
      expect(screen.getByTestId("cached-data")).toHaveTextContent(
        "secret-from-user-A",
      );
    });

    // 登出后缓存应立即清空
    await user.click(screen.getByRole("button", { name: "logout" }));
    await waitFor(() => {
      expect(screen.getByTestId("current-user")).toHaveTextContent("anonymous");
    });
    expect(qc.getQueryData(["user-private-data"])).toBeUndefined();

    // 以另一用户登录：在 B 的请求尚未返回前，绝不能闪现或复用 A 的缓存数据
    activeBackendData = "pending-user-B";
    await user.click(screen.getByRole("button", { name: "login-b" }));
    await waitFor(() => {
      expect(screen.getByTestId("current-user")).toHaveTextContent(
        "bob@example.com",
      );
    });
    expect(screen.getByTestId("cached-data")).toHaveTextContent("empty");
    expect(fetchSecretData).toHaveBeenCalledTimes(2);

    await act(async () => {
      resolveUserBQuery?.("secret-from-user-B");
    });
    await waitFor(() => {
      expect(screen.getByTestId("cached-data")).toHaveTextContent(
        "secret-from-user-B",
      );
    });
  });

  it("clears React Query cache on 401 unauthorized event", async () => {
    vi.spyOn(authApi, "authStatus").mockResolvedValue({
      initialized: true,
    });
    vi.spyOn(authApi, "login").mockResolvedValue({ token: "tok-a", user: userA });

    const fetchSecretData = vi.fn().mockResolvedValue("sensitive-session-data");
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <TestHarness fetchSecretData={fetchSecretData} />
        </AuthProvider>
      </QueryClientProvider>,
    );

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "login-a" }));
    await waitFor(() => {
      expect(screen.getByTestId("cached-data")).toHaveTextContent(
        "sensitive-session-data",
      );
    });
    expect(qc.getQueryData(["user-private-data"])).toBe(
      "sensitive-session-data",
    );

    // 模拟后端返回 401 派发的全局事件
    await act(async () => {
      window.dispatchEvent(new CustomEvent("ohmynet:unauthorized"));
    });

    await waitFor(() => {
      expect(screen.getByTestId("current-user")).toHaveTextContent("anonymous");
    });
    expect(qc.getQueryData(["user-private-data"])).toBeUndefined();
    expect(screen.getByTestId("cached-data")).toHaveTextContent("empty");
  });

  it("clears React Query cache when switching users directly via login", async () => {
    vi.spyOn(authApi, "authStatus").mockResolvedValue({
      initialized: true,
    });
    vi.spyOn(authApi, "login").mockImplementation(async ({ email }) => {
      if (email === userA.email) {
        return { token: "tok-a", user: userA };
      }
      return { token: "tok-b", user: userB };
    });

    let current = "data-for-A";
    const fetchSecretData = vi.fn(() => Promise.resolve(current));
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <TestHarness fetchSecretData={fetchSecretData} />
        </AuthProvider>
      </QueryClientProvider>,
    );

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "login-a" }));
    await waitFor(() => {
      expect(screen.getByTestId("cached-data")).toHaveTextContent("data-for-A");
    });

    // 未经过 logout 直接切换登录到用户 B，也应清空旧缓存并重新拉取
    current = "data-for-B";
    await user.click(screen.getByRole("button", { name: "login-b" }));
    await waitFor(() => {
      expect(screen.getByTestId("current-user")).toHaveTextContent(
        "bob@example.com",
      );
      expect(screen.getByTestId("cached-data")).toHaveTextContent("data-for-B");
    });
    expect(fetchSecretData).toHaveBeenCalledTimes(2);
  });

  it("clears React Query cache when refresh fails after a user was logged in", async () => {
    const authStatusSpy = vi.spyOn(authApi, "authStatus").mockResolvedValue({
      initialized: true,
    });
    vi.spyOn(authApi, "login").mockResolvedValue({ token: "tok-a", user: userA });

    const fetchSecretData = vi.fn().mockResolvedValue("sensitive-user-a-data");
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={qc}>
        <AuthProvider>
          <TestHarness fetchSecretData={fetchSecretData} />
        </AuthProvider>
      </QueryClientProvider>,
    );

    const user = userEvent.setup();
    await user.click(screen.getByRole("button", { name: "login-a" }));
    await waitFor(() => {
      expect(screen.getByTestId("current-user")).toHaveTextContent(
        "alice@example.com",
      );
      expect(screen.getByTestId("cached-data")).toHaveTextContent(
        "sensitive-user-a-data",
      );
    });
    expect(qc.getQueryData(["user-private-data"])).toBe(
      "sensitive-user-a-data",
    );

    // 刷新状态时 authStatus 网络失败：必须将用户置空并清空已登录用户的查询缓存。
    authStatusSpy.mockRejectedValueOnce(new Error("network down"));
    await user.click(screen.getByRole("button", { name: "refresh" }));

    await waitFor(() => {
      expect(screen.getByTestId("current-user")).toHaveTextContent("anonymous");
    });
    expect(qc.getQueryData(["user-private-data"])).toBeUndefined();
    expect(screen.getByTestId("cached-data")).toHaveTextContent("empty");
  });
});

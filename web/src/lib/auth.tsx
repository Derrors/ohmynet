import * as React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { authApi, type UserInfo } from "./api/auth-api";
import {
  APIError,
  getStoredToken,
  setStoredToken,
  UNAUTHORIZED_EVENT,
} from "./http-client";

interface AuthContextValue {
  initialized: boolean | null;
  user: UserInfo | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  setup: (
    token: string,
    email: string,
    password: string,
    name: string,
  ) => Promise<void>;
  logout: () => Promise<void>;
  refresh: () => Promise<void>;
}

const AuthContext = React.createContext<AuthContextValue | undefined>(
  undefined,
);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const queryClient = useQueryClient();
  const [initialized, setInitialized] = React.useState<boolean | null>(null);
  const [user, setUser] = React.useState<UserInfo | null>(null);
  const [loading, setLoading] = React.useState(true);
  const lastUserIdRef = React.useRef<string | null>(null);

  const clearAuthCache = React.useCallback(() => {
    void queryClient.cancelQueries();
    queryClient.clear();
  }, [queryClient]);

  const refresh = React.useCallback(async () => {
    setLoading(true);
    try {
      const status = await authApi.authStatus();
      setInitialized(status.initialized);
      if (!status.initialized) {
        setStoredToken(null);
        lastUserIdRef.current = null;
        setUser(null);
        clearAuthCache();
        return;
      }

      const token = getStoredToken();
      if (!token) {
        if (lastUserIdRef.current !== null) {
          clearAuthCache();
        }
        lastUserIdRef.current = null;
        setUser(null);
        return;
      }

      try {
        const me = await authApi.me();
        if (lastUserIdRef.current && lastUserIdRef.current !== me.id) {
          clearAuthCache();
        }
        lastUserIdRef.current = me.id;
        setUser(me);
      } catch (err) {
        if (err instanceof APIError && err.status === 401) {
          setStoredToken(null);
        }
        lastUserIdRef.current = null;
        setUser(null);
        clearAuthCache();
      }
    } catch {
      // 网络不可用时保持未登录态，避免卡死界面；若此前已登录则清空缓存避免跨会话残留
      if (lastUserIdRef.current !== null) {
        clearAuthCache();
      }
      lastUserIdRef.current = null;
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, [clearAuthCache]);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const onUnauthorized = () => {
      setStoredToken(null);
      lastUserIdRef.current = null;
      setUser(null);
      clearAuthCache();
    };
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => {
      window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    };
  }, [clearAuthCache]);

  const setup = React.useCallback(
    async (token: string, email: string, password: string, name: string) => {
      const res = await authApi.setup({ token, email, password, name });
      clearAuthCache();
      setStoredToken(res.token);
      setInitialized(true);
      lastUserIdRef.current = res.user.id;
      setUser(res.user);
    },
    [clearAuthCache],
  );

  const login = React.useCallback(
    async (email: string, password: string) => {
      const res = await authApi.login({ email, password });
      clearAuthCache();
      setStoredToken(res.token);
      setInitialized(true);
      lastUserIdRef.current = res.user.id;
      setUser(res.user);
    },
    [clearAuthCache],
  );

  const logout = React.useCallback(async () => {
    try {
      await authApi.logout();
    } catch {
      // 即便服务端会话已失效也清理本地 token
    } finally {
      setStoredToken(null);
      lastUserIdRef.current = null;
      setUser(null);
      clearAuthCache();
    }
  }, [clearAuthCache]);

  const value = React.useMemo<AuthContextValue>(
    () => ({ initialized, user, loading, login, setup, logout, refresh }),
    [initialized, user, loading, login, setup, logout, refresh],
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth(): AuthContextValue {
  const ctx = React.useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return ctx;
}

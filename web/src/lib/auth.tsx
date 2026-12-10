import * as React from "react";
import {
  api,
  APIError,
  getStoredToken,
  setStoredToken,
  type UserInfo,
} from "./api";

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
  const [initialized, setInitialized] = React.useState<boolean | null>(null);
  const [user, setUser] = React.useState<UserInfo | null>(null);
  const [loading, setLoading] = React.useState(true);

  const refresh = React.useCallback(async () => {
    setLoading(true);
    try {
      const status = await api.authStatus();
      setInitialized(status.initialized);
      if (!status.initialized) {
        setStoredToken(null);
        setUser(null);
        return;
      }

      const token = getStoredToken();
      if (!token) {
        setUser(null);
        return;
      }

      try {
        const me = await api.me();
        setUser(me);
      } catch (err) {
        if (err instanceof APIError && err.status === 401) {
          setStoredToken(null);
        }
        setUser(null);
      }
    } catch {
      // 网络不可用时保持未登录态，避免卡死界面
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void refresh();
  }, [refresh]);

  React.useEffect(() => {
    if (typeof window === "undefined") return;
    const onUnauthorized = () => {
      setStoredToken(null);
      setUser(null);
    };
    window.addEventListener("ohmynet:unauthorized", onUnauthorized);
    return () => {
      window.removeEventListener("ohmynet:unauthorized", onUnauthorized);
    };
  }, []);

  const setup = React.useCallback(
    async (token: string, email: string, password: string, name: string) => {
      const res = await api.setup({ token, email, password, name });
      setStoredToken(res.token);
      setInitialized(true);
      setUser(res.user);
    },
    [],
  );

  const login = React.useCallback(async (email: string, password: string) => {
    const res = await api.login({ email, password });
    setStoredToken(res.token);
    setInitialized(true);
    setUser(res.user);
  }, []);

  const logout = React.useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // 即便服务端会话已失效也清理本地 token
    } finally {
      setStoredToken(null);
      setUser(null);
    }
  }, []);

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

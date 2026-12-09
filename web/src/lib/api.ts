export const AUTH_TOKEN_KEY = "ohmynet-auth-token";

export class APIError extends Error {
  status: number;
  retryAfter?: number;

  constructor(message: string, status: number, retryAfter?: number) {
    super(message);
    this.name = "APIError";
    this.status = status;
    this.retryAfter = retryAfter;
  }
}

export interface HealthResponse {
  code: number;
  message: string;
  data: {
    version: string;
    commit: string;
    build_time: string;
    secrets_key_mismatch?: boolean;
    canBackup?: boolean;
    realIP?: string;
    possibleProxyHeader?: string;
  };
}

export interface UserInfo {
  id: string;
  email: string;
  name: string;
  role: string;
}

export interface AuthResponse {
  token: string;
  user: UserInfo;
}

export interface SecretMetadata {
  id: string;
  name: string;
  kind: string;
  description: string;
  key_version: number;
  created: string;
  updated: string;
}

export interface AuditEntry {
  id: string;
  time: string;
  actor: string;
  action: string;
  target: string;
  result: "ok" | "error";
  detail: Record<string, unknown>;
  ip: string;
}

export interface AuditPage {
  page: number;
  perPage: number;
  totalItems: number;
  totalPages: number;
  items: AuditEntry[];
}

export function getStoredToken(): string | null {
  try {
    return window.localStorage.getItem(AUTH_TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null) {
  try {
    if (token) {
      window.localStorage.setItem(AUTH_TOKEN_KEY, token);
    } else {
      window.localStorage.removeItem(AUTH_TOKEN_KEY);
    }
  } catch {
    // ignore
  }
}

async function request<T>(
  path: string,
  init: RequestInit = {},
  auth = true,
): Promise<T> {
  const headers = new Headers(init.headers);
  if (init.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  if (auth) {
    const token = getStoredToken();
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
  }

  const res = await fetch(path, {
    ...init,
    headers,
  });

  if (res.status === 204) {
    return undefined as T;
  }

  const text = await res.text();
  let parsed: Record<string, unknown> | null = null;
  if (text) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      parsed = null;
    }
  }

  if (!res.ok) {
    const msg =
      (parsed && typeof parsed.message === "string" && parsed.message) ||
      (parsed && typeof parsed.error === "string" && parsed.error) ||
      res.statusText ||
      `HTTP ${res.status}`;
    const retryAfter =
      parsed && typeof parsed.retry_after === "number"
        ? parsed.retry_after
        : undefined;
    throw new APIError(msg, res.status, retryAfter);
  }

  return (parsed ?? {}) as T;
}

export const api = {
  health(): Promise<HealthResponse> {
    return request<HealthResponse>("/api/health", {}, false);
  },

  authStatus(): Promise<{ initialized: boolean }> {
    return request<{ initialized: boolean }>("/api/auth/status", {}, false);
  },

  setup(body: {
    token: string;
    email: string;
    password: string;
    name?: string;
  }): Promise<AuthResponse> {
    return request<AuthResponse>(
      "/api/auth/setup",
      { method: "POST", body: JSON.stringify(body) },
      false,
    );
  },

  login(body: { email: string; password: string }): Promise<AuthResponse> {
    return request<AuthResponse>(
      "/api/auth/login",
      { method: "POST", body: JSON.stringify(body) },
      false,
    );
  },

  logout(): Promise<void> {
    return request<void>("/api/auth/logout", { method: "POST" }, true);
  },

  me(): Promise<UserInfo> {
    return request<UserInfo>("/api/auth/me", {}, true);
  },

  listSecrets(): Promise<{ items: SecretMetadata[] }> {
    return request<{ items: SecretMetadata[] }>("/api/secrets", {}, true);
  },

  createSecret(body: {
    name: string;
    kind: string;
    description: string;
    value: string;
  }): Promise<SecretMetadata> {
    return request<SecretMetadata>(
      "/api/secrets",
      { method: "POST", body: JSON.stringify(body) },
      true,
    );
  },

  updateSecret(
    id: string,
    body: {
      name?: string;
      kind?: string;
      description?: string;
      value?: string;
    },
  ): Promise<SecretMetadata> {
    return request<SecretMetadata>(
      `/api/secrets/${encodeURIComponent(id)}`,
      { method: "PATCH", body: JSON.stringify(body) },
      true,
    );
  },

  deleteSecret(id: string): Promise<void> {
    return request<void>(
      `/api/secrets/${encodeURIComponent(id)}`,
      { method: "DELETE" },
      true,
    );
  },

  queryAudit(params: {
    page?: number;
    perPage?: number;
    action?: string;
    actor?: string;
    from?: string;
    to?: string;
  }): Promise<AuditPage> {
    const qs = new URLSearchParams();
    if (params.page) qs.set("page", String(params.page));
    if (params.perPage) qs.set("perPage", String(params.perPage));
    if (params.action) qs.set("action", params.action);
    if (params.actor) qs.set("actor", params.actor);
    if (params.from) qs.set("from", params.from);
    if (params.to) qs.set("to", params.to);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<AuditPage>(`/api/audit${suffix}`, {}, true);
  },
};

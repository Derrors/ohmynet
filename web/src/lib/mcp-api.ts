import { APIError, getStoredToken } from "./api";

export type MCPCategory =
  | "diagnostics"
  | "link"
  | "traffic"
  | "devices"
  | "exposure"
  | "audit";

export const ALL_MCP_CATEGORIES: MCPCategory[] = [
  "diagnostics",
  "link",
  "traffic",
  "devices",
  "exposure",
  "audit",
];

export interface MCPTokenDTO {
  id: string;
  name: string;
  token_prefix: string;
  categories: MCPCategory[];
  enabled: boolean;
  expires_at?: string;
  last_used_at?: string;
  created_by?: string;
  created: string;
  updated: string;
}

export interface CreateMCPTokenInput {
  name: string;
  categories: MCPCategory[];
  expires_at?: string;
  acknowledge_data_sharing: boolean;
}

export interface CreateMCPTokenResult {
  token: MCPTokenDTO;
  plaintext_token: string;
}

export interface UpdateMCPTokenInput {
  name?: string;
  categories?: MCPCategory[];
  enabled?: boolean;
  expires_at?: string;
  clear_expires_at?: boolean;
}

async function mcpRequest<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  if (
    init.body !== undefined &&
    !(init.body instanceof FormData) &&
    !headers.has("Content-Type")
  ) {
    headers.set("Content-Type", "application/json");
  }
  const token = getStoredToken();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const res = await fetch(path, { ...init, headers });
  if (res.status === 204) {
    return undefined as T;
  }
  let payload: Record<string, unknown> | undefined;
  try {
    payload = (await res.json()) as Record<string, unknown>;
  } catch {
    payload = undefined;
  }
  if (!res.ok) {
    const message =
      (typeof payload?.message === "string" && payload.message) ||
      res.statusText ||
      `HTTP ${res.status}`;
    throw new APIError(message, res.status, undefined, payload);
  }
  return payload as T;
}

export const mcpApi = {
  listTokens(): Promise<{ items: MCPTokenDTO[]; categories: MCPCategory[] }> {
    return mcpRequest<{ items: MCPTokenDTO[]; categories: MCPCategory[] }>(
      "/api/mcp/tokens",
    );
  },

  createToken(input: CreateMCPTokenInput): Promise<CreateMCPTokenResult> {
    return mcpRequest<CreateMCPTokenResult>("/api/mcp/tokens", {
      method: "POST",
      body: JSON.stringify(input),
    });
  },

  updateToken(id: string, input: UpdateMCPTokenInput): Promise<MCPTokenDTO> {
    return mcpRequest<MCPTokenDTO>(
      `/api/mcp/tokens/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        body: JSON.stringify(input),
      },
    );
  },

  deleteToken(id: string): Promise<void> {
    return mcpRequest<void>(`/api/mcp/tokens/${encodeURIComponent(id)}`, {
      method: "DELETE",
    });
  },
};

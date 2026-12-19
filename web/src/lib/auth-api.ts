import { request } from "./http-client";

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

export const authApi = {
  authStatus(): Promise<{ initialized: boolean }> {
    return request<{ initialized: boolean }>("/api/auth/status", {
      auth: false,
    });
  },

  setup(body: {
    token: string;
    email: string;
    password: string;
    name?: string;
  }): Promise<AuthResponse> {
    return request<AuthResponse>("/api/auth/setup", {
      method: "POST",
      body: JSON.stringify(body),
      auth: false,
    });
  },

  login(body: { email: string; password: string }): Promise<AuthResponse> {
    return request<AuthResponse>("/api/auth/login", {
      method: "POST",
      body: JSON.stringify(body),
      auth: false,
    });
  },

  logout(): Promise<void> {
    return request<void>("/api/auth/logout", {
      method: "POST",
      dispatchUnauthorized: false,
    });
  },

  me(): Promise<UserInfo> {
    return request<UserInfo>("/api/auth/me", {
      dispatchUnauthorized: false,
    });
  },
};

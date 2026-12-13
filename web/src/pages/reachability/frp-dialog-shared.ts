export const SECRET_NONE = "__none__";
export const AGENT_NONE = "__none__";

export function extractHostFromAgentURL(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname;
  } catch {
    return "";
  }
}

export const SERVER_PROTOCOLS: Array<{ value: string; disabled?: boolean }> = [
  { value: "tcp" },
  { value: "websocket" },
  { value: "wss" },
  { value: "kcp", disabled: true },
  { value: "quic", disabled: true },
];

export const SERVER_AUTH_METHODS: Array<{ value: string; disabled?: boolean }> = [
  { value: "token" },
  { value: "none" },
  { value: "oidc", disabled: true },
];

export const PROXY_TYPES: Array<{ value: string; disabled?: boolean }> = [
  { value: "tcp" },
  { value: "udp" },
  { value: "http" },
  { value: "https" },
  { value: "tcpmux" },
  { value: "stcp" },
  { value: "sudp" },
  { value: "xtcp", disabled: true },
];

export const PROXY_PLUGINS: Array<{ value: string; disabled?: boolean }> = [
  { value: "__none__" },
  { value: "https2http" },
  { value: "https2https" },
  { value: "http2http" },
  { value: "http2https" },
  { value: "tls2raw" },
  { value: "static_file" },
  { value: "unix_domain_socket" },
  { value: "http_proxy", disabled: true },
  { value: "socks5", disabled: true },
];

export const VISITOR_TYPES: Array<{ value: string; disabled?: boolean }> = [
  { value: "stcp" },
  { value: "sudp" },
  { value: "xtcp", disabled: true },
];

export const textareaClass =
  "flex min-h-[84px] w-full rounded-md border border-input bg-transparent px-3 py-2 text-xs font-mono shadow-xs placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50";

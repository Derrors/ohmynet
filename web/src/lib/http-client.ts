export const AUTH_TOKEN_KEY = "ohmynet-auth-token";
export const UNAUTHORIZED_EVENT = "ohmynet:unauthorized";

/**
 * 统一的后端 API 错误对象，包含 HTTP 状态码、限流等待秒数、结构化错误码与参数。
 */
export class ApiError extends Error {
  status: number;
  retryAfter?: number;
  code?: string;
  params?: Record<string, unknown>;
  data?: Record<string, unknown>;

  constructor(
    message: string,
    status: number,
    retryAfter?: number,
    data?: Record<string, unknown>,
    code?: string,
    params?: Record<string, unknown>,
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.retryAfter = retryAfter;
    this.data = data;
    this.code =
      code ?? (typeof data?.code === "string" ? data.code : undefined);
    this.params =
      params ??
      (data?.params &&
      typeof data.params === "object" &&
      !Array.isArray(data.params)
        ? (data.params as Record<string, unknown>)
        : undefined);
  }
}

/** 兼容既有调用方的别名导出（与 ApiError 为同一类引用） */
export { ApiError as APIError };

export function getStoredToken(): string | null {
  try {
    return window.localStorage.getItem(AUTH_TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) {
      window.localStorage.setItem(AUTH_TOKEN_KEY, token);
    } else {
      window.localStorage.removeItem(AUTH_TOKEN_KEY);
    }
  } catch {
    // 隐私模式或存储受限时静默忽略
  }
}

export interface RequestOptions extends RequestInit {
  /** 是否自动附加 Bearer Token，默认 true */
  auth?: boolean;
  /** 遇到 401 时是否派发全局 ohmynet:unauthorized 事件；默认跟随 auth（登录/初始化等接口可显式关闭） */
  dispatchUnauthorized?: boolean;
  /** 便捷 JSON 请求体，传入后自动序列化并设置 Content-Type */
  json?: unknown;
}

/**
 * 解析限流等待秒数：优先读取 HTTP Retry-After 响应头（支持秒数或 HTTP-date），
 * 其次读取 JSON 响应体中的 retry_after 字段。
 */
function parseRetryAfter(
  res: Response,
  parsedObj?: Record<string, unknown>,
): number | undefined {
  const headerRaw = res.headers.get("Retry-After");
  if (headerRaw) {
    const trimmed = headerRaw.trim();
    if (/^\d+$/.test(trimmed)) {
      const sec = Number.parseInt(trimmed, 10);
      if (Number.isFinite(sec) && sec > 0) return sec;
    } else {
      const parsedDate = Date.parse(trimmed);
      if (!Number.isNaN(parsedDate)) {
        const delta = Math.ceil((parsedDate - Date.now()) / 1000);
        if (delta > 0) return delta;
      }
    }
  }

  const bodyVal = parsedObj?.retry_after;
  if (typeof bodyVal === "number" && Number.isFinite(bodyVal) && bodyVal > 0) {
    return bodyVal;
  }
  if (typeof bodyVal === "string" && /^\d+$/.test(bodyVal.trim())) {
    const sec = Number.parseInt(bodyVal.trim(), 10);
    if (Number.isFinite(sec) && sec > 0) return sec;
  }
  return undefined;
}

function isBinaryOrFormBody(body: BodyInit): boolean {
  return (
    (typeof FormData !== "undefined" && body instanceof FormData) ||
    (typeof Blob !== "undefined" && body instanceof Blob) ||
    (typeof URLSearchParams !== "undefined" &&
      body instanceof URLSearchParams) ||
    body instanceof ArrayBuffer ||
    ArrayBuffer.isView(body)
  );
}

/**
 * 统一 HTTP 请求入口：处理认证头、JSON/FormData 内容类型、204/空响应/非 JSON 响应、
 * 401 全局事件通知、429 Retry-After 解析与 AbortSignal 透传。
 */
export async function request<T>(
  path: string,
  options: RequestOptions = {},
): Promise<T> {
  const {
    auth = true,
    dispatchUnauthorized,
    json,
    headers: initHeaders,
    body: initBody,
    ...fetchInit
  } = options;

  const headers = new Headers(initHeaders);
  const body: BodyInit | null | undefined =
    json !== undefined ? JSON.stringify(json) : initBody;

  if (
    body !== undefined &&
    body !== null &&
    !isBinaryOrFormBody(body) &&
    !headers.has("Content-Type")
  ) {
    headers.set("Content-Type", "application/json");
  }

  if (auth && !headers.has("Authorization")) {
    const token = getStoredToken();
    if (token) {
      headers.set("Authorization", `Bearer ${token}`);
    }
  }

  const res = await fetch(path, {
    ...fetchInit,
    body,
    headers,
  });

  if (res.status === 204) {
    return undefined as T;
  }

  const text = await res.text();
  let parsed: unknown = undefined;
  let parsedObj: Record<string, unknown> | undefined;

  if (text) {
    try {
      parsed = JSON.parse(text);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        parsedObj = parsed as Record<string, unknown>;
      }
    } catch {
      parsedObj = { message: text };
    }
  }

  if (!res.ok) {
    const shouldDispatch401 = dispatchUnauthorized ?? auth;
    if (
      res.status === 401 &&
      shouldDispatch401 &&
      typeof window !== "undefined"
    ) {
      window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT));
    }
    const msg =
      (typeof parsedObj?.message === "string" && parsedObj.message) ||
      (typeof parsedObj?.error === "string" && parsedObj.error) ||
      res.statusText ||
      `HTTP ${res.status}`;
    const retryAfter = parseRetryAfter(res, parsedObj);
    const code =
      typeof parsedObj?.code === "string" ? parsedObj.code : undefined;
    const params =
      parsedObj?.params &&
      typeof parsedObj.params === "object" &&
      !Array.isArray(parsedObj.params)
        ? (parsedObj.params as Record<string, unknown>)
        : undefined;
    throw new ApiError(msg, res.status, retryAfter, parsedObj, code, params);
  }

  if (!text) {
    return undefined as T;
  }
  return (parsed !== undefined ? parsed : text) as T;
}

export function buildUrl(
  base: string,
  params?: Record<string, string | number | boolean | undefined | null>,
): string {
  if (!params) return base;
  const searchParams = new URLSearchParams();
  Object.entries(params).forEach(([key, value]) => {
    if (value !== undefined && value !== null && value !== "") {
      searchParams.set(key, String(value));
    }
  });
  const query = searchParams.toString();
  return query ? `${base}?${query}` : base;
}

export function getJson<T>(path: string, options?: RequestOptions): Promise<T> {
  return request<T>(path, { ...options, method: "GET" });
}

export function postJson<T>(
  path: string,
  body?: unknown,
  options?: RequestOptions,
): Promise<T> {
  return request<T>(path, {
    ...options,
    method: "POST",
    ...(body !== undefined ? { json: body } : {}),
  });
}

export function putJson<T>(
  path: string,
  body?: unknown,
  options?: RequestOptions,
): Promise<T> {
  return request<T>(path, {
    ...options,
    method: "PUT",
    ...(body !== undefined ? { json: body } : {}),
  });
}

export function patchJson<T>(
  path: string,
  body?: unknown,
  options?: RequestOptions,
): Promise<T> {
  return request<T>(path, {
    ...options,
    method: "PATCH",
    ...(body !== undefined ? { json: body } : {}),
  });
}

export function deleteJson<T>(
  path: string,
  body?: unknown,
  options?: RequestOptions,
): Promise<T> {
  return request<T>(path, {
    ...options,
    method: "DELETE",
    ...(body !== undefined ? { json: body } : {}),
  });
}

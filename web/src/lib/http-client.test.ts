import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  ApiError,
  APIError,
  buildUrl,
  getStoredToken,
  request,
  setStoredToken,
  UNAUTHORIZED_EVENT,
} from "./http-client";

describe("http-client", () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    setStoredToken(null);
    fetchMock.mockReset();
    vi.stubGlobal("fetch", fetchMock);
  });

  afterEach(() => {
    setStoredToken(null);
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("exports APIError as an identical alias of ApiError", () => {
    const err = new ApiError("failed", 400);
    expect(err instanceof ApiError).toBe(true);
    expect(err instanceof APIError).toBe(true);
    expect(ApiError).toBe(APIError);
  });

  it("attaches Bearer token and JSON Content-Type for JSON payloads", async () => {
    setStoredToken("demo-jwt-token");
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    const data = await request<{ ok: boolean }>("/api/demo", {
      method: "POST",
      json: { a: 1 },
    });
    expect(data).toEqual({ ok: true });

    const [, init] = fetchMock.mock.calls[0];
    const headers = new Headers(init?.headers);
    expect(headers.get("Authorization")).toBe("Bearer demo-jwt-token");
    expect(headers.get("Content-Type")).toBe("application/json");
    expect(init?.body).toBe(JSON.stringify({ a: 1 }));
    expect(getStoredToken()).toBe("demo-jwt-token");
  });

  it("never sets Content-Type: application/json when body is FormData", async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ uploaded: true }), { status: 200 }),
    );
    const fd = new FormData();
    fd.append("name", "sample");

    const res = await request<{ uploaded: boolean }>("/api/upload", {
      method: "POST",
      body: fd,
    });
    expect(res).toEqual({ uploaded: true });

    const [, init] = fetchMock.mock.calls[0];
    const headers = new Headers(init?.headers);
    expect(headers.has("Content-Type")).toBe(false);
    expect(init?.body).toBe(fd);
  });

  it("handles 204 No Content, empty 200, and non-JSON responses safely", async () => {
    fetchMock.mockResolvedValueOnce(new Response(null, { status: 204 }));
    expect(await request<void>("/api/items/1", { method: "DELETE" })).toBeUndefined();

    fetchMock.mockResolvedValueOnce(new Response("", { status: 200 }));
    expect(await request<void>("/api/empty")).toBeUndefined();

    fetchMock.mockResolvedValueOnce(
      new Response("plain-ok-body", { status: 200 }),
    );
    expect(await request<string>("/api/text")).toBe("plain-ok-body");

    fetchMock.mockResolvedValueOnce(
      new Response("gateway timeout text", { status: 504 }),
    );
    await expect(request("/api/slow")).rejects.toMatchObject({
      status: 504,
      message: "gateway timeout text",
    });
  });

  it("parses message, error, code, and params fields from error JSON", async () => {
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: "conflict_detected",
          code: "E_CONFLICT",
          params: { field: "domain" },
        }),
        { status: 409 },
      ),
    );

    try {
      await request("/api/records/1", {
        method: "PUT",
        json: { name: "example" },
      });
      expect.unreachable("should throw");
    } catch (err) {
      expect(err).toBeInstanceOf(ApiError);
      const apiErr = err as ApiError;
      expect(apiErr.status).toBe(409);
      expect(apiErr.message).toBe("conflict_detected");
      expect(apiErr.code).toBe("E_CONFLICT");
      expect(apiErr.params).toEqual({ field: "domain" });
      expect(apiErr.data?.code).toBe("E_CONFLICT");
    }
  });

  it("parses Retry-After from HTTP header (seconds & HTTP-date) and JSON retry_after", async () => {
    // 1. Retry-After header (seconds)
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: "rate limited" }), {
        status: 429,
        headers: { "Retry-After": "45" },
      }),
    );
    await expect(request("/api/limited-1")).rejects.toMatchObject({
      status: 429,
      retryAfter: 45,
    });

    // 2. Retry-After header (HTTP-date)
    const futureDate = new Date(Date.now() + 30_000).toUTCString();
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ message: "rate limited" }), {
        status: 429,
        headers: { "Retry-After": futureDate },
      }),
    );
    try {
      await request("/api/limited-2");
      expect.unreachable("should throw");
    } catch (err) {
      expect((err as ApiError).retryAfter).toBeGreaterThanOrEqual(25);
      expect((err as ApiError).retryAfter).toBeLessThanOrEqual(32);
    }

    // 3. JSON body retry_after fallback
    fetchMock.mockResolvedValueOnce(
      new Response(
        JSON.stringify({ message: "too many requests", retry_after: 18 }),
        { status: 429 },
      ),
    );
    await expect(request("/api/limited-3")).rejects.toMatchObject({
      status: 429,
      retryAfter: 18,
    });
  });

  it("dispatches ohmynet:unauthorized on 401 and respects opt-out flag", async () => {
    const listener = vi.fn();
    window.addEventListener(UNAUTHORIZED_EVENT, listener);

    try {
      // 普通受保护接口 401 派发事件
      fetchMock.mockResolvedValueOnce(
        new Response(JSON.stringify({ message: "unauthorized" }), {
          status: 401,
        }),
      );
      await expect(request("/api/protected")).rejects.toMatchObject({
        status: 401,
      });
      expect(listener).toHaveBeenCalledTimes(1);

      // 登录等 auth=false 接口 401 不派发事件
      fetchMock.mockResolvedValueOnce(
        new Response(JSON.stringify({ message: "bad credentials" }), {
          status: 401,
        }),
      );
      await expect(
        request("/api/auth/login", {
          method: "POST",
          json: { email: "a@example.com" },
          auth: false,
        }),
      ).rejects.toMatchObject({ status: 401 });
      expect(listener).toHaveBeenCalledTimes(1);

      // 显式关闭 dispatchUnauthorized 时不派发事件
      fetchMock.mockResolvedValueOnce(
        new Response(JSON.stringify({ message: "expired" }), { status: 401 }),
      );
      await expect(
        request("/api/auth/me", {
          method: "PATCH",
          json: {},
          auth: true,
          dispatchUnauthorized: false,
        }),
      ).rejects.toMatchObject({ status: 401 });
      expect(listener).toHaveBeenCalledTimes(1);
    } finally {
      window.removeEventListener(UNAUTHORIZED_EVENT, listener);
    }
  });

  it("passes AbortSignal through to fetch and builds clean URLs", async () => {
    const controller = new AbortController();
    fetchMock.mockResolvedValueOnce(
      new Response(JSON.stringify({ ok: true }), { status: 200 }),
    );

    await request("/api/abortable", { signal: controller.signal });
    const [, init] = fetchMock.mock.calls[0];
    expect(init?.signal).toBe(controller.signal);

    expect(
      buildUrl("/api/items", {
        page: 2,
        search: "",
        tag: undefined,
        empty: null,
        active: true,
      }),
    ).toBe("/api/items?page=2&active=true");
    expect(buildUrl("/api/items", { a: undefined })).toBe("/api/items");
  });
});

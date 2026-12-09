import { describe, expect, it, vi, afterEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import "@/i18n";
import { api } from "@/lib/api";
import { OverviewPage } from "./overview-page";

describe("OverviewPage", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders version, commit, and build time from /api/health", async () => {
    vi.spyOn(api, "health").mockResolvedValue({
      code: 200,
      message: "API is healthy.",
      data: {
        version: "0.1.0-m0",
        commit: "deadbeef",
        build_time: "2026-12-09T14:00:00Z",
      },
    });

    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });

    render(
      <QueryClientProvider client={qc}>
        <OverviewPage />
      </QueryClientProvider>,
    );

    await waitFor(() => {
      expect(screen.getByText("0.1.0-m0")).toBeInTheDocument();
    });
    expect(screen.getByText("deadbeef")).toBeInTheDocument();
    expect(screen.getByText("2026-12-09T14:00:00Z")).toBeInTheDocument();
    expect(screen.getByText("API is healthy.")).toBeInTheDocument();
  });
});

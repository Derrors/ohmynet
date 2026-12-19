import { describe, it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import "@/i18n";
import i18n from "@/i18n";
import { systemApi, type UpdateStatus } from "@/lib/api/system-api";
import { AboutPage } from "./about-page";

function renderAbout() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <AboutPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("AboutPage", () => {
  beforeEach(async () => {
    vi.restoreAllMocks();
    await i18n.changeLanguage("zh");
  });

  it("renders version, commit, systemd upgrade command, and zero update trigger buttons", async () => {
    const status: UpdateStatus = {
      current_version: "v0.1.0",
      commit: "abc1234",
      build_time: "2026-12-13T04:00:00Z",
      deployment: "systemd",
      update_policy: "check",
      checked_at: "2026-12-13T05:00:00Z",
      latest_version: "v0.2.0",
      update_available: true,
      last_apply_at: "2026-12-12T03:00:00Z",
      last_apply_from: "v0.0.9",
      last_apply_to: "v0.1.0",
      last_apply_result: "ok",
      last_snapshot_id: "v0.0.9-20261212T030000Z",
    };
    vi.spyOn(systemApi, "getUpdateStatus").mockResolvedValue(status);

    renderAbout();

    await waitFor(() => {
      expect(screen.getByTestId("about-current-version")).toHaveTextContent(
        "v0.1.0",
      );
    });
    expect(screen.getByTestId("about-commit")).toHaveTextContent("abc1234");
    expect(screen.getByTestId("about-deployment")).toHaveTextContent(
      "原生 systemd 服务",
    );
    expect(screen.getByTestId("about-latest-version")).toHaveTextContent(
      "v0.2.0",
    );
    expect(screen.getByTestId("about-upgrade-command")).toHaveTextContent(
      "sudo ohmynet update apply",
    );
    expect(screen.getByTestId("about-last-apply-result")).toHaveTextContent(
      "成功",
    );

    // Strictly verify there are NO trigger/check/install buttons (only optional copy-command button)
    const buttons = screen.queryAllByRole("button");
    expect(buttons).toHaveLength(1);
    expect(buttons[0]).toHaveTextContent("复制命令");
  });

  it("renders container image tag upgrade command and rollback details", async () => {
    await i18n.changeLanguage("en");
    const status: UpdateStatus = {
      current_version: "v0.1.0",
      commit: "def5678",
      build_time: "2026-12-13T04:00:00Z",
      deployment: "container",
      update_policy: "check",
      checked_at: "2026-12-13T05:00:00Z",
      latest_version: "v0.2.0",
      update_available: true,
      last_apply_at: "2026-12-13T04:30:00Z",
      last_apply_from: "v0.1.0",
      last_apply_to: "v0.2.0",
      last_apply_result: "rolled_back",
      last_apply_error: "health check timed out",
    };
    vi.spyOn(systemApi, "getUpdateStatus").mockResolvedValue(status);

    renderAbout();

    await waitFor(() => {
      expect(screen.getByTestId("about-deployment")).toHaveTextContent(
        "Docker Container",
      );
    });
    expect(screen.getByTestId("about-upgrade-card")).toHaveTextContent(
      "ghcr.io/derrors/ohmynet:v0.2.0",
    );
    expect(screen.getByTestId("about-upgrade-command")).toHaveTextContent(
      "docker compose pull",
    );
    expect(screen.getByTestId("about-last-apply-result")).toHaveTextContent(
      "Rolled Back",
    );
    expect(screen.getByTestId("about-last-apply-error")).toHaveTextContent(
      "health check timed out",
    );
  });

  it("hides upgrade command card when already up to date and renders dev note", async () => {
    const status: UpdateStatus = {
      current_version: "dev",
      commit: "deadbee",
      build_time: "unknown",
      deployment: "unknown",
      update_policy: "check",
      checked_at: "2026-12-13T05:00:00Z",
      latest_version: "v0.2.0",
      update_available: false,
      note: "development build (dev): automatic version comparison disabled",
    };
    vi.spyOn(systemApi, "getUpdateStatus").mockResolvedValue(status);

    renderAbout();

    await waitFor(() => {
      expect(screen.getByTestId("about-current-version")).toHaveTextContent(
        "dev",
      );
    });
    expect(screen.queryByTestId("about-upgrade-card")).not.toBeInTheDocument();
    expect(screen.getByTestId("about-note")).toHaveTextContent(
      "development build",
    );
    expect(screen.queryAllByRole("button")).toHaveLength(0);
  });
});

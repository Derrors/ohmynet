import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import i18n from "@/i18n";
import { APIError } from "@/lib/http-client";
import { acmeApi, type ACMEAccountDTO } from "@/lib/api/acme-api";
import * as authModule from "@/lib/auth";
import ACMESettingsPage from "./acme-settings-page";

function mockRole(role: "admin" | "viewer") {
  vi.spyOn(authModule, "useAuth").mockReturnValue({
    initialized: true,
    user: {
      id: role === "admin" ? "u-admin" : "u-viewer",
      email: `${role}@example.com`,
      name: role,
      role,
    },
    loading: false,
    login: vi.fn(),
    setup: vi.fn(),
    logout: vi.fn(),
    refresh: vi.fn(),
  });
}

function renderACMEPage() {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={["/settings/acme"]}>
        <ACMESettingsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const SAMPLE_ACCOUNT: ACMEAccountDTO = {
  id: "acc-1",
  ca: "letsencrypt",
  directory_url: "https://acme.example.com/directory",
  email: "ops@example.com",
  key: "sec-acme-1",
  registration_uri: "https://acme.example.com/acct/1",
  has_ca_bundle: false,
  created: "2026-12-19T00:00:00Z",
  updated: "2026-12-19T00:00:00Z",
};

describe("ACMESettingsPage", () => {
  beforeEach(async () => {
    await i18n.changeLanguage("zh");
  });

  afterEach(async () => {
    cleanup();
    vi.restoreAllMocks();
    await i18n.changeLanguage("zh");
  });

  it("renders AdminOnlyGuard for viewer and makes zero ACME API calls", async () => {
    mockRole("viewer");
    const listSpy = vi
      .spyOn(acmeApi, "listAccounts")
      .mockResolvedValue({ items: [SAMPLE_ACCOUNT], export_enabled: false });
    const createSpy = vi.spyOn(acmeApi, "createAccount");
    const deleteSpy = vi.spyOn(acmeApi, "deleteAccount");

    renderACMEPage();

    expect(screen.getByText(i18n.t("settings.forbidden.title"))).toBeTruthy();
    expect(
      screen.queryByRole("button", { name: i18n.t("settings.acme.create") }),
    ).toBeNull();
    expect(listSpy).not.toHaveBeenCalled();
    expect(createSpy).not.toHaveBeenCalled();
    expect(deleteSpy).not.toHaveBeenCalled();
  });

  it("creates an ACME account for admin and refuses backend errors with localized feedback", async () => {
    mockRole("admin");
    vi.spyOn(acmeApi, "listAccounts").mockResolvedValue({
      items: [],
      export_enabled: false,
    });
    const createSpy = vi
      .spyOn(acmeApi, "createAccount")
      .mockRejectedValueOnce(new APIError("HTTP 502 Bad Gateway", 502))
      .mockResolvedValueOnce(SAMPLE_ACCOUNT);

    renderACMEPage();

    fireEvent.click(
      await screen.findByRole("button", {
        name: i18n.t("settings.acme.create"),
      }),
    );

    // Cancel closes dialog without calling createAccount
    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("settings.acme.cancel") }),
    );
    expect(createSpy).not.toHaveBeenCalled();

    // Reopen, fill email, first submit fails -> localized alert shown without raw HTTP string
    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("settings.acme.create") }),
    );
    fireEvent.change(screen.getByLabelText(i18n.t("settings.acme.email")), {
      target: { value: "ops@example.com" },
    });
    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("settings.acme.save") }),
    );

    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBeTruthy();
    expect(alert.textContent).not.toContain("HTTP 502");
    expect(createSpy).toHaveBeenCalledTimes(1);

    // Retry succeeds and submits exact payload
    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("settings.acme.save") }),
    );
    await waitFor(() => {
      expect(createSpy).toHaveBeenCalledTimes(2);
    });
    expect(createSpy).toHaveBeenLastCalledWith({
      ca: "letsencrypt",
      email: "ops@example.com",
    });
  });

  it("validates custom CA directory_url before calling createAccount and guards account deletion with confirmation", async () => {
    mockRole("admin");
    vi.spyOn(acmeApi, "listAccounts").mockResolvedValue({
      items: [SAMPLE_ACCOUNT],
      export_enabled: false,
    });
    const createSpy = vi
      .spyOn(acmeApi, "createAccount")
      .mockResolvedValue(SAMPLE_ACCOUNT);
    const deleteSpy = vi
      .spyOn(acmeApi, "deleteAccount")
      .mockResolvedValue(undefined);

    renderACMEPage();

    expect(await screen.findByText("ops@example.com")).toBeTruthy();

    // Open create dialog, switch CA to custom, submit empty directory_url -> client validation blocks write
    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("settings.acme.create") }),
    );
    fireEvent.click(screen.getByRole("combobox"));
    fireEvent.click(
      await screen.findByRole("option", {
        name: i18n.t("settings.acme.caOptions.custom"),
      }),
    );
    fireEvent.submit(
      screen
        .getByRole("button", { name: i18n.t("settings.acme.save") })
        .closest("form")!,
    );
    expect(
      await screen.findByText(i18n.t("settings.acme.directoryUrlRequired")),
    ).toBeTruthy();
    expect(createSpy).not.toHaveBeenCalled();

    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("settings.acme.cancel") }),
    );

    // Delete button opens AlertDialog; Cancel performs zero writes; Confirm calls deleteAccount("acc-1")
    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("settings.acme.delete") }),
    );
    fireEvent.click(
      await screen.findByRole("button", {
        name: i18n.t("settings.acme.cancel"),
      }),
    );
    expect(deleteSpy).not.toHaveBeenCalled();

    fireEvent.click(
      screen.getByRole("button", { name: i18n.t("settings.acme.delete") }),
    );
    const deleteButtons = await screen.findAllByRole("button", {
      name: i18n.t("settings.acme.delete"),
    });
    fireEvent.click(deleteButtons[deleteButtons.length - 1]);

    await waitFor(() => {
      expect(deleteSpy).toHaveBeenCalledTimes(1);
      expect(deleteSpy).toHaveBeenCalledWith("acc-1");
    });
  });
});

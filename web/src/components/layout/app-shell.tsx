/*
 * Adapted from neko-master (MIT License)
 * Source: https://github.com/foru17/neko-master (base commit: a45e01de4f78)
 * Original file: apps/web/app/[locale]/dashboard/page.tsx
 */

import { Outlet, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { toast } from "sonner";
import { useTranslation } from "react-i18next";
import { api } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Navigation } from "./navigation";
import { type HealthStatus } from "./nav-items";
import { Header } from "./header";

export function AppShell() {
  const { t } = useTranslation();
  const { user, logout } = useAuth();
  const navigate = useNavigate();

  const healthQuery = useQuery({
    queryKey: ["health"],
    queryFn: () => api.health(),
    refetchInterval: 30_000,
    retry: 1,
  });

  const healthStatus: HealthStatus = healthQuery.isSuccess
    ? "healthy"
    : healthQuery.isError
      ? "unhealthy"
      : "unknown";

  const handleLogout = async () => {
    await logout();
    toast.success(t("app.loggedOut"));
    navigate("/login", { replace: true });
  };

  return (
    <div className="flex min-h-screen bg-background">
      <Navigation
        healthStatus={healthStatus}
        userEmail={user?.email}
        onLogout={() => void handleLogout()}
      />
      <main className="flex-1 min-w-0">
        <Header
          healthStatus={healthStatus}
          version={healthQuery.data?.data?.version}
          userEmail={user?.email}
          onLogout={() => void handleLogout()}
        />
        <div className="p-4 lg:p-6 pb-24 lg:pb-6 max-w-7xl mx-auto">
          <Outlet />
        </div>
      </main>
    </div>
  );
}

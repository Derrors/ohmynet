/*
 * Adapted from neko-master (MIT License)
 * Source: https://github.com/foru17/neko-master (base commit: a45e01de4f78)
 * Original file: apps/web/app/[locale]/dashboard/page.tsx
 */

import { Outlet, useLocation, useNavigate } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { toast } from "sonner";
import { useTranslation } from "react-i18next";
import { ErrorBoundary } from "@/components/error-boundary";
import { healthQueryOptions } from "@/lib/queries/health-queries";
import { useAuth } from "@/lib/auth";
import { Navigation } from "./navigation";
import { type HealthStatus } from "./nav-items";
import { Header } from "./header";

export function AppShell() {
  const { t } = useTranslation();
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const healthQuery = useQuery(
    healthQueryOptions({
      refetchInterval: 30_000,
      retry: 1,
    }),
  );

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
        isAdmin={user?.role === "admin"}
        onLogout={() => void handleLogout()}
      />
      <main className="flex-1 min-w-0">
        <Header
          healthStatus={healthStatus}
          version={healthQuery.data?.data?.version}
          userEmail={user?.email}
          onLogout={() => void handleLogout()}
        />
        <div className="p-4 lg:p-6 pb-[calc(5.25rem+env(safe-area-inset-bottom))] lg:pb-6 max-w-7xl mx-auto">
          <ErrorBoundary variant="route" resetKey={location.pathname}>
            <Outlet />
          </ErrorBoundary>
        </div>
      </main>
    </div>
  );
}

import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Loader2 } from "lucide-react";
import { ThemeProvider } from "@/components/providers/theme-provider";
import { Toaster } from "@/components/ui/sonner";
import { AuthProvider, useAuth } from "@/lib/auth";
import { AppShell } from "@/components/layout/app-shell";
import { SetupPage } from "@/pages/setup-page";
import { LoginPage } from "@/pages/login-page";
import { OverviewPage } from "@/pages/overview-page";
import { PlaceholderPage } from "@/pages/placeholder-page";
import { DiagnosticsPage } from "@/pages/diagnostics/diagnostics-page";
import { DDNSPage } from "@/pages/reachability/ddns-page";
import { SettingsLayout } from "@/pages/settings/settings-layout";
import { SecretsPage } from "@/pages/settings/secrets-page";
import { AuditPage } from "@/pages/settings/audit-page";
import { AppearancePage } from "@/pages/settings/appearance-page";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      refetchOnWindowFocus: false,
    },
  },
});

function FullScreenLoading() {
  return (
    <div className="min-h-screen flex items-center justify-center bg-background">
      <Loader2 className="w-6 h-6 animate-spin text-primary" />
    </div>
  );
}

function ProtectedRoute({ children }: { children: React.ReactNode }) {
  const { initialized, user, loading } = useAuth();
  if (loading) return <FullScreenLoading />;
  if (initialized === false) return <Navigate to="/setup" replace />;
  if (!user) return <Navigate to="/login" replace />;
  return <>{children}</>;
}

function SetupRoute() {
  const { initialized, user, loading } = useAuth();
  if (loading) return <FullScreenLoading />;
  if (initialized === true) {
    return <Navigate to={user ? "/" : "/login"} replace />;
  }
  return <SetupPage />;
}

function LoginRoute() {
  const { initialized, user, loading } = useAuth();
  if (loading) return <FullScreenLoading />;
  if (initialized === false) return <Navigate to="/setup" replace />;
  if (user) return <Navigate to="/" replace />;
  return <LoginPage />;
}

export function AppRoutes() {
  return (
    <Routes>
      <Route path="/setup" element={<SetupRoute />} />
      <Route path="/login" element={<LoginRoute />} />
      <Route
        path="/"
        element={
          <ProtectedRoute>
            <AppShell />
          </ProtectedRoute>
        }
      >
        <Route index element={<OverviewPage />} />
        <Route
          path="traffic"
          element={<PlaceholderPage moduleKey="traffic" />}
        />
        <Route path="reachability" element={<DDNSPage />} />
        <Route path="reachability/ddns" element={<DDNSPage />} />
        <Route path="proxy" element={<PlaceholderPage moduleKey="proxy" />} />
        <Route
          path="devices"
          element={<PlaceholderPage moduleKey="devices" />}
        />
        <Route path="diagnostics" element={<DiagnosticsPage />} />
        <Route path="settings" element={<SettingsLayout />}>
          <Route index element={<Navigate to="/settings/secrets" replace />} />
          <Route path="secrets" element={<SecretsPage />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="appearance" element={<AppearancePage />} />
        </Route>
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export default function App() {
  return (
    <ThemeProvider defaultTheme="system">
      <QueryClientProvider client={queryClient}>
        <AuthProvider>
          <BrowserRouter>
            <AppRoutes />
          </BrowserRouter>
        </AuthProvider>
      </QueryClientProvider>
      <Toaster position="top-center" />
    </ThemeProvider>
  );
}

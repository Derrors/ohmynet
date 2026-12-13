import { lazy, Suspense, type ReactNode } from "react";
import {
  BrowserRouter,
  Navigate,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { Loader2 } from "lucide-react";
import { ErrorBoundary } from "@/components/error-boundary";
import { ThemeProvider } from "@/components/providers/theme-provider";
import { Toaster } from "@/components/ui/sonner";
import { AuthProvider, useAuth } from "@/lib/auth";

// 鉴权外壳按需懒加载，使未登录时的 /login 与 /setup 首屏无需下载导航栏和侧边栏代码
const AppShell = lazy(() =>
  import("@/components/layout/app-shell").then((m) => ({
    default: m.AppShell,
  })),
);

// 全部路由页面均按需懒加载，保持首屏（登录/概览）体积满足 M2b §7 预算
const SetupPage = lazy(() =>
  import("@/pages/setup-page").then((m) => ({ default: m.SetupPage })),
);
const LoginPage = lazy(() =>
  import("@/pages/login-page").then((m) => ({ default: m.LoginPage })),
);
const OverviewPage = lazy(() =>
  import("@/pages/overview-page").then((m) => ({ default: m.OverviewPage })),
);
const ProxyLayout = lazy(() => import("@/pages/proxy/proxy-layout"));
const ProxyTakeoverPage = lazy(
  () => import("@/pages/proxy/proxy-takeover-page"),
);
const ProxySourcesPage = lazy(() => import("@/pages/proxy/proxy-sources-page"));
const ProxyNodesPage = lazy(() => import("@/pages/proxy/proxy-nodes-page"));
const ProxyGroupsPage = lazy(() => import("@/pages/proxy/proxy-groups-page"));
const ProxyRulesPage = lazy(() => import("@/pages/proxy/proxy-rules-page"));
const ProxyConsolePage = lazy(() => import("@/pages/proxy/proxy-console-page"));
const ProxySubscriptionsPage = lazy(
  () => import("@/pages/proxy/proxy-subscriptions-page"),
);
const DiagnosticsLayout = lazy(
  () => import("@/pages/diagnostics/diagnostics-layout"),
);
const DiagnosticsPage = lazy(() =>
  import("@/pages/diagnostics/diagnostics-page").then((m) => ({
    default: m.DiagnosticsPage,
  })),
);
const LinkDiagnosticsPage = lazy(
  () => import("@/pages/diagnostics/link-diagnostics-page"),
);
const ReachabilityLayout = lazy(
  () => import("@/pages/reachability/reachability-layout"),
);
const ExposuresPage = lazy(
  () => import("@/pages/reachability/exposures-page"),
);
const ServicesPage = lazy(
  () => import("@/pages/reachability/services-page"),
);
const DDNSPage = lazy(() =>
  import("@/pages/reachability/ddns-page").then((m) => ({
    default: m.DDNSPage,
  })),
);
const CertificatesPage = lazy(
  () => import("@/pages/reachability/certificates-page"),
);
const IngressPage = lazy(() => import("@/pages/reachability/ingress-page"));
const FRPPage = lazy(() => import("@/pages/reachability/frp-page"));
const DevicesLayout = lazy(() => import("@/pages/devices/devices-layout"));
const DevicesPage = lazy(() => import("@/pages/devices/devices-page"));
const DeviceTopologyPage = lazy(
  () => import("@/pages/devices/device-topology-page"),
);
const SettingsLayout = lazy(() =>
  import("@/pages/settings/settings-layout").then((m) => ({
    default: m.SettingsLayout,
  })),
);
const SecretsPage = lazy(() =>
  import("@/pages/settings/secrets-page").then((m) => ({
    default: m.SecretsPage,
  })),
);
const MihomoSettingsPage = lazy(
  () => import("@/pages/settings/mihomo-settings-page"),
);
const AgentsSettingsPage = lazy(
  () => import("@/pages/settings/agents-settings-page"),
);
const ACMESettingsPage = lazy(
  () => import("@/pages/settings/acme-settings-page"),
);
const TrafficSettingsPage = lazy(
  () => import("@/pages/settings/traffic-settings-page"),
);
const DiscoverySettingsPage = lazy(
  () => import("@/pages/settings/discovery-settings-page"),
);
const MCPSettingsPage = lazy(
  () => import("@/pages/settings/mcp-settings-page"),
);
const AuditPage = lazy(() =>
  import("@/pages/settings/audit-page").then((m) => ({ default: m.AuditPage })),
);
const AppearancePage = lazy(() =>
  import("@/pages/settings/appearance-page").then((m) => ({
    default: m.AppearancePage,
  })),
);
const AboutPage = lazy(() =>
  import("@/pages/settings/about-page").then((m) => ({
    default: m.AboutPage,
  })),
);

// 流量分析子页（地图、规则流向图、Recharts 图表按子页拆包懒加载）
const TrafficLayout = lazy(() =>
  import("@/pages/traffic/traffic-layout").then((m) => ({
    default: m.TrafficLayout,
  })),
);
const TrafficOverviewPage = lazy(
  () => import("@/pages/traffic/traffic-overview-page"),
);
const TrafficDomainsPage = lazy(
  () => import("@/pages/traffic/traffic-domains-page"),
);
const TrafficCountriesPage = lazy(
  () => import("@/pages/traffic/traffic-countries-page"),
);
const TrafficProxiesPage = lazy(
  () => import("@/pages/traffic/traffic-proxies-page"),
);
const TrafficRulesPage = lazy(
  () => import("@/pages/traffic/traffic-rules-page"),
);
const TrafficDevicesPage = lazy(
  () => import("@/pages/traffic/traffic-devices-page"),
);
const TrafficInboundPage = lazy(
  () => import("@/pages/traffic/traffic-inbound-page"),
);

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

function PageLoading() {
  return (
    <div className="min-h-[40vh] flex items-center justify-center">
      <Loader2 className="w-5 h-5 animate-spin text-primary" />
    </div>
  );
}

function LazyPage({ children }: { children: ReactNode }) {
  const location = useLocation();
  return (
    <ErrorBoundary variant="route" resetKey={location.pathname}>
      <Suspense fallback={<PageLoading />}>{children}</Suspense>
    </ErrorBoundary>
  );
}

function ProtectedRoute({ children }: { children: ReactNode }) {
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
  return (
    <Suspense fallback={<FullScreenLoading />}>
      <SetupPage />
    </Suspense>
  );
}

function LoginRoute() {
  const { initialized, user, loading } = useAuth();
  if (loading) return <FullScreenLoading />;
  if (initialized === false) return <Navigate to="/setup" replace />;
  if (user) return <Navigate to="/" replace />;
  return (
    <Suspense fallback={<FullScreenLoading />}>
      <LoginPage />
    </Suspense>
  );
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
            <Suspense fallback={<FullScreenLoading />}>
              <AppShell />
            </Suspense>
          </ProtectedRoute>
        }
      >
        <Route
          index
          element={
            <LazyPage>
              <OverviewPage />
            </LazyPage>
          }
        />
        <Route
          path="traffic"
          element={
            <LazyPage>
              <TrafficLayout />
            </LazyPage>
          }
        >
          <Route
            index
            element={
              <LazyPage>
                <TrafficOverviewPage />
              </LazyPage>
            }
          />
          <Route
            path="domains"
            element={
              <LazyPage>
                <TrafficDomainsPage />
              </LazyPage>
            }
          />
          <Route
            path="ips"
            element={<Navigate to="/traffic/domains?tab=ips" replace />}
          />
          <Route
            path="countries"
            element={
              <LazyPage>
                <TrafficCountriesPage />
              </LazyPage>
            }
          />
          <Route
            path="proxies"
            element={
              <LazyPage>
                <TrafficProxiesPage />
              </LazyPage>
            }
          />
          <Route
            path="rules"
            element={
              <LazyPage>
                <TrafficRulesPage />
              </LazyPage>
            }
          />
          <Route
            path="devices"
            element={
              <LazyPage>
                <TrafficDevicesPage />
              </LazyPage>
            }
          />
          <Route
            path="inbound"
            element={
              <LazyPage>
                <TrafficInboundPage />
              </LazyPage>
            }
          />
        </Route>
        <Route
          path="reachability"
          element={
            <LazyPage>
              <ReachabilityLayout />
            </LazyPage>
          }
        >
          <Route
            index
            element={<Navigate to="/reachability/exposures" replace />}
          />
          <Route
            path="exposures"
            element={
              <LazyPage>
                <ExposuresPage />
              </LazyPage>
            }
          />
          <Route
            path="services"
            element={
              <LazyPage>
                <ServicesPage />
              </LazyPage>
            }
          />
          <Route
            path="ddns"
            element={
              <LazyPage>
                <DDNSPage />
              </LazyPage>
            }
          />
          <Route
            path="certificates"
            element={
              <LazyPage>
                <CertificatesPage />
              </LazyPage>
            }
          />
          <Route
            path="ingress"
            element={
              <LazyPage>
                <IngressPage />
              </LazyPage>
            }
          />
          <Route
            path="frp"
            element={
              <LazyPage>
                <FRPPage />
              </LazyPage>
            }
          />
        </Route>
        <Route
          path="proxy"
          element={
            <LazyPage>
              <ProxyLayout />
            </LazyPage>
          }
        >
          <Route index element={<Navigate to="/proxy/takeover" replace />} />
          <Route
            path="takeover"
            element={
              <LazyPage>
                <ProxyTakeoverPage />
              </LazyPage>
            }
          />
          <Route
            path="sources"
            element={
              <LazyPage>
                <ProxySourcesPage />
              </LazyPage>
            }
          />
          <Route
            path="nodes"
            element={
              <LazyPage>
                <ProxyNodesPage />
              </LazyPage>
            }
          />
          <Route
            path="groups"
            element={
              <LazyPage>
                <ProxyGroupsPage />
              </LazyPage>
            }
          />
          <Route
            path="rules"
            element={
              <LazyPage>
                <ProxyRulesPage />
              </LazyPage>
            }
          />
          <Route
            path="console"
            element={
              <LazyPage>
                <ProxyConsolePage />
              </LazyPage>
            }
          />
          <Route
            path="subscriptions"
            element={
              <LazyPage>
                <ProxySubscriptionsPage />
              </LazyPage>
            }
          />
        </Route>
        <Route
          path="devices"
          element={
            <LazyPage>
              <DevicesLayout />
            </LazyPage>
          }
        >
          <Route
            index
            element={
              <LazyPage>
                <DevicesPage />
              </LazyPage>
            }
          />
          <Route
            path="topology"
            element={
              <LazyPage>
                <DeviceTopologyPage />
              </LazyPage>
            }
          />
        </Route>
        <Route
          path="diagnostics"
          element={
            <LazyPage>
              <DiagnosticsLayout />
            </LazyPage>
          }
        >
          <Route
            index
            element={
              <LazyPage>
                <DiagnosticsPage />
              </LazyPage>
            }
          />
          <Route
            path="link"
            element={
              <LazyPage>
                <LinkDiagnosticsPage />
              </LazyPage>
            }
          />
        </Route>
        <Route
          path="settings"
          element={
            <LazyPage>
              <SettingsLayout />
            </LazyPage>
          }
        >
          <Route index element={<Navigate to="/settings/secrets" replace />} />
          <Route
            path="secrets"
            element={
              <LazyPage>
                <SecretsPage />
              </LazyPage>
            }
          />
          <Route
            path="mihomo"
            element={
              <LazyPage>
                <MihomoSettingsPage />
              </LazyPage>
            }
          />
          <Route
            path="agents"
            element={
              <LazyPage>
                <AgentsSettingsPage />
              </LazyPage>
            }
          />
          <Route
            path="acme"
            element={
              <LazyPage>
                <ACMESettingsPage />
              </LazyPage>
            }
          />
          <Route
            path="traffic"
            element={
              <LazyPage>
                <TrafficSettingsPage />
              </LazyPage>
            }
          />
          <Route
            path="discovery"
            element={
              <LazyPage>
                <DiscoverySettingsPage />
              </LazyPage>
            }
          />
          <Route
            path="mcp"
            element={
              <LazyPage>
                <MCPSettingsPage />
              </LazyPage>
            }
          />
          <Route
            path="audit"
            element={
              <LazyPage>
                <AuditPage />
              </LazyPage>
            }
          />
          <Route
            path="appearance"
            element={
              <LazyPage>
                <AppearancePage />
              </LazyPage>
            }
          />
          <Route
            path="about"
            element={
              <LazyPage>
                <AboutPage />
              </LazyPage>
            }
          />
        </Route>
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}

export default function App() {
  return (
    <ErrorBoundary variant="global">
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
    </ErrorBoundary>
  );
}

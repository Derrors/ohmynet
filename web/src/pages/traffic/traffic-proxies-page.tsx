/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/app/[locale]/dashboard/components/content/index.tsx (ProxiesContent)
 */

import { InteractiveProxyStats } from "@/components/features/traffic/interactive-proxy-stats";
import { useTrafficContext } from "@/lib/traffic-context";

export default function TrafficProxiesPage() {
  const {
    activeInstanceId,
    timeRange,
    autoRefresh,
    backendStatus,
    summary,
    deviceIPMap,
  } = useTrafficContext();

  return (
    <InteractiveProxyStats
      data={summary?.proxyStats}
      activeInstanceId={activeInstanceId}
      timeRange={timeRange}
      backendStatus={backendStatus}
      autoRefresh={autoRefresh}
      deviceIPMap={deviceIPMap}
    />
  );
}

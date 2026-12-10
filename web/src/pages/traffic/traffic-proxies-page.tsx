import { InteractiveProxyStats } from "@/components/features/traffic/interactive-proxy-stats";
import { useTrafficContext } from "./traffic-context";

export default function TrafficProxiesPage() {
  const {
    activeInstance,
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
      gatewayEnabled={Boolean(activeInstance?.enabled)}
      timeRange={timeRange}
      backendStatus={backendStatus}
      autoRefresh={autoRefresh}
      deviceIPMap={deviceIPMap}
    />
  );
}

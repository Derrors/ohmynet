import { InteractiveProxyStats } from "@/components/features/traffic/interactive-proxy-stats";
import { useTrafficContext } from "./traffic-context";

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

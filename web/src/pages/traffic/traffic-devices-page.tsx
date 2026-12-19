/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/app/[locale]/dashboard/components/content/index.tsx (DevicesContent)
 */

import { useMemo } from "react";
import { useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { InsightThreePanelSkeleton } from "@/components/ui/insight-skeleton";
import { InteractiveDeviceStats } from "@/components/features/traffic/interactive-device-stats";
import { trafficApi } from "@/lib/api/traffic-api";
import { useStableTimeRange } from "@/lib/hooks/use-stable-time-range";
import { getDevicesQueryKey } from "@/lib/queries/stats-query-keys";
import { QUERY_CONFIG } from "@/lib/queries/query-config";
import { keepPreviousByIdentity } from "@/lib/queries/query-placeholder";
import { useTrafficContext } from "@/lib/traffic-context";

export default function TrafficDevicesPage() {
  const [searchParams] = useSearchParams();
  const initialIP = searchParams.get("ip");
  const {
    activeInstanceId,
    timeRange,
    autoRefresh,
    backendStatus,
    summary,
    managedDevices,
    allowedDeviceKinds,
    deviceIPMap,
  } = useTrafficContext();

  const stableTimeRange = useStableTimeRange(timeRange, {
    roundToMinute: true,
  });

  const devicesQuery = useQuery({
    queryKey: getDevicesQueryKey(activeInstanceId, 50, stableTimeRange),
    queryFn: () => trafficApi.getDevices(activeInstanceId, 50, stableTimeRange),
    enabled: !!activeInstanceId && !summary?.deviceStats,
    staleTime: QUERY_CONFIG.STALE_TIME.REALTIME,
    placeholderData: (previousData, previousQuery) =>
      keepPreviousByIdentity(previousData, previousQuery, {
        instanceId: activeInstanceId ?? null,
        start: stableTimeRange?.start ?? "",
        end: stableTimeRange?.end ?? "",
      }),
  });

  const deviceStats = useMemo(
    () => summary?.deviceStats ?? devicesQuery.data ?? [],
    [summary?.deviceStats, devicesQuery.data],
  );

  if (!summary?.deviceStats && devicesQuery.isLoading && !devicesQuery.data) {
    return <InsightThreePanelSkeleton />;
  }

  return (
    <InteractiveDeviceStats
      data={deviceStats}
      managedDevices={managedDevices}
      allowedKinds={allowedDeviceKinds}
      deviceIPMap={deviceIPMap}
      initialSelectedIP={initialIP}
      activeInstanceId={activeInstanceId}
      timeRange={timeRange}
      backendStatus={backendStatus}
      autoRefresh={autoRefresh}
    />
  );
}

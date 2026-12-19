/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/app/[locale]/dashboard/components/content/index.tsx (RulesContent)
 */

import { InteractiveRuleStats } from "@/components/features/traffic/interactive-rule-stats";
import { useTrafficContext } from "@/lib/traffic-context";

export default function TrafficRulesPage() {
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
    <InteractiveRuleStats
      data={summary?.ruleStats}
      activeInstanceId={activeInstanceId}
      gatewayEnabled={Boolean(activeInstance?.enabled)}
      timeRange={timeRange}
      backendStatus={backendStatus}
      autoRefresh={autoRefresh}
      deviceIPMap={deviceIPMap}
    />
  );
}

import { InteractiveRuleStats } from "@/components/features/traffic/interactive-rule-stats";
import { useTrafficContext } from "./traffic-context";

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

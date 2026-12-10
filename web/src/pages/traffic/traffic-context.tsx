import * as React from "react";
import type { ConnectionStatus } from "@/lib/use-traffic-ws";
import type {
  CountryStats,
  DeviceDTO,
  DeviceKind,
  MihomoInstanceDTO,
  StatsSummary,
  TimePreset,
  TimeRange,
} from "@/lib/traffic-types";

export interface TrafficContextValue {
  instances: MihomoInstanceDTO[];
  activeInstance: MihomoInstanceDTO | undefined;
  activeInstanceId: string | undefined;
  setActiveInstanceId: (id: string) => void;
  timeRange: TimeRange;
  timePreset: TimePreset;
  setTimeRange: (range: TimeRange, preset: TimePreset) => void;
  autoRefresh: boolean;
  setAutoRefresh: React.Dispatch<React.SetStateAction<boolean>>;
  wsStatus: ConnectionStatus;
  backendStatus: "healthy" | "unhealthy" | "unknown";
  summary: StatsSummary | null;
  countryData: CountryStats[];
  summaryError: string | null;
  isLoading: boolean;
  isRefreshing: boolean;
  refreshNow: () => void;
  managedDevices: DeviceDTO[];
  allowedDeviceKinds: DeviceKind[];
  deviceIPMap: ReadonlyMap<string, DeviceDTO>;
}

export const TrafficContext = React.createContext<
  TrafficContextValue | undefined
>(undefined);

export function useTrafficContext(): TrafficContextValue {
  const ctx = React.useContext(TrafficContext);
  if (!ctx) {
    throw new Error("useTrafficContext must be used within TrafficLayout");
  }
  return ctx;
}

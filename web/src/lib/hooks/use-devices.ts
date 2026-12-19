import { useMemo } from "react";
import { useQuery } from "@tanstack/react-query";
import { trafficApi } from "../api/traffic-api";
import { buildDeviceIPMap } from "../device-ip";
import type { DeviceDTO, DeviceKind } from "../api/traffic-types";

export const MANAGED_DEVICES_QUERY_KEY = ["devices", "managed"] as const;

interface UseManagedDevicesOptions {
  enabled?: boolean;
  retry?: boolean | number;
  staleTime?: number;
}

export function useManagedDevices(
  enabledOrOptions: boolean | UseManagedDevicesOptions = true,
) {
  const options: UseManagedDevicesOptions =
    typeof enabledOrOptions === "boolean"
      ? { enabled: enabledOrOptions }
      : enabledOrOptions;
  const { enabled = true, retry, staleTime = 30_000 } = options;

  const query = useQuery({
    queryKey: MANAGED_DEVICES_QUERY_KEY,
    queryFn: () => trafficApi.listManagedDevices(),
    enabled,
    staleTime,
    ...(retry !== undefined ? { retry } : {}),
  });

  const devices: DeviceDTO[] = useMemo(
    () => query.data?.items ?? [],
    [query.data?.items],
  );
  const allowedKinds: DeviceKind[] = useMemo(
    () =>
      query.data?.allowed_kinds ?? [
        "ont",
        "router",
        "switch",
        "host",
        "client",
      ],
    [query.data?.allowed_kinds],
  );
  const ipMap = useMemo(() => buildDeviceIPMap(devices), [devices]);
  const unmatchedTrafficIPs = useMemo(
    () => query.data?.unmatched_traffic_ips ?? [],
    [query.data?.unmatched_traffic_ips],
  );

  return {
    ...query,
    devices,
    allowedKinds,
    ipMap,
    unmatchedTrafficIPs,
  };
}

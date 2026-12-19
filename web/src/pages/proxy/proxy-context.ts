import { useOutletContext } from "react-router-dom";
import type { MihomoInstanceDTO } from "@/lib/api/traffic-types";
import type { InstanceProxyStatus } from "@/lib/api/proxy-api";

export interface ProxyOutletContext {
  instanceId: string;
  instances: MihomoInstanceDTO[];
  selectedInstance: MihomoInstanceDTO | null;
  status: InstanceProxyStatus | null;
  statusLoading: boolean;
  refetchStatus: () => void;
  isAdmin: boolean;
}

export function useProxyContext(): ProxyOutletContext {
  return useOutletContext<ProxyOutletContext>();
}

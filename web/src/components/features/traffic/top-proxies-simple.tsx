/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/overview/top-proxies-simple.tsx
 */

import React from "react";
import { Server } from "lucide-react";
import { useTranslation } from "react-i18next";
import { simplifyProxyName } from "@/lib/stats-utils";
import type { ProxyStats } from "@/lib/api/traffic-types";
import { SimpleTopListCard } from "./simple-top-list-card";

interface TopProxiesSimpleProps {
  proxies: ProxyStats[];
  sortBy: "traffic" | "connections";
  onSortChange: (mode: "traffic" | "connections") => void;
  onViewAll?: () => void;
  isLoading?: boolean;
}

export const TopProxiesSimple = React.memo(function TopProxiesSimple({
  proxies,
  sortBy,
  onSortChange,
  onViewAll,
  isLoading,
}: TopProxiesSimpleProps) {
  const { t } = useTranslation();

  return (
    <SimpleTopListCard
      icon={<Server className="w-4 h-4" />}
      title={t("traffic.topProxies.title")}
      items={proxies}
      sortBy={sortBy}
      onSortChange={onSortChange}
      sortByTrafficLabel={t("traffic.topProxies.sortByTraffic")}
      sortByConnectionsLabel={t("traffic.topProxies.sortByConnections")}
      noDataLabel={t("traffic.topProxies.noData")}
      noDataHintLabel={t("traffic.topProxies.noDataHint")}
      viewAllLabel={t("traffic.topProxies.viewAll")}
      onViewAll={onViewAll}
      isLoading={isLoading}
      getKey={(proxyItem) => proxyItem.chain}
      getLabel={(proxyItem) => simplifyProxyName(proxyItem.chain)}
      getTooltip={(proxyItem) => proxyItem.chain}
    />
  );
});

/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/overview/top-domains-simple.tsx
 */

import React from "react";
import { Globe } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Favicon } from "@/components/common/favicon";
import type { DomainStats } from "@/lib/api/traffic-types";
import { SimpleTopListCard } from "./simple-top-list-card";

interface TopDomainsSimpleProps {
  domains: DomainStats[];
  sortBy: "traffic" | "connections";
  onSortChange: (mode: "traffic" | "connections") => void;
  onViewAll?: () => void;
  isLoading?: boolean;
}

export const TopDomainsSimple = React.memo(function TopDomainsSimple({
  domains,
  sortBy,
  onSortChange,
  onViewAll,
  isLoading,
}: TopDomainsSimpleProps) {
  const { t } = useTranslation();

  return (
    <SimpleTopListCard
      icon={<Globe className="w-4 h-4" />}
      title={t("traffic.topDomains.title")}
      items={domains}
      sortBy={sortBy}
      onSortChange={onSortChange}
      sortByTrafficLabel={t("traffic.topDomains.sortByTraffic")}
      sortByConnectionsLabel={t("traffic.topDomains.sortByConnections")}
      noDataLabel={t("traffic.topDomains.noData")}
      noDataHintLabel={t("traffic.topDomains.noDataHint")}
      viewAllLabel={t("traffic.topDomains.viewAll")}
      onViewAll={onViewAll}
      isLoading={isLoading}
      getKey={(domain) => domain.domain}
      getLabel={(domain) => domain.domain}
      renderLeading={(domain) => <Favicon domain={domain.domain} size="sm" />}
      renderSkeletonLeading={() => (
        <div className="w-5 h-5 rounded bg-muted/60 animate-pulse shrink-0" />
      )}
    />
  );
});

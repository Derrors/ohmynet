/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/overview/top-countries-simple.tsx
 */

import React from "react";
import { Globe } from "lucide-react";
import { useTranslation } from "react-i18next";
import { CountryFlag } from "@/components/common/country-flag";
import { useCountryName } from "@/lib/i18n-country";
import type { CountryStats } from "@/lib/api/traffic-types";
import { SimpleTopListCard } from "./simple-top-list-card";

interface TopCountriesSimpleProps {
  countries: CountryStats[];
  sortBy: "traffic" | "connections";
  onSortChange: (mode: "traffic" | "connections") => void;
  onViewAll?: () => void;
  isLoading?: boolean;
}

export const TopCountriesSimple = React.memo(function TopCountriesSimple({
  countries,
  sortBy,
  onSortChange,
  onViewAll,
  isLoading,
}: TopCountriesSimpleProps) {
  const { t } = useTranslation();
  const countryName = useCountryName();

  return (
    <SimpleTopListCard
      icon={<Globe className="w-4 h-4" />}
      title={t("traffic.topCountries.title")}
      items={countries}
      sortBy={sortBy}
      onSortChange={onSortChange}
      sortByTrafficLabel={t("traffic.topCountries.sortByTraffic")}
      sortByConnectionsLabel={t("traffic.topCountries.sortByConnections")}
      noDataLabel={t("traffic.topCountries.noData")}
      noDataHintLabel={t("traffic.topCountries.noDataHint")}
      viewAllLabel={t("traffic.topCountries.viewAll")}
      onViewAll={onViewAll}
      isLoading={isLoading}
      getKey={(country) => country.country}
      getLabel={(country) => countryName(country.country)}
      renderLeading={(country) => (
        <CountryFlag country={country.country} className="h-3.5 w-5" />
      )}
      renderSkeletonLeading={() => (
        <div className="w-5 h-3.5 rounded bg-muted/60 animate-pulse shrink-0" />
      )}
    />
  );
});

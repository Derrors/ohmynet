/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/app/[locale]/dashboard/components/content/index.tsx (CountriesContent)
 */

import { useState } from "react";
import { BarChart3, Link2 } from "lucide-react";
import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { WorldTrafficMap } from "@/components/features/traffic/world-traffic-map";
import { CountryTrafficChart } from "@/components/features/traffic/country-traffic-chart";
import { CountryTrafficList } from "@/components/features/traffic/country-traffic-list";
import { cn } from "@/lib/utils";
import { useTrafficContext } from "@/lib/traffic-context";

export default function TrafficCountriesPage() {
  const { t } = useTranslation();
  const { countryData } = useTrafficContext();
  const [sortBy, setSortBy] = useState<"traffic" | "connections">("traffic");

  return (
    <div className="space-y-6">
      <WorldTrafficMap data={countryData} />

      <Card className="border-border/50">
        <CardHeader className="pb-3">
          <div className="flex items-center justify-between gap-3">
            <CardTitle className="text-lg font-semibold">
              {t("traffic.countries.details")}
            </CardTitle>
            <div className="flex items-center gap-0.5 bg-muted/50 rounded-lg p-0.5">
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className={cn(
                  "h-7 w-7 rounded-md transition-all",
                  sortBy === "traffic"
                    ? "bg-background shadow-sm text-primary"
                    : "text-muted-foreground hover:text-foreground",
                )}
                onClick={() => setSortBy("traffic")}
                title={t("traffic.countries.sortByTraffic")}
              >
                <BarChart3 className="w-4 h-4" />
              </Button>
              <Button
                type="button"
                variant="ghost"
                size="icon"
                className={cn(
                  "h-7 w-7 rounded-md transition-all",
                  sortBy === "connections"
                    ? "bg-background shadow-sm text-primary"
                    : "text-muted-foreground hover:text-foreground",
                )}
                onClick={() => setSortBy("connections")}
                title={t("traffic.countries.sortByConnections")}
              >
                <Link2 className="w-4 h-4" />
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <CountryTrafficList data={countryData} sortBy={sortBy} />
        </CardContent>
      </Card>

      <CountryTrafficChart data={countryData} />
    </div>
  );
}

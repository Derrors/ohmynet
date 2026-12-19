import { Link } from "react-router-dom";
import { useTranslation } from "react-i18next";
import {
  AlertTriangle,
  CheckCircle2,
  ExternalLink,
  XCircle,
} from "lucide-react";
import { formatApiError } from "@/lib/format-api-error";
import type {
  ComponentHealth,
  ExposureDTO,
  ExposureStatusDetail,
} from "@/lib/exposure-api";
import { isInboundWindowAllowed } from "@/lib/traffic-api";
import type { InboundRouteMetrics } from "@/lib/traffic-types";
import { cn, formatBytes, formatNumber } from "@/lib/utils";
import { Badge } from "@/components/ui/badge";

export function HealthBadge({ status }: { status?: string }) {
  const { t } = useTranslation();
  const s = status || "skipped";
  const label = t(`exposure.healthStatuses.${s}`, { defaultValue: s });
  if (s === "ok") {
    return (
      <Badge className="bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-500/30 gap-1 text-[11px]">
        <CheckCircle2 className="w-3 h-3" />
        {label}
      </Badge>
    );
  }
  if (s === "degraded") {
    return (
      <Badge variant="destructive" className="gap-1 text-[11px]">
        <XCircle className="w-3 h-3" />
        {label}
      </Badge>
    );
  }
  if (s === "pending") {
    return (
      <Badge className="bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-500/40 gap-1 text-[11px]">
        <AlertTriangle className="w-3 h-3" />
        {label}
      </Badge>
    );
  }
  return (
    <Badge variant="secondary" className="text-[11px]">
      {label}
    </Badge>
  );
}

function detailBytesIn(m?: InboundRouteMetrics): number {
  if (!m) return 0;
  return (m.bytes_in || 0) + (m.ws_bytes_in || 0);
}

function detailBytesOut(m?: InboundRouteMetrics): number {
  if (!m) return 0;
  return (m.bytes_out || 0) + (m.ws_bytes_out || 0);
}

export interface ExposureComponentItem {
  key: string;
  label: string;
  data?: ComponentHealth;
}

export interface ExposureComponentHealthSectionProps {
  components: ExposureComponentItem[];
  detail?: ExposureStatusDetail;
  exposure: ExposureDTO;
}

export function ExposureComponentHealthSection({
  components,
  detail,
  exposure,
}: ExposureComponentHealthSectionProps) {
  const { t } = useTranslation();

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
      {components.map((comp) => (
        <div
          key={comp.key}
          className="rounded-lg border p-3 space-y-1.5 text-xs"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium">{comp.label}</span>
            <HealthBadge status={comp.data?.status} />
          </div>
          {comp.data?.message && (
            <p className="text-muted-foreground break-words">
              {comp.data.message}
            </p>
          )}
          {comp.data?.reused && (
            <Badge variant="outline" className="text-[10px]">
              {t("exposure.detail.reusedCertBadge")}
            </Badge>
          )}
          {comp.data?.not_after && (
            <div className="text-[11px] font-mono text-muted-foreground">
              {comp.data.not_after}
            </div>
          )}
        </div>
      ))}

      {/* port_mapping 详情组件（含租期、剩余时间、最近续租、永久租期告警） */}
      {(detail?.port_mapping ||
        exposure.strategy === "port_forward" ||
        exposure.resolved_strategy === "port_forward") && (
        <div
          className="rounded-lg border p-3 space-y-1.5 text-xs sm:col-span-2 lg:col-span-3"
          data-testid="exposure-port-mapping-card"
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-medium">
              {t("exposure.modules.port_mapping")}
            </span>
            <HealthBadge status={detail?.port_mapping?.status} />
          </div>
          {detail?.port_mapping ? (
            <div className="space-y-1.5">
              <div className="font-mono text-foreground">
                {detail.port_mapping.external_port}/
                {detail.port_mapping.protocol || "TCP"} →{" "}
                {detail.port_mapping.internal_client}:
                {detail.port_mapping.internal_port}
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-[11px] text-muted-foreground">
                <span>
                  {t("exposure.detail.portMappingLease")}:{" "}
                  {detail.port_mapping.permanent_lease ||
                  detail.port_mapping.lease_seconds === 0
                    ? t("exposure.detail.permanentLeaseBadge")
                    : t("exposure.detail.leaseSecondsValue", {
                        seconds: detail.port_mapping.lease_seconds,
                      })}
                </span>
                {!detail.port_mapping.permanent_lease &&
                  detail.port_mapping.lease_seconds > 0 && (
                    <span>
                      {t("exposure.detail.portMappingRemaining")}:{" "}
                      {t("exposure.detail.leaseSecondsValue", {
                        seconds: detail.port_mapping.remaining_seconds ?? 0,
                      })}
                    </span>
                  )}
                {detail.port_mapping.last_renewed_at && (
                  <span className="font-mono">
                    {t("exposure.detail.portMappingLastRenewed")}:{" "}
                    {detail.port_mapping.last_renewed_at}
                  </span>
                )}
              </div>
              {(detail.port_mapping.permanent_lease ||
                detail.port_mapping.lease_seconds === 0) && (
                <div
                  className="rounded border border-amber-500/40 bg-amber-500/10 p-2 text-[11px] text-amber-900 dark:text-amber-200 flex items-start gap-1.5"
                  data-testid="permanent-lease-warning"
                >
                  <AlertTriangle className="w-3.5 h-3.5 shrink-0 mt-0.5" />
                  <span>{t("exposure.detail.permanentLeaseWarning")}</span>
                </div>
              )}
              {detail.port_mapping.message && (
                <p className="text-muted-foreground break-words">
                  {detail.port_mapping.message}
                </p>
              )}
            </div>
          ) : (
            <p className="text-muted-foreground">
              {t("exposure.detail.portMappingNotApplied")}
            </p>
          )}
        </div>
      )}
    </div>
  );
}

export interface ExposureInboundTrafficCardProps {
  inboundWindow: "24h" | "7d";
  onChangeInboundWindow: (w: "24h" | "7d") => void;
  retentionHourlyDays?: number;
  inboundIsError: boolean;
  inboundError: unknown;
  inboundStats?: {
    total: InboundRouteMetrics;
    direct: InboundRouteMetrics;
    frp: InboundRouteMetrics;
  } | null;
}

export function ExposureInboundTrafficCard({
  inboundWindow,
  onChangeInboundWindow,
  retentionHourlyDays,
  inboundIsError,
  inboundError,
  inboundStats,
}: ExposureInboundTrafficCardProps) {
  const { t } = useTranslation();

  return (
    <div
      className="rounded-lg border p-3.5 space-y-3 text-xs"
      data-testid="exposure-detail-inbound"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="font-medium flex items-center gap-2">
          <span>{t("exposure.inbound.detailTitle")}</span>
          <Link
            to="/traffic/inbound"
            className="text-[11px] font-normal text-primary hover:underline inline-flex items-center gap-0.5"
          >
            {t("exposure.inbound.viewAnalytics")}
            <ExternalLink className="w-3 h-3" />
          </Link>
        </div>
        <div
          className="inline-flex items-center rounded-lg bg-muted/70 p-0.5 border border-border/50"
          role="group"
          aria-label={t("exposure.inbound.windowLabel")}
        >
          {(["24h", "7d"] as const).map((w) => {
            const allowed = isInboundWindowAllowed(w, retentionHourlyDays);
            return (
              <button
                key={w}
                type="button"
                disabled={!allowed}
                title={
                  !allowed && retentionHourlyDays
                    ? t("traffic.inbound.windowExceedsRetention", {
                        days: retentionHourlyDays,
                      })
                    : undefined
                }
                onClick={() => onChangeInboundWindow(w)}
                data-testid={`exposure-detail-window-${w}`}
                className={cn(
                  "px-2 py-0.5 text-[11px] font-medium rounded-md transition-all",
                  inboundWindow === w
                    ? "bg-card text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground",
                  !allowed &&
                    "opacity-45 cursor-not-allowed hover:text-muted-foreground",
                )}
              >
                {t(`exposure.inbound.windows.${w}`)}
              </button>
            );
          })}
        </div>
      </div>

      {inboundIsError ? (
        <div
          role="alert"
          data-testid="exposure-detail-inbound-error"
          className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive flex items-center gap-2"
        >
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span className="break-words">
            {formatApiError(t, inboundError, {
              fallbackMessage: t("exposure.inbound.loadError"),
            })}
          </span>
        </div>
      ) : inboundStats &&
        (inboundStats.total.requests > 0 ||
          detailBytesIn(inboundStats.total) > 0 ||
          detailBytesOut(inboundStats.total) > 0) ? (
        <div className="space-y-2.5">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
            <div className="rounded-md bg-muted/40 border border-border/40 p-2">
              <div className="text-[11px] text-muted-foreground">
                {t("exposure.inbound.requests")}
              </div>
              <div className="font-mono font-semibold mt-0.5">
                {formatNumber(inboundStats.total.requests)}
              </div>
            </div>
            <div className="rounded-md bg-muted/40 border border-border/40 p-2">
              <div className="text-[11px] text-muted-foreground">
                {t("exposure.inbound.bytesIn")}
              </div>
              <div className="font-mono font-semibold mt-0.5">
                {formatBytes(detailBytesIn(inboundStats.total))}
              </div>
            </div>
            <div className="rounded-md bg-muted/40 border border-border/40 p-2">
              <div className="text-[11px] text-muted-foreground">
                {t("exposure.inbound.bytesOut")}
              </div>
              <div className="font-mono font-semibold mt-0.5">
                {formatBytes(detailBytesOut(inboundStats.total))}
              </div>
            </div>
            <div className="rounded-md bg-muted/40 border border-border/40 p-2">
              <div className="text-[11px] text-muted-foreground">
                {t("exposure.inbound.wsUpgrades")}
              </div>
              <div className="font-mono font-semibold mt-0.5">
                {formatNumber(inboundStats.total.ws_upgrades)}
              </div>
            </div>
          </div>

          {/* Status Code Distribution */}
          <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
            <span className="text-muted-foreground font-sans">
              {t("exposure.inbound.statusDist")}:
            </span>
            <span className="rounded px-1.5 py-0.5 bg-emerald-500/15 text-emerald-700 dark:text-emerald-300">
              2xx: {formatNumber(inboundStats.total.status_2xx)}
            </span>
            <span className="rounded px-1.5 py-0.5 bg-sky-500/15 text-sky-700 dark:text-sky-300">
              3xx: {formatNumber(inboundStats.total.status_3xx)}
            </span>
            <span className="rounded px-1.5 py-0.5 bg-amber-500/15 text-amber-800 dark:text-amber-300">
              4xx: {formatNumber(inboundStats.total.status_4xx)}
            </span>
            <span className="rounded px-1.5 py-0.5 bg-rose-500/15 text-rose-700 dark:text-rose-300">
              5xx: {formatNumber(inboundStats.total.status_5xx)}
            </span>
          </div>

          {/* direct vs frp Listener Split */}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            <div
              className="rounded-md border border-border/60 bg-background p-2.5 space-y-1"
              data-testid="exposure-detail-direct-split"
            >
              <div className="flex items-center justify-between">
                <Badge variant="outline" className="font-mono text-[10px]">
                  direct
                </Badge>
                <span className="font-mono font-medium">
                  {formatNumber(inboundStats.direct.requests)}{" "}
                  {t("exposure.inbound.reqUnit")}
                </span>
              </div>
              <div className="font-mono text-[11px] text-muted-foreground">
                ↓ {formatBytes(detailBytesIn(inboundStats.direct))} / ↑{" "}
                {formatBytes(detailBytesOut(inboundStats.direct))}
              </div>
            </div>
            <div
              className="rounded-md border border-border/60 bg-background p-2.5 space-y-1"
              data-testid="exposure-detail-frp-split"
            >
              <div className="flex items-center justify-between">
                <Badge variant="outline" className="font-mono text-[10px]">
                  frp
                </Badge>
                <span className="font-mono font-medium">
                  {formatNumber(inboundStats.frp.requests)}{" "}
                  {t("exposure.inbound.reqUnit")}
                </span>
              </div>
              <div className="font-mono text-[11px] text-muted-foreground">
                ↓ {formatBytes(detailBytesIn(inboundStats.frp))} / ↑{" "}
                {formatBytes(detailBytesOut(inboundStats.frp))}
              </div>
            </div>
          </div>
        </div>
      ) : (
        <p className="text-muted-foreground">{t("exposure.inbound.empty")}</p>
      )}
    </div>
  );
}

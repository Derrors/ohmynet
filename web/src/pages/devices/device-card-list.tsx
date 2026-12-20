import * as React from "react";
import { Link } from "react-router-dom";
import { useTranslation } from "react-i18next";
import {
  Activity,
  Ban,
  Check,
  Eye,
  GitMerge,
  MoreHorizontal,
  Pencil,
  Trash2,
} from "lucide-react";
import { isDeviceOnline } from "@/lib/device-status";
import { cn, formatTimestamp, parseApiTimestamp } from "@/lib/utils";
import type { DeviceDTO } from "@/lib/api/traffic-types";
import { DeviceNameQuickEditCell } from "./device-quick-edit-popover";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";

interface DeviceCardListProps {
  devices: DeviceDTO[];
  activeTab: "confirmed" | "pending";
  isAdmin: boolean;
  nowMs: number;
  locale: string;
  confirmPending: boolean;
  renderLinkedSubscriptions: (dev: DeviceDTO) => React.ReactNode;
  onOpenDetail: (deviceId: string) => void;
  onOpenEdit: (dev: DeviceDTO) => void;
  onDelete: (dev: DeviceDTO) => void;
  onConfirm: (deviceId: string) => void;
  onMerge: (dev: DeviceDTO) => void;
  onIgnore: (dev: DeviceDTO) => void;
}

/** 窄屏（<lg）设备卡片列表：与桌面表格共享同一份数据、权限、状态与操作回调。 */
export function DeviceCardList({
  devices,
  activeTab,
  isAdmin,
  nowMs,
  locale,
  confirmPending,
  renderLinkedSubscriptions,
  onOpenDetail,
  onOpenEdit,
  onDelete,
  onConfirm,
  onMerge,
  onIgnore,
}: DeviceCardListProps) {
  const { t } = useTranslation();

  return (
    <div data-testid="device-card-list" className="lg:hidden space-y-2.5">
      {devices.map((dev) => {
        const firstIP = dev.ips[0] || dev.discovered_ips?.[0]?.ip || "";
        const trafficHref = firstIP
          ? `/traffic/devices?ip=${encodeURIComponent(firstIP)}`
          : "/traffic/devices";
        const discIPs = dev.discovered_ips ?? [];
        const online = isDeviceOnline(dev, nowMs);
        const parsedLastSeen = dev.last_seen
          ? parseApiTimestamp(dev.last_seen)
          : null;
        const hasValidLastSeen = Boolean(
          parsedLastSeen && Number.isFinite(parsedLastSeen.getTime()),
        );
        const lastSeenText = hasValidLastSeen
          ? formatTimestamp(parsedLastSeen!.toISOString(), locale)
          : "—";
        const notes = (dev.notes ?? "").trim();

        return (
          <article
            key={dev.id}
            className="rounded-lg border border-border bg-card p-3.5 space-y-2.5"
          >
            {/* 头部行：设备名称/副标题/类型 + 在线状态 */}
            <div className="flex items-start justify-between gap-2">
              <div className="min-w-0 flex-1 space-y-1.5">
                <div className="font-medium">
                  <DeviceNameQuickEditCell
                    device={dev}
                    isAdmin={isAdmin}
                    onOpenDetail={onOpenDetail}
                    onOpenFullEdit={onOpenEdit}
                  />
                </div>
                <Badge variant="secondary" className="text-[11px]">
                  {t(`devicesPage.kinds.${dev.kind}`, {
                    defaultValue: dev.kind,
                  })}
                </Badge>
              </div>
              <div className="shrink-0 flex flex-col items-end gap-0.5 text-right">
                <span
                  className={cn(
                    "inline-flex items-center gap-1.5 text-xs font-semibold",
                    online ? "text-success-strong" : "text-muted-foreground",
                  )}
                >
                  <span
                    className={cn(
                      "h-2 w-2 shrink-0 rounded-full",
                      online ? "bg-success" : "bg-faint",
                    )}
                  />
                  {online
                    ? t("devicesPage.statusOnline")
                    : t("devicesPage.statusOffline")}
                </span>
                <span
                  className="font-mono text-[11px] tabular-nums text-muted-foreground"
                  title={hasValidLastSeen ? lastSeenText : undefined}
                >
                  {lastSeenText}
                </span>
              </div>
            </div>

            {/* MAC 行 + 中性随机 MAC 标记 */}
            <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
              <span className="text-[11px] font-medium text-faint">MAC</span>
              <span className="font-mono break-all" title={dev.mac || undefined}>
                {dev.mac || "—"}
              </span>
              {dev.mac_randomized && (
                <Badge
                  variant="outline"
                  className="border-border bg-muted px-1 py-0 text-[10px] font-medium text-muted-foreground"
                  title={t("devicesPage.detail.randomizedMacHint")}
                >
                  {t("devicesPage.randomizedBadge")}
                </Badge>
              )}
            </div>

            {/* IP 行 */}
            <div className="flex flex-wrap items-center gap-1.5">
              {dev.ips.length > 0 || discIPs.length > 0 ? (
                <>
                  {dev.ips.map((ip) => (
                    <Badge
                      key={`m-${ip}`}
                      variant="outline"
                      className="font-mono text-[11px] max-w-full break-all"
                      title={ip}
                    >
                      {ip}
                    </Badge>
                  ))}
                  {discIPs.map((dip) => (
                    <Badge
                      key={`d-${dip.ip}`}
                      variant="secondary"
                      className="font-mono text-[11px] max-w-full break-all"
                      title={dip.sources.join(", ")}
                    >
                      {dip.ip}
                    </Badge>
                  ))}
                </>
              ) : (
                <span className="text-xs text-muted-foreground">—</span>
              )}
            </div>

            {/* 关联订阅（仅存在时渲染） */}
            {renderLinkedSubscriptions(dev)}

            {/* 备注（仅该设备存在备注时显示） */}
            {notes && (
              <p
                className="text-xs text-muted-foreground truncate"
                title={notes}
              >
                {notes}
              </p>
            )}

            {/* 底部操作行 */}
            <div className="pt-2 border-t border-border/60">
              {activeTab === "pending" && isAdmin ? (
                <div className="flex flex-wrap items-center gap-1.5">
                  <Button
                    variant="default"
                    size="sm"
                    className="h-9 px-3 text-xs gap-1"
                    disabled={confirmPending}
                    onClick={() => onConfirm(dev.id)}
                  >
                    <Check className="w-3.5 h-3.5" />
                    {t("devicesPage.pending.confirm")}
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-9 px-2.5 text-xs gap-1"
                    onClick={() => onOpenDetail(dev.id)}
                    aria-label={t("devicesPage.detail.open")}
                  >
                    <Eye className="w-3.5 h-3.5" />
                    {t("devicesPage.detail.open")}
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    className="h-9 w-9"
                    onClick={() => onOpenEdit(dev)}
                    aria-label={t("devicesPage.edit")}
                  >
                    <Pencil className="w-3.5 h-3.5" />
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-9 px-2.5 text-xs gap-1"
                    onClick={() => onMerge(dev)}
                  >
                    <GitMerge className="w-3.5 h-3.5" />
                    {t("devicesPage.pending.merge")}
                  </Button>
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-9 px-2.5 text-xs gap-1 text-destructive"
                    onClick={() => onIgnore(dev)}
                  >
                    <Ban className="w-3.5 h-3.5" />
                    {t("devicesPage.pending.ignore")}
                  </Button>
                </div>
              ) : (
                <div className="flex items-center justify-between gap-2">
                  <Button
                    variant="ghost"
                    size="sm"
                    className="h-9 px-2.5 text-xs gap-1.5 text-brand-700 dark:text-brand-400 font-semibold"
                    onClick={() => onOpenDetail(dev.id)}
                    aria-label={t("devicesPage.detail.open")}
                  >
                    <Eye className="w-3.5 h-3.5" />
                    {t("devicesPage.detail.open")}
                  </Button>
                  {isAdmin ? (
                    <DropdownMenu>
                      <DropdownMenuTrigger asChild>
                        <Button
                          variant="ghost"
                          size="icon"
                          className="h-9 w-9"
                          aria-label={t("devicesPage.actions")}
                        >
                          <MoreHorizontal className="w-4 h-4" />
                        </Button>
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end" className="w-44">
                        <DropdownMenuItem asChild>
                          <Link to={trafficHref}>
                            <Activity className="w-4 h-4" />
                            {t("devicesPage.viewTraffic")}
                          </Link>
                        </DropdownMenuItem>
                        <DropdownMenuItem onClick={() => onOpenEdit(dev)}>
                          <Pencil className="w-4 h-4" />
                          {t("devicesPage.edit")}
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem
                          variant="destructive"
                          onClick={() => onDelete(dev)}
                        >
                          <Trash2 className="w-4 h-4" />
                          {t("devicesPage.delete")}
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  ) : (
                    <Button
                      asChild
                      variant="ghost"
                      size="sm"
                      className="h-9 px-2.5 text-xs gap-1.5"
                    >
                      <Link to={trafficHref}>
                        <Activity className="w-3.5 h-3.5" />
                        {t("devicesPage.viewTraffic")}
                      </Link>
                    </Button>
                  )}
                </div>
              )}
            </div>
          </article>
        );
      })}
    </div>
  );
}

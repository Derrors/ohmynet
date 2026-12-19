import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { Activity, History, Loader2, Play, Settings2 } from "lucide-react";
import { APIError } from "@/lib/http-client";
import { netdiagApi, type NetdiagReportRecord } from "@/lib/api/netdiag-api";
import { useAuth } from "@/lib/auth";
import { formatApiError } from "@/lib/format-api-error";
import { cn, formatTimestamp } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { DiagnosticsProfileView } from "./diagnostics-profile-view";
import { DiagnosticsHistoryTab } from "./diagnostics-history-tab";
import {
  DiagnosticsSettingsTab,
  type DiagnosticsSettingsDraft,
} from "./diagnostics-settings-tab";

type DiagTab = "profile" | "history" | "settings";

export function DiagnosticsPage() {
  const { t, i18n } = useTranslation();
  const { user } = useAuth();
  const queryClient = useQueryClient();
  const isAdmin = user?.role === "admin";
  const locale = i18n.language.startsWith("zh") ? "zh-CN" : "en-US";

  const [tab, setTab] = useState<DiagTab>("profile");
  const [historyPage, setHistoryPage] = useState(1);
  const [selectedReport, setSelectedReport] =
    useState<NetdiagReportRecord | null>(null);
  const [cooldownSec, setCooldownSec] = useState(0);
  const [settingsDraft, setSettingsDraft] =
    useState<DiagnosticsSettingsDraft | null>(null);

  // 连续倒计时期间仅维护单个 interval，归零或卸载时清理，避免每秒拆建定时器
  const cooldownActive = cooldownSec > 0;
  useEffect(() => {
    if (!cooldownActive) return;
    const timer = window.setInterval(() => {
      setCooldownSec((prev) => (prev <= 1 ? 0 : prev - 1));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [cooldownActive]);

  const latestQuery = useQuery({
    queryKey: ["netdiag", "latest"],
    queryFn: () => netdiagApi.latest(),
  });

  const runMutation = useMutation({
    mutationFn: () => netdiagApi.run(),
    onSuccess: () => {
      toast.success(t("diagnostics.runSuccess"));
      void queryClient.invalidateQueries({ queryKey: ["netdiag"] });
    },
    onError: (err) => {
      if (err instanceof APIError && err.status === 429 && err.retryAfter) {
        setCooldownSec(err.retryAfter);
      }
      toast.error(formatApiError(t, err));
    },
  });

  const latestReport = latestQuery.data?.report ?? null;
  const profile = latestReport?.profile ?? null;

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight">
            {t("diagnostics.title")}
          </h1>
          <p className="text-sm text-muted-foreground mt-1">
            {t("diagnostics.description")}
          </p>
        </div>
        {isAdmin && (
          <Button
            onClick={() => runMutation.mutate()}
            disabled={runMutation.isPending || cooldownSec > 0}
            className="w-full sm:w-auto"
          >
            {runMutation.isPending ? (
              <Loader2 className="w-4 h-4 animate-spin" />
            ) : (
              <Play className="w-4 h-4" />
            )}
            <span>
              {runMutation.isPending
                ? t("diagnostics.running")
                : cooldownSec > 0
                  ? t("diagnostics.cooldownWait", { seconds: cooldownSec })
                  : t("diagnostics.runNow")}
            </span>
          </Button>
        )}
      </div>

      {/* Sub-navigation tabs */}
      <div className="overflow-x-auto pb-1">
        <div className="inline-flex items-center gap-1 rounded-xl bg-muted/80 p-1 border border-border/50">
          {(
            [
              { id: "profile", icon: Activity },
              { id: "history", icon: History },
              { id: "settings", icon: Settings2 },
            ] as const
          ).map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={cn(
                  "inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium whitespace-nowrap transition-all cursor-pointer",
                  active
                    ? "bg-card text-foreground shadow-xs"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{t(`diagnostics.tabs.${item.id}`)}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Tab 1: Profile */}
      {tab === "profile" && (
        <>
          {latestQuery.isPending ? (
            <div className="flex items-center justify-center py-16">
              <Loader2 className="w-6 h-6 animate-spin text-primary" />
            </div>
          ) : !profile ? (
            <Card>
              <CardContent className="py-12 text-center space-y-3">
                <Activity className="w-10 h-10 text-muted-foreground mx-auto opacity-60" />
                <h3 className="text-base font-semibold">
                  {t("diagnostics.emptyTitle")}
                </h3>
                <p className="text-sm text-muted-foreground max-w-md mx-auto">
                  {t("diagnostics.emptyDesc")}
                </p>
              </CardContent>
            </Card>
          ) : (
            <DiagnosticsProfileView
              profile={profile}
              locale={locale}
              isAdmin={isAdmin}
            />
          )}
        </>
      )}

      {/* Tab 2: History */}
      {tab === "history" && (
        <DiagnosticsHistoryTab
          page={historyPage}
          onPageChange={setHistoryPage}
          locale={locale}
          onSelectReport={setSelectedReport}
        />
      )}

      {/* Tab 3: Settings */}
      {tab === "settings" && (
        <DiagnosticsSettingsTab
          isAdmin={isAdmin}
          draft={settingsDraft}
          onDraftChange={setSettingsDraft}
        />
      )}

      {/* History detail modal */}
      <Dialog
        open={selectedReport !== null}
        onOpenChange={(open) => {
          if (!open) setSelectedReport(null);
        }}
      >
        <DialogContent className="max-w-3xl max-h-[85vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>{t("diagnostics.history.detailTitle")}</DialogTitle>
            <DialogDescription>
              {selectedReport
                ? `${formatTimestamp(selectedReport.created, locale)} · ${selectedReport.duration_ms} ms`
                : ""}
            </DialogDescription>
          </DialogHeader>
          {selectedReport?.profile && (
            <DiagnosticsProfileView
              profile={selectedReport.profile}
              locale={locale}
              isAdmin={false}
            />
          )}
        </DialogContent>
      </Dialog>
    </div>
  );
}

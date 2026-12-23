import { Link } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { ExternalLink, Lock } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { parseExposureOwnerId } from "@/lib/api/exposure-api";
import { cn } from "@/lib/utils";

interface OwnedByBadgeProps {
  ownedBy?: string;
  /** Optional display label (e.g. hostname) shown alongside or instead of raw ID */
  targetLabel?: string;
  className?: string;
}

/**
 * Renders a read-only ownership badge on DDNS, Certificate, Ingress, and FRP items.
 * When owned_by is `exposure:<id>`, renders "Managed by exposure <label>" with a direct link
 * to the corresponding Exposure detail view.
 */
export function OwnedByBadge({
  ownedBy,
  targetLabel,
  className,
}: OwnedByBadgeProps) {
  const { t } = useTranslation();
  const trimmed = (ownedBy ?? "").trim();
  if (!trimmed) return null;

  const exposureId = parseExposureOwnerId(trimmed);
  if (exposureId) {
    const target = targetLabel?.trim();
    const label = target
      ? t("exposure.ownedBadge.exposure", { target })
      : t("exposure.ownedBadge.exposureShort");
    return (
      <Link
        to={`/reachability/exposures?id=${encodeURIComponent(exposureId)}`}
        className={cn("inline-flex items-center no-underline", className)}
        title={t("exposure.ownedBadge.exposureTooltip", {
          id: exposureId,
        })}
      >
        <Badge
          variant="secondary"
          className="text-[11px] gap-1 hover:bg-secondary/80 transition-colors cursor-pointer"
        >
          <Lock className="w-3 h-3 shrink-0" />
          <span>{label}</span>
          <ExternalLink className="w-3 h-3 shrink-0 opacity-75" />
        </Badge>
      </Link>
    );
  }

  return (
    <Badge
      variant="secondary"
      className={cn("text-[11px] gap-1", className)}
      title={t("exposure.ownedBadge.genericTooltip", { owner: trimmed })}
    >
      <Lock className="w-3 h-3 shrink-0" />
      <span>{t("exposure.ownedBadge.generic", { owner: trimmed })}</span>
    </Badge>
  );
}

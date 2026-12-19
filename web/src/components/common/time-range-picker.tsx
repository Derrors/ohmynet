/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/common/time-range-picker.tsx
 * Adapted: uses react-i18next instead of next-intl; zh/en locales only.
 */

import { useEffect, useMemo, useState } from "react";
import {
  Calendar as CalendarIcon,
  ChevronDown,
  Clock,
  RotateCcw,
} from "lucide-react";
import { useTranslation } from "react-i18next";
import { enUS, zhCN } from "date-fns/locale";
import { Button } from "@/components/ui/button";
import { Calendar } from "@/components/ui/calendar";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/popover";
import { cn } from "@/lib/utils";
import { getPresetTimeRange } from "@/lib/api/traffic-api";
import type { TimePreset, TimeRange } from "@/lib/api/traffic-types";

interface TimeRangePickerProps {
  value: TimeRange;
  onChange: (range: TimeRange, preset: TimePreset) => void;
  className?: string;
}

function toLocalTimeInputValue(date: Date): string {
  const h = String(date.getHours()).padStart(2, "0");
  const m = String(date.getMinutes()).padStart(2, "0");
  return `${h}:${m}`;
}

function mergeDateAndTime(date: Date, time: string): Date {
  const [hour, minute] = time.split(":").map((v) => parseInt(v || "0", 10));
  const next = new Date(date);
  next.setHours(hour || 0, minute || 0, 0, 0);
  return next;
}

function inferPresetFromRange(range: TimeRange): TimePreset {
  const start = new Date(range.start);
  const end = new Date(range.end);
  if (
    Number.isNaN(start.getTime()) ||
    Number.isNaN(end.getTime()) ||
    start > end
  ) {
    return "custom";
  }

  const diffMin = Math.round((end.getTime() - start.getTime()) / 60000);
  if (diffMin === 5) return "5m";
  if (diffMin === 30) return "30m";
  if (diffMin === 60) return "1h";
  if (diffMin === 24 * 60) return "24h";
  if (diffMin === 7 * 24 * 60) return "7d";
  if (diffMin === 30 * 24 * 60) return "30d";

  const isToday =
    start.getHours() === 0 &&
    start.getMinutes() === 0 &&
    start.getSeconds() === 0 &&
    start.getMilliseconds() === 0 &&
    start.getFullYear() === end.getFullYear() &&
    start.getMonth() === end.getMonth() &&
    start.getDate() === end.getDate();
  if (isToday) return "today";

  return "custom";
}

function formatDateButton(
  date: Date | undefined,
  localeCode: string,
  fallbackText: string,
): string {
  if (!date) return fallbackText;
  return date.toLocaleDateString(localeCode, {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  });
}

function pad2(value: number): string {
  return String(value).padStart(2, "0");
}

function formatCustomRangeDisplay(startIso: string, endIso: string): string {
  const start = new Date(startIso);
  const end = new Date(endIso);
  if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) return "";

  const dateNoYear = (d: Date) =>
    `${pad2(d.getMonth() + 1)}/${pad2(d.getDate())}`;
  const dateShortYear = (d: Date) =>
    `${String(d.getFullYear()).slice(-2)}/${pad2(d.getMonth() + 1)}/${pad2(d.getDate())}`;
  const time = (d: Date) => `${pad2(d.getHours())}:${pad2(d.getMinutes())}`;

  const sameDay =
    start.getFullYear() === end.getFullYear() &&
    start.getMonth() === end.getMonth() &&
    start.getDate() === end.getDate();
  if (sameDay) {
    return `${dateNoYear(start)} ${time(start)}-${time(end)}`;
  }

  const sameYear = start.getFullYear() === end.getFullYear();
  if (sameYear) {
    return `${dateNoYear(start)} ${time(start)}-${dateNoYear(end)} ${time(end)}`;
  }

  return `${dateShortYear(start)} ${time(start)}-${dateShortYear(end)} ${time(end)}`;
}

export function TimeRangePicker({
  value,
  onChange,
  className,
}: TimeRangePickerProps) {
  const { t, i18n } = useTranslation();
  const isZh = !i18n.language?.startsWith("en");
  const localeCode = isZh ? "zh-CN" : "en-US";
  const calendarLocale = isZh ? zhCN : enUS;

  const quickPresets = useMemo<
    Array<{ value: Exclude<TimePreset, "custom">; label: string }>
  >(
    () => [
      { value: "5m", label: t("traffic.timeRangePicker.preset.5m") },
      { value: "30m", label: t("traffic.timeRangePicker.preset.30m") },
      { value: "1h", label: t("traffic.timeRangePicker.preset.1h") },
      { value: "24h", label: t("traffic.timeRangePicker.preset.24h") },
      { value: "7d", label: t("traffic.timeRangePicker.preset.7d") },
      { value: "30d", label: t("traffic.timeRangePicker.preset.30d") },
      { value: "today", label: t("traffic.timeRangePicker.preset.today") },
    ],
    [t],
  );

  const [open, setOpen] = useState(false);
  const [openFromDate, setOpenFromDate] = useState(false);
  const [openToDate, setOpenToDate] = useState(false);
  const [isMobile, setIsMobile] = useState(false);
  const [selectedPreset, setSelectedPreset] = useState<TimePreset>(() =>
    inferPresetFromRange(value),
  );

  const [fromDate, setFromDate] = useState<Date | undefined>(() => {
    const d = new Date(value.start);
    return Number.isNaN(d.getTime()) ? undefined : d;
  });
  const [toDate, setToDate] = useState<Date | undefined>(() => {
    const d = new Date(value.end);
    return Number.isNaN(d.getTime()) ? undefined : d;
  });
  const [fromTime, setFromTime] = useState("00:00");
  const [toTime, setToTime] = useState("23:59");

  useEffect(() => {
    if (open && selectedPreset === "custom") return;
    const start = new Date(value.start);
    const end = new Date(value.end);
    if (!Number.isNaN(start.getTime()) && !Number.isNaN(end.getTime())) {
      setFromDate(start);
      setToDate(end);
      setFromTime(toLocalTimeInputValue(start));
      setToTime(toLocalTimeInputValue(end));
    }
    setSelectedPreset(inferPresetFromRange(value));
  }, [value, open, selectedPreset]);

  useEffect(() => {
    const media = window.matchMedia("(max-width: 639px)");
    const update = () => setIsMobile(media.matches);
    update();
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);

  const desktopDisplayText = useMemo(() => {
    if (selectedPreset === "custom") {
      return formatCustomRangeDisplay(value.start, value.end);
    }
    const match = quickPresets.find((p) => p.value === selectedPreset);
    if (!match) return t("traffic.timeRangePicker.defaultRange");
    if (match.value === "today") return t("traffic.timeRangePicker.today");
    return `${t("traffic.timeRangePicker.recentPrefix")} ${match.label}`;
  }, [selectedPreset, value.start, value.end, quickPresets, t]);

  const mobileDisplayText = useMemo(() => {
    if (selectedPreset === "custom") {
      return t("traffic.timeRangePicker.customShort");
    }
    const match = quickPresets.find((p) => p.value === selectedPreset);
    if (!match) return t("traffic.timeRangePicker.preset.24h");
    if (match.value === "today") return t("traffic.timeRangePicker.today");
    return match.label;
  }, [selectedPreset, quickPresets, t]);

  const applyQuickPreset = (preset: Exclude<TimePreset, "custom">) => {
    const next = getPresetTimeRange(preset);
    setSelectedPreset(preset);
    onChange(next, preset);
    setOpen(false);
  };

  const applyCustom = () => {
    if (!fromDate || !toDate) return;
    const start = mergeDateAndTime(fromDate, fromTime);
    const end = mergeDateAndTime(toDate, toTime);
    if (
      Number.isNaN(start.getTime()) ||
      Number.isNaN(end.getTime()) ||
      start > end
    ) {
      return;
    }
    onChange({ start: start.toISOString(), end: end.toISOString() }, "custom");
    setSelectedPreset("custom");
    setOpen(false);
  };

  const resetToDefault = () => {
    const next = getPresetTimeRange("24h");
    onChange(next, "24h");
    setSelectedPreset("24h");
    setOpen(false);
  };

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <Button
          variant="ghost"
          className={cn(
            "h-9 w-[138px] justify-between rounded-xl border border-border/50 bg-secondary/45 px-3 text-sm shadow-none hover:bg-secondary/65",
            selectedPreset === "custom"
              ? "sm:w-[220px] lg:w-[250px] xl:w-[280px]"
              : "sm:w-[152px]",
            className,
          )}
        >
          <span className="flex min-w-0 items-center gap-2">
            <Clock className="w-4 h-4 text-muted-foreground shrink-0" />
            <span className="truncate sm:hidden">{mobileDisplayText}</span>
            <span className="hidden truncate sm:inline">
              {desktopDisplayText}
            </span>
          </span>
          <ChevronDown className="w-4 h-4 text-muted-foreground shrink-0" />
        </Button>
      </PopoverTrigger>

      <PopoverContent
        className="w-[calc(100vw-2rem)] sm:w-[352px] max-w-[calc(100vw-1rem)] rounded-xl border border-border/60 bg-popover text-popover-foreground p-4 shadow-lg space-y-4"
        align={isMobile ? "center" : "end"}
        sideOffset={8}
        collisionPadding={12}
      >
        <div className="space-y-2">
          <Label className="text-xs text-muted-foreground">
            {t("traffic.timeRangePicker.quickRange")}
          </Label>
          <div className="grid grid-cols-4 gap-2 mt-2">
            {quickPresets.map((preset) => {
              const active = selectedPreset === preset.value;
              return (
                <Button
                  key={preset.value}
                  type="button"
                  size="sm"
                  variant="outline"
                  className={cn(
                    "rounded-full transition-colors",
                    active
                      ? "bg-emerald-500 text-white border-emerald-500 hover:bg-emerald-500/90 hover:text-white"
                      : "bg-secondary/50 border-border/70 text-muted-foreground hover:bg-secondary hover:text-foreground",
                  )}
                  onClick={() => applyQuickPreset(preset.value)}
                >
                  {preset.label}
                </Button>
              );
            })}
          </div>
        </div>

        <div className="space-y-3 border-t border-border pt-3">
          <div className="text-xs text-muted-foreground">
            {t("traffic.timeRangePicker.customRange")}
          </div>

          <div className="grid grid-cols-[1fr_auto] gap-2">
            <div className="space-y-1.5">
              <Label htmlFor="time-range-from-date" className="text-xs">
                {t("traffic.timeRangePicker.startDate")}
              </Label>
              <Popover open={openFromDate} onOpenChange={setOpenFromDate}>
                <PopoverTrigger asChild>
                  <Button
                    id="time-range-from-date"
                    type="button"
                    variant="outline"
                    className="w-full justify-between font-normal"
                  >
                    {formatDateButton(
                      fromDate,
                      localeCode,
                      t("traffic.timeRangePicker.pickDate"),
                    )}
                    <CalendarIcon className="w-4 h-4 text-muted-foreground" />
                  </Button>
                </PopoverTrigger>
                <PopoverContent
                  className="w-auto overflow-hidden rounded-xl border border-border/60 bg-popover text-popover-foreground p-0 shadow-md z-[90]"
                  align="start"
                  sideOffset={6}
                  collisionPadding={12}
                >
                  <Calendar
                    locale={calendarLocale}
                    mode="single"
                    selected={fromDate}
                    onSelect={(date) => {
                      setFromDate(date);
                      setOpenFromDate(false);
                    }}
                  />
                </PopoverContent>
              </Popover>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="time-range-from-time" className="text-xs">
                {t("traffic.timeRangePicker.time")}
              </Label>
              <Input
                id="time-range-from-time"
                type="time"
                step={60}
                value={fromTime}
                onChange={(e) => setFromTime(e.target.value)}
                className="bg-background"
              />
            </div>
          </div>

          <div className="grid grid-cols-[1fr_auto] gap-2">
            <div className="space-y-1.5">
              <Label htmlFor="time-range-to-date" className="text-xs">
                {t("traffic.timeRangePicker.endDate")}
              </Label>
              <Popover open={openToDate} onOpenChange={setOpenToDate}>
                <PopoverTrigger asChild>
                  <Button
                    id="time-range-to-date"
                    type="button"
                    variant="outline"
                    className="w-full justify-between font-normal"
                  >
                    {formatDateButton(
                      toDate,
                      localeCode,
                      t("traffic.timeRangePicker.pickDate"),
                    )}
                    <CalendarIcon className="w-4 h-4 text-muted-foreground" />
                  </Button>
                </PopoverTrigger>
                <PopoverContent
                  className="w-auto overflow-hidden rounded-xl border border-border/60 bg-popover text-popover-foreground p-0 shadow-md z-[90]"
                  align="start"
                  sideOffset={6}
                  collisionPadding={12}
                >
                  <Calendar
                    locale={calendarLocale}
                    mode="single"
                    selected={toDate}
                    onSelect={(date) => {
                      setToDate(date);
                      setOpenToDate(false);
                    }}
                  />
                </PopoverContent>
              </Popover>
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="time-range-to-time" className="text-xs">
                {t("traffic.timeRangePicker.time")}
              </Label>
              <Input
                id="time-range-to-time"
                type="time"
                step={60}
                value={toTime}
                onChange={(e) => setToTime(e.target.value)}
                className="bg-background"
              />
            </div>
          </div>

          <div className="flex items-center justify-between pt-1">
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="gap-1.5 text-xs text-muted-foreground"
              onClick={resetToDefault}
            >
              <RotateCcw className="w-3.5 h-3.5" />
              {t("traffic.timeRangePicker.defaultRange")}
            </Button>
            <Button
              type="button"
              size="sm"
              disabled={!fromDate || !toDate}
              onClick={applyCustom}
            >
              {t("traffic.timeRangePicker.applyCustom")}
            </Button>
          </div>
        </div>
      </PopoverContent>
    </Popover>
  );
}

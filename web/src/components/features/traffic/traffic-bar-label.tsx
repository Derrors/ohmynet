/*
 * Ported from foru17/neko-master@a45e01de4f78 (MIT)
 * Source: apps/web/components/features/proxies/interactive-proxy-stats.tsx
 * Extracted shared horizontal bar value label renderer for proxy/device/rule stats charts.
 */

import { formatBytes } from "@/lib/utils";

interface TrafficBarLabelProps {
  x?: number | string;
  y?: number | string;
  width?: number | string;
  height?: number | string;
  value?: number | string | boolean | null;
}

/** 共享水平柱状图数值标签渲染器（供规则/代理/设备统计图复用）。 */
export function renderTrafficBarLabel(props: TrafficBarLabelProps) {
  const x = Number(props.x ?? 0);
  const y = Number(props.y ?? 0);
  const width = Number(props.width ?? 0);
  const height = Number(props.height ?? 0);
  const value = Number(props.value ?? 0);
  return (
    <text
      x={x + width + 6}
      y={y + height / 2}
      fill="currentColor"
      fontSize={11}
      dominantBaseline="central"
      textAnchor="start"
      style={{ fontVariantNumeric: "tabular-nums" }}
    >
      {formatBytes(value, 0)}
    </text>
  );
}

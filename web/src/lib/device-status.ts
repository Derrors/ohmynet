import { parseApiTimestamp } from "@/lib/utils";

/** 15 分钟内观测到活动或适配器上报 ok 视为在线。 */
const DEVICE_ONLINE_WINDOW_MS = 15 * 60 * 1000;

interface OnlineStatusLike {
  adapter_status?: { state?: string | null } | null;
  last_seen?: string | null;
}

export function isDeviceOnline(
  device: OnlineStatusLike,
  nowMs: number,
): boolean {
  if (device.adapter_status?.state === "ok") return true;
  if (!device.last_seen) return false;
  const ts = parseApiTimestamp(device.last_seen).getTime();
  return Number.isFinite(ts) && nowMs - ts <= DEVICE_ONLINE_WINDOW_MS;
}

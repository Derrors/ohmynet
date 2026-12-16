import type { TFunction } from "i18next";
import { APIError } from "@/lib/api";
import { formatM3aWarning } from "@/lib/m3a-api";
import type { ReconcileManualAction } from "@/components/reachability/plan-preview-dialog";
import type {
  FRPTunnelManualAction,
  FRPTunnelPlanStepResult,
} from "@/lib/tunnel-api";

export const SECRET_NONE = "__none__";
export const AGENT_NONE = "__none__";

/**
 * 将隧道接口返回的结构化错误（如 owner_conflict / plan_drifted / plan_expired）映射为本地化文案。
 */
export function formatTunnelAPIError(err: unknown, t: TFunction): string {
  if (err instanceof APIError && err.data && typeof err.data === "object") {
    const data = err.data as Record<string, unknown>;
    const reason = typeof data.reason === "string" ? data.reason : "";
    if (reason === "owner_conflict") {
      const resource =
        typeof data.resource === "string" && data.resource
          ? data.resource
          : "—";
      const owner =
        typeof data.conflict_owner === "string" && data.conflict_owner
          ? data.conflict_owner
          : "—";
      const conflictId =
        typeof data.conflict_id === "string" && data.conflict_id
          ? data.conflict_id
          : "";
      return conflictId
        ? t("tunnel.errors.ownerConflictWithId", {
            resource,
            owner,
            conflictId,
          })
        : t("tunnel.errors.ownerConflict", { resource, owner });
    }
    if (reason === "plan_drifted") {
      return t("tunnel.plan.driftedTitle");
    }
    if (reason === "plan_expired") {
      return t("tunnel.errors.planExpired");
    }
  }
  return err instanceof Error ? err.message : String(err);
}

/**
 * 从 frp 计划应用失败的 500 响应中提取人工处理项（manual_actions 与步骤回滚失败项）。
 */
export function extractTunnelManualActions(
  err: unknown,
  t: TFunction,
): ReconcileManualAction[] {
  if (!(err instanceof APIError) || !err.data || typeof err.data !== "object") {
    return [];
  }
  const data = err.data as {
    manual_actions?: FRPTunnelManualAction[];
    result?: {
      steps?: FRPTunnelPlanStepResult[];
      manual_actions?: FRPTunnelManualAction[];
    };
  };
  const out: ReconcileManualAction[] = [];
  const seen = new Set<string>();
  const pushReason = (reason: string) => {
    const trimmed = reason.trim();
    if (!trimmed || seen.has(trimmed)) return;
    seen.add(trimmed);
    out.push({ reason: trimmed });
  };

  const rawActions = [
    ...(Array.isArray(data.manual_actions) ? data.manual_actions : []),
    ...(Array.isArray(data.result?.manual_actions)
      ? data.result.manual_actions
      : []),
  ];
  for (const ma of rawActions) {
    if (ma.code) {
      pushReason(formatM3aWarning(t, { code: ma.code, params: ma.params }));
    } else if (ma.reason) {
      pushReason(ma.reason);
    }
  }
  for (const step of data.result?.steps ?? []) {
    if (step.rollback_error) {
      pushReason(
        t("tunnel.plan.stepRollbackFailed", {
          target: step.target || "—",
          error: step.rollback_error,
        }),
      );
    }
  }
  return out;
}

export function extractHostFromAgentURL(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname;
  } catch {
    return "";
  }
}

export const SERVER_PROTOCOLS: Array<{ value: string; disabled?: boolean }> = [
  { value: "tcp" },
  { value: "websocket" },
  { value: "wss" },
  { value: "kcp", disabled: true },
  { value: "quic", disabled: true },
];

export const SERVER_AUTH_METHODS: Array<{ value: string; disabled?: boolean }> = [
  { value: "token" },
  { value: "none" },
  { value: "oidc", disabled: true },
];

export const PROXY_TYPES: Array<{ value: string; disabled?: boolean }> = [
  { value: "tcp" },
  { value: "udp" },
  { value: "http" },
  { value: "https" },
  { value: "tcpmux" },
  { value: "stcp" },
  { value: "sudp" },
  { value: "xtcp", disabled: true },
];

export const PROXY_PLUGINS: Array<{ value: string; disabled?: boolean }> = [
  { value: "__none__" },
  { value: "https2http" },
  { value: "https2https" },
  { value: "http2http" },
  { value: "http2https" },
  { value: "tls2raw" },
  { value: "static_file" },
  { value: "unix_domain_socket" },
  { value: "http_proxy", disabled: true },
  { value: "socks5", disabled: true },
];

export const VISITOR_TYPES: Array<{ value: string; disabled?: boolean }> = [
  { value: "stcp" },
  { value: "sudp" },
  { value: "xtcp", disabled: true },
];

export const textareaClass =
  "flex min-h-[84px] w-full rounded-md border border-input bg-transparent px-3 py-2 text-xs font-mono shadow-xs placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50";

import type { TFunction } from "i18next";
import { APIError } from "@/lib/api";
import { formatApiError } from "@/lib/format-api-error";
import { formatM3aWarning } from "@/lib/m3a-api";
import type { ReconcileManualAction } from "@/components/reachability/plan-preview-dialog";
import type {
  FRPTunnelManualAction,
  FRPTunnelPlanStepResult,
} from "@/lib/tunnel-api";

export const SECRET_NONE = "__none__";
export const AGENT_NONE = "__none__";

export interface FormatTunnelAPIErrorOptions {
  context?: "edit" | "snapshot_rollback";
}

/**
 * 将隧道接口返回的结构化错误（owner_conflict / validation_*_conflict / plan_drifted / plan_expired）映射为本地化文案。
 */
export function formatTunnelAPIError(
  err: unknown,
  t: TFunction,
  options?: FormatTunnelAPIErrorOptions,
): string {
  if (err instanceof APIError && err.data && typeof err.data === "object") {
    const data = err.data as Record<string, unknown>;
    const reason = typeof data.reason === "string" ? data.reason : "";
    const field = typeof data.field === "string" ? data.field : "";
    const params =
      data.params && typeof data.params === "object"
        ? (data.params as Record<string, unknown>)
        : {};
    const conflictTargetName =
      typeof params.name === "string" ? params.name : "";

    if (reason === "owner_conflict") {
      const rawConflictName =
        typeof data.conflict_name === "string" && data.conflict_name.trim()
          ? data.conflict_name.trim()
          : "";
      const rawResource =
        typeof data.resource === "string" && data.resource.trim()
          ? data.resource.trim()
          : "";
      const target =
        rawConflictName ||
        (rawResource === "frp_proxy"
          ? t("tunnel.plan.kinds.proxy")
          : rawResource || "—");
      const owner =
        typeof data.conflict_owner === "string" && data.conflict_owner
          ? data.conflict_owner
          : "—";
      const conflictId =
        typeof data.conflict_id === "string" && data.conflict_id
          ? data.conflict_id
          : "";
      if (options?.context === "snapshot_rollback") {
        return conflictId
          ? t("tunnel.errors.rollbackOwnerConflictWithId", {
              resource: target,
              owner,
              conflictId,
            })
          : t("tunnel.errors.rollbackOwnerConflict", {
              resource: target,
              owner,
            });
      }
      return conflictId
        ? t("tunnel.errors.ownerConflictWithId", {
            resource: target,
            owner,
            conflictId,
          })
        : t("tunnel.errors.ownerConflict", { resource: target, owner });
    }
    if (reason === "validation_port_conflict") {
      return conflictTargetName
        ? t("tunnel.errors.validationPortConflict", {
            name: conflictTargetName,
          })
        : t("tunnel.errors.validationPortConflictGeneric");
    }
    if (reason === "validation_domain_conflict") {
      if (field === "subdomain") {
        return conflictTargetName
          ? t("tunnel.errors.validationSubdomainConflict", {
              name: conflictTargetName,
            })
          : t("tunnel.errors.validationSubdomainConflictGeneric");
      }
      return conflictTargetName
        ? t("tunnel.errors.validationDomainConflict", {
            name: conflictTargetName,
          })
        : t("tunnel.errors.validationDomainConflictGeneric");
    }
    if (reason === "validation_bind_conflict") {
      return conflictTargetName
        ? t("tunnel.errors.validationBindConflict", {
            name: conflictTargetName,
          })
        : t("tunnel.errors.validationBindConflictGeneric");
    }
    if (reason === "plan_drifted") {
      return t("tunnel.plan.driftedTitle");
    }
    if (reason === "plan_expired") {
      return t("tunnel.errors.planExpired");
    }
  }
  return formatApiError(t, err, {
    domain: "tunnel",
    tunnelContext: options?.context,
  });
}

/**
 * 从 frp 计划应用失败的 500 响应中提取人工处理项（对齐 Go reconcile.StepResult.change.target 并去重 Executor 重复英文回滚提示）。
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

  const steps = data.result?.steps ?? [];
  const rawActions = [
    ...(Array.isArray(data.manual_actions) ? data.manual_actions : []),
    ...(Array.isArray(data.result?.manual_actions)
      ? data.result.manual_actions
      : []),
  ];

  // 收集已由步骤 rollback_error 覆盖的 (target, rollback_error) 以及同目标的结构化回滚码，
  // 避免对 Executor 同一步骤同时展示英文 manual_actions.reason 与中文 stepRollbackFailed 两条。
  const rollbackErrsByTarget = new Map<string, Set<string>>();
  for (const step of steps) {
    const rbErr = (step.rollback_error ?? "").trim();
    if (!rbErr) continue;
    const target = (step.change?.target ?? "").trim();
    let set = rollbackErrsByTarget.get(target);
    if (!set) {
      set = new Set<string>();
      rollbackErrsByTarget.set(target, set);
    }
    set.add(rbErr);
  }

  const isExecutorDuplicateRollbackAction = (
    ma: FRPTunnelManualAction,
  ): boolean => {
    if (ma.code) return false;
    const reason = (ma.reason ?? "").trim();
    if (!reason) return false;
    const target = (ma.change?.target ?? "").trim();
    const errs = rollbackErrsByTarget.get(target);
    if (!errs) return false;
    for (const rbErr of errs) {
      if (
        reason === rbErr ||
        reason === `rollback failed: ${rbErr}` ||
        reason === `rollback of failed step failed: ${rbErr}`
      ) {
        return true;
      }
    }
    return false;
  };

  const codedActionByTarget = new Map<string, string>();
  const consumedCodedTargets = new Set<string>();
  for (const ma of rawActions) {
    if (!ma.code) continue;
    const target = (ma.change?.target ?? "").trim();
    if (target && rollbackErrsByTarget.has(target)) {
      codedActionByTarget.set(
        target,
        formatM3aWarning(t, { code: ma.code, params: ma.params }),
      );
    }
  }

  for (const step of steps) {
    const rbErr = (step.rollback_error ?? "").trim();
    if (!rbErr) continue;
    const target = (step.change?.target ?? "").trim();
    const codedMsg = target ? codedActionByTarget.get(target) : undefined;
    if (codedMsg) {
      consumedCodedTargets.add(target);
      pushReason(
        t("tunnel.plan.stepRollbackFailed", {
          target: target || "—",
          error: codedMsg,
        }),
      );
    } else {
      pushReason(
        t("tunnel.plan.stepRollbackFailed", {
          target: target || "—",
          error: rbErr,
        }),
      );
    }
  }

  for (const ma of rawActions) {
    if (isExecutorDuplicateRollbackAction(ma)) {
      continue;
    }
    const target = (ma.change?.target ?? "").trim();
    if (ma.code) {
      if (target && consumedCodedTargets.has(target)) {
        continue;
      }
      pushReason(formatM3aWarning(t, { code: ma.code, params: ma.params }));
    } else if (ma.reason) {
      pushReason(ma.reason);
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

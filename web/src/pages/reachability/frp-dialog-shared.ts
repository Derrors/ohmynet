import type { TFunction } from "i18next";
import { APIError } from "@/lib/http-client";
import { formatApiError } from "@/lib/format-api-error";
import { formatReconcileWarning } from "@/lib/reconcile-warnings";
import type { ReconcileManualAction } from "@/components/reachability/plan-preview-dialog";
import type {
  FRPTunnelManualAction,
  FRPTunnelPlanStepResult,
} from "@/lib/api/tunnel-api";

export const AGENT_NONE = "__none__";

interface FormatTunnelAPIErrorOptions {
  context?: "edit" | "snapshot_rollback";
}

/**
 * 将隧道接口返回的结构化错误统一委托给 formatApiError 的 tunnel 领域映射。
 */
export function formatTunnelAPIError(
  err: unknown,
  t: TFunction,
  options?: FormatTunnelAPIErrorOptions,
): string {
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
        formatReconcileWarning(t, { code: ma.code, params: ma.params }),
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
      pushReason(formatReconcileWarning(t, { code: ma.code, params: ma.params }));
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

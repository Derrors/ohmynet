import type { TFunction } from "i18next";
import { APIError } from "./http-client";
import { formatApiError } from "./format-api-error";

// ---------- 共享结构化告警与 Reconciler 执行结果 ----------

export interface WarningItem {
  code: string;
  params?: Record<string, string | number>;
}

export interface ReconcileChange {
  module: string;
  target: string;
  op: "create" | "update" | "delete" | "noop";
  before?: Record<string, unknown> | null;
  after?: Record<string, unknown> | null;
  reversible: boolean;
}

export interface ReconcilePlan {
  id: string;
  source: string;
  changes: ReconcileChange[];
  warns?: string[];
}

export interface ReconcileStepResult {
  change?: {
    module?: string;
    target?: string;
    op?: string;
  };
  change_id?: string;
  module?: string;
  target?: string;
  status: string;
  error?: string;
  error_code?: string;
  error_params?: Record<string, string | number>;
  rollback_error?: string;
  warnings?: string[];
  warning_codes?: WarningItem[];
  detail?: Record<string, unknown>;
}

export interface ReconcileManualAction {
  change?: unknown;
  reason: string;
  code?: string;
  params?: Record<string, string | number>;
}

export interface ReconcileExecutionResult {
  plan_id: string;
  source?: string;
  success?: boolean;
  status?: string;
  steps?: ReconcileStepResult[];
  manual_actions?: ReconcileManualAction[];
  error?: string;
}

export function formatReconcileWarning(
  t: TFunction,
  warning: WarningItem | string,
): string {
  if (typeof warning === "string") {
    return warning;
  }
  return t(`m3aWarnings.${warning.code}`, {
    ...(warning.params ?? {}),
    defaultValue: warning.code,
  });
}

export function formatManagedDrift(
  t: TFunction,
  drift: {
    code?: string;
    params?: Record<string, string | number>;
    message?: string;
  },
): string {
  if (drift.code) {
    return t(`m3aWarnings.${drift.code}`, {
      ...(drift.params ?? {}),
      defaultValue: drift.message || drift.code,
    });
  }
  return drift.message || "";
}

export function formatReconcileError(
  t: TFunction,
  err: unknown,
): { summary: string; manualActions: string[] } {
  const manualActions: string[] = [];
  if (err instanceof APIError && err.data && typeof err.data === "object") {
    const data = err.data as {
      error_code?: string;
      error_params?: Record<string, string | number>;
      result?: ReconcileExecutionResult;
    };
    const steps = data.result?.steps ?? [];
    for (const ma of data.result?.manual_actions ?? []) {
      if (ma.code) {
        manualActions.push(
          formatReconcileWarning(t, { code: ma.code, params: ma.params }),
        );
      } else if (ma.reason) {
        manualActions.push(ma.reason);
      }
    }
    const codedStep = steps.find((s) => Boolean(s.error_code));
    if (data.error_code) {
      return {
        summary: formatReconcileWarning(t, {
          code: data.error_code,
          params: data.error_params,
        }),
        manualActions,
      };
    }
    if (codedStep?.error_code) {
      return {
        summary: formatReconcileWarning(t, {
          code: codedStep.error_code,
          params: codedStep.error_params,
        }),
        manualActions,
      };
    }
    return {
      summary: formatApiError(t, err, { domain: "reconcile" }),
      manualActions,
    };
  }
  return {
    summary: formatApiError(t, err, { domain: "reconcile" }),
    manualActions,
  };
}

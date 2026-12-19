import type { TFunction } from "i18next";
import { ApiError } from "./http-client";

/**
 * 已在客户端显式本地化的校验或交互错误。
 * formatApiError 会原样保留其 message，而不被通用的 HTTP/网络兜底覆盖。
 */
export class LocalizedClientError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "LocalizedClientError";
  }
}

interface FormatApiErrorContext {
  domain?: "auth" | "tunnel" | "ddns" | "reconcile" | "agent";
  authAction?: "login" | "setup";
  tunnelContext?: "edit" | "snapshot_rollback";
  /** 由调用方显式传入的已翻译兜底文案（仅在无结构化码且无已知 HTTP 状态映射时使用） */
  fallbackMessage?: string;
}

function asRecord(value: unknown): Record<string, unknown> | undefined {
  if (value && typeof value === "object" && !Array.isArray(value)) {
    return value as Record<string, unknown>;
  }
  return undefined;
}

function formatTunnelReason(
  t: TFunction,
  data: Record<string, unknown>,
  tunnelContext?: "edit" | "snapshot_rollback",
): string | null {
  const reason = typeof data.reason === "string" ? data.reason : "";
  if (!reason) return null;

  const field = typeof data.field === "string" ? data.field : "";
  const params = asRecord(data.params) ?? {};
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
    const hasRichOwnerMeta = Boolean(
      rawConflictName ||
        rawResource ||
        (typeof data.conflict_owner === "string" && data.conflict_owner) ||
        (typeof data.conflict_id === "string" && data.conflict_id),
    );
    if (!hasRichOwnerMeta) {
      return t("apiErrors.codes.ownerConflict");
    }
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
    if (tunnelContext === "snapshot_rollback") {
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
      ? t("tunnel.errors.validationPortConflict", { name: conflictTargetName })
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
      ? t("tunnel.errors.validationBindConflict", { name: conflictTargetName })
      : t("tunnel.errors.validationBindConflictGeneric");
  }
  if (reason === "plan_drifted") {
    return t("tunnel.plan.driftedTitle");
  }
  if (reason === "plan_expired") {
    return t("tunnel.errors.planExpired");
  }
  return null;
}

function formatKnownCode(
  t: TFunction,
  code: string,
  err: ApiError,
  data?: Record<string, unknown>,
  context?: FormatApiErrorContext,
): string | null {
  switch (code) {
    case "internal_error":
      return t("apiErrors.status.serverError");
    case "bad_gateway":
      return t("apiErrors.status.badGateway");
    case "service_unavailable":
      return t("apiErrors.status.serviceUnavailable");
    case "unreachable":
      return t("apiErrors.codes.unreachable");
    case "agent_dial_timeout":
      return t("apiErrors.codes.agentDialTimeout");
    case "rate_limited":
      if (context?.domain === "auth") {
        return err.retryAfter && err.retryAfter > 0
          ? t("auth.rateLimitedWithRetry", { seconds: err.retryAfter })
          : t("auth.rateLimited");
      }
      return err.retryAfter && err.retryAfter > 0
        ? t("apiErrors.status.rateLimitedWithRetry", {
            seconds: err.retryAfter,
          })
        : t("apiErrors.status.rateLimited");
    case "invalid_credentials":
      return t("apiErrors.codes.invalidCredentials");
    case "invalid_setup_token":
      return t("apiErrors.codes.invalidSetupToken");
    case "fingerprint_mismatch":
      return t("agents.spkiMismatchTitle");
    case "favicon_provider_mismatch":
      return t("apiErrors.codes.faviconProviderMismatch");
    case "owner_conflict":
      return t("apiErrors.codes.ownerConflict");
    case "owned_by_readonly":
      return t("apiErrors.codes.ownedByReadonly");
    case "plan_expired":
      return t("tunnel.errors.planExpired");
    case "plan_already_used":
      return t("apiErrors.codes.planAlreadyUsed");
    case "local_drifted":
      return t("apiErrors.codes.localDrifted");
    case "remote_drifted":
      return t("apiErrors.codes.remoteDrifted");
    case "scope_mismatch":
      return t("apiErrors.codes.scopeMismatch");
    case "decrypt_failed":
      return t("apiErrors.codes.decryptFailed");
    case "forbidden_category":
      return t("apiErrors.codes.forbiddenCategory");
    case "invalid_json":
      return t("apiErrors.codes.invalidJson");
    default: {
      if (code.includes(".")) {
        const params =
          asRecord(data?.error_params) ??
          err.params ??
          asRecord(data?.params) ??
          {};
        const translated = t(`m3aWarnings.${code}`, {
          ...params,
          defaultValue: "",
        });
        if (translated) {
          return translated;
        }
      }
      return null;
    }
  }
}

function formatStatusFallback(
  t: TFunction,
  err: ApiError,
  context?: FormatApiErrorContext,
): string {
  switch (err.status) {
    case 400:
      return t("apiErrors.status.badRequest");
    case 401:
      if (context?.domain === "auth") {
        return t("apiErrors.codes.invalidCredentials");
      }
      return t("apiErrors.status.unauthorized");
    case 403:
      if (context?.domain === "auth" && context.authAction === "setup") {
        return t("auth.setupForbidden");
      }
      return t("apiErrors.status.forbidden");
    case 404:
      return t("apiErrors.status.notFound");
    case 409:
      return t("apiErrors.status.conflict");
    case 413:
      return t("apiErrors.status.payloadTooLarge");
    case 422:
      return t("apiErrors.status.unprocessable");
    case 429:
      if (context?.domain === "auth") {
        return err.retryAfter && err.retryAfter > 0
          ? t("auth.rateLimitedWithRetry", { seconds: err.retryAfter })
          : t("auth.rateLimited");
      }
      return err.retryAfter && err.retryAfter > 0
        ? t("apiErrors.status.rateLimitedWithRetry", {
            seconds: err.retryAfter,
          })
        : t("apiErrors.status.rateLimited");
    case 502:
      return t("apiErrors.status.badGateway");
    case 503:
      return t("apiErrors.status.serviceUnavailable");
    case 504:
      return t("apiErrors.status.gatewayTimeout");
    default:
      if (err.status >= 500) {
        return t("apiErrors.status.serverError");
      }
      if (context?.fallbackMessage) {
        return context.fallbackMessage;
      }
      if (Number.isFinite(err.status) && err.status > 0) {
        return t("apiErrors.status.requestFailed", { status: err.status });
      }
      return t("apiErrors.unexpected");
  }
}

function isNetworkFailure(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  if (err.name === "TypeError" || err.name === "AbortError") {
    return true;
  }
  return /failed to fetch|networkerror|load failed|network request failed/i.test(
    err.message,
  );
}

/**
 * 面向用户的统一 API 错误本地化入口：
 * 1. 保留显式本地化的客户端表单校验错误（LocalizedClientError）；
 * 2. 优先解析结构化领域响应（tunnel reason、MMDB 缺文件、覆写确认、引用列表、reconciler error_code）；
 * 3. 再匹配已知结构化 code / error_code / reason（含参数与 Retry-After）；
 * 4. 未知码或无码时按 HTTP 状态或网络失败给出安全本地化兜底，绝不把原始响应体、路径、URL 凭据或 token 透传到界面。
 */
export function formatApiError(
  t: TFunction,
  err: unknown,
  context?: FormatApiErrorContext,
): string {
  if (err instanceof LocalizedClientError) {
    return err.message;
  }

  if (err instanceof ApiError) {
    const data = asRecord(err.data);

    if (data) {
      const tunnelMsg = formatTunnelReason(t, data, context?.tunnelContext);
      if (tunnelMsg) return tunnelMsg;

      if (
        Array.isArray(data.missing_mmdb_files) &&
        data.missing_mmdb_files.length > 0
      ) {
        const files = data.missing_mmdb_files
          .filter((item): item is string => typeof item === "string")
          .join(", ");
        if (files) {
          return t("apiErrors.codes.missingMmdbFiles", { files });
        }
      }

      if (err.status === 409 && data.confirm_overwrite_required) {
        return t("apiErrors.codes.overwriteRequired");
      }

      if (
        err.status === 409 &&
        Array.isArray(data.references) &&
        data.references.length > 0
      ) {
        return t("apiErrors.codes.inUseWithCount", {
          count: data.references.length,
        });
      }

      if (
        err.status === 409 &&
        Array.isArray(data.referencing_records) &&
        data.referencing_records.length > 0
      ) {
        return t("apiErrors.codes.inUseWithCount", {
          count: data.referencing_records.length,
        });
      }

      const rawErrorCode =
        typeof data.error_code === "string" && data.error_code
          ? data.error_code
          : undefined;
      if (rawErrorCode) {
        const fromErrorCode = formatKnownCode(
          t,
          rawErrorCode,
          err,
          data,
          context,
        );
        if (fromErrorCode) return fromErrorCode;
      }

      const resultObj = asRecord(data.result);
      if (resultObj && Array.isArray(resultObj.steps)) {
        for (const step of resultObj.steps) {
          const stepObj = asRecord(step);
          const stepCode =
            typeof stepObj?.error_code === "string"
              ? stepObj.error_code
              : undefined;
          if (stepCode) {
            const stepTranslated = formatKnownCode(
              t,
              stepCode,
              err,
              {
                ...data,
                error_params: stepObj?.error_params,
              },
              context,
            );
            if (stepTranslated) return stepTranslated;
          }
        }
      }
    }

    const topCode =
      (typeof err.code === "string" && err.code) ||
      (typeof data?.reason === "string" && data.reason) ||
      undefined;
    if (topCode) {
      const fromCode = formatKnownCode(t, topCode, err, data, context);
      if (fromCode) return fromCode;
    }

    return formatStatusFallback(t, err, context);
  }

  if (isNetworkFailure(err)) {
    return t("apiErrors.networkError");
  }

  return context?.fallbackMessage || t("apiErrors.unexpected");
}

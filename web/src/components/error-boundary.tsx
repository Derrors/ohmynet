import { Component, type ErrorInfo, type ReactNode } from "react";
import { AlertTriangle, Check, Copy, Home, RefreshCw } from "lucide-react";
import i18n from "@/i18n";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

export interface ErrorBoundaryProps {
  children: ReactNode;
  /** global 用于根应用级兜底，route 用于单页路由级隔离 */
  variant?: "global" | "route";
  /** 路由路径等重置键，变化时自动清除错误状态 */
  resetKey?: string;
  /** 点击重试时的回调 */
  onReset?: () => void;
}

interface ErrorBoundaryState {
  hasError: boolean;
  error: Error | null;
  componentStack: string | null;
  copied: boolean;
}

function buildErrorDetails(error: Error | null, componentStack: string | null) {
  const parts: string[] = [];
  if (error) {
    parts.push(`${error.name || "Error"}: ${error.message || "Unknown error"}`);
    if (error.stack) {
      parts.push(error.stack);
    }
  }
  if (componentStack) {
    parts.push(`Component Stack:${componentStack}`);
  }
  if (typeof window !== "undefined") {
    parts.push(`URL: ${window.location.pathname}${window.location.search}`);
  }
  return parts.join("\n\n");
}

async function copyErrorText(text: string): Promise<boolean> {
  if (
    typeof navigator !== "undefined" &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === "function"
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // 降级到隐藏 textarea 复制
    }
  }
  if (typeof document === "undefined") return false;
  try {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    textarea.style.pointerEvents = "none";
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand("copy");
    document.body.removeChild(textarea);
    return ok;
  } catch {
    return false;
  }
}

/**
 * 全局与路由级错误边界：捕获子组件渲染异常，提供本地化恢复界面（重试/刷新、返回概览、复制错误详情）。
 */
export class ErrorBoundary extends Component<
  ErrorBoundaryProps,
  ErrorBoundaryState
> {
  private copiedTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(props: ErrorBoundaryProps) {
    super(props);
    this.state = {
      hasError: false,
      error: null,
      componentStack: null,
      copied: false,
    };
  }

  static getDerivedStateFromError(error: Error): Partial<ErrorBoundaryState> {
    return {
      hasError: true,
      error,
    };
  }

  componentDidCatch(error: Error, info: ErrorInfo) {
    this.setState({
      error,
      componentStack: info.componentStack ?? null,
    });
  }

  componentDidUpdate(prevProps: ErrorBoundaryProps) {
    if (
      this.state.hasError &&
      this.props.resetKey !== undefined &&
      prevProps.resetKey !== this.props.resetKey
    ) {
      this.resetBoundary();
    }
  }

  componentWillUnmount() {
    if (this.copiedTimer) {
      clearTimeout(this.copiedTimer);
      this.copiedTimer = null;
    }
  }

  private resetBoundary = () => {
    if (this.copiedTimer) {
      clearTimeout(this.copiedTimer);
      this.copiedTimer = null;
    }
    this.setState({
      hasError: false,
      error: null,
      componentStack: null,
      copied: false,
    });
    this.props.onReset?.();
  };

  private handleReload = () => {
    if (typeof window !== "undefined") {
      window.location.reload();
    }
  };

  private handleGoHome = () => {
    if (typeof window !== "undefined") {
      window.location.assign("/");
    }
  };

  private handleCopyDetails = async () => {
    const details = buildErrorDetails(
      this.state.error,
      this.state.componentStack,
    );
    const ok = await copyErrorText(details);
    if (ok) {
      this.setState({ copied: true });
      if (this.copiedTimer) clearTimeout(this.copiedTimer);
      this.copiedTimer = setTimeout(() => {
        this.setState({ copied: false });
      }, 2000);
    }
  };

  render() {
    if (!this.state.hasError) {
      return this.props.children;
    }

    const isGlobal = this.props.variant === "global";
    const t = i18n.t.bind(i18n);
    const title = isGlobal
      ? t("errorBoundary.globalTitle", {
          defaultValue: "Application encountered an unexpected error",
        })
      : t("errorBoundary.routeTitle", {
          defaultValue: "This page encountered an error",
        });
    const description = isGlobal
      ? t("errorBoundary.globalDesc", {
          defaultValue:
            "Try reloading the page or returning to the overview. If the problem persists, copy the error details below.",
        })
      : t("errorBoundary.routeDesc", {
          defaultValue:
            "The error is isolated to this page. You can retry loading it, navigate to another page, or reload.",
        });
    const detailsText = buildErrorDetails(
      this.state.error,
      this.state.componentStack,
    );

    const containerClass = isGlobal
      ? "min-h-screen flex items-center justify-center bg-background p-4"
      : "min-h-[45vh] flex items-center justify-center p-4";

    return (
      <div className={containerClass} role="alert">
        <Card className="w-full max-w-lg border-destructive/30">
          <CardHeader className="space-y-2">
            <div className="flex items-center gap-2.5 text-destructive">
              <AlertTriangle className="h-5 w-5 shrink-0" />
              <CardTitle className="text-lg">{title}</CardTitle>
            </div>
            <CardDescription>{description}</CardDescription>
          </CardHeader>
          <CardContent>
            <details className="rounded-lg border border-border/60 bg-muted/40 p-3 text-xs">
              <summary className="cursor-pointer font-medium text-muted-foreground select-none">
                {t("errorBoundary.detailsSummary", {
                  defaultValue: "Error details",
                })}
              </summary>
              <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-all font-mono text-[11px] text-foreground/85">
                {detailsText}
              </pre>
            </details>
          </CardContent>
          <CardFooter className="flex flex-wrap gap-2">
            {!isGlobal && (
              <Button
                type="button"
                variant="default"
                size="sm"
                className="gap-1.5"
                onClick={this.resetBoundary}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {t("errorBoundary.retry", { defaultValue: "Retry" })}
              </Button>
            )}
            <Button
              type="button"
              variant={isGlobal ? "default" : "outline"}
              size="sm"
              className="gap-1.5"
              onClick={this.handleReload}
            >
              <RefreshCw className="h-3.5 w-3.5" />
              {t("errorBoundary.reload", { defaultValue: "Reload page" })}
            </Button>
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="gap-1.5"
              onClick={this.handleGoHome}
            >
              <Home className="h-3.5 w-3.5" />
              {t("errorBoundary.goHome", { defaultValue: "Back to overview" })}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="gap-1.5 ml-auto"
              onClick={() => void this.handleCopyDetails()}
            >
              {this.state.copied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-500" />
                  {t("errorBoundary.copied", { defaultValue: "Copied" })}
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" />
                  {t("errorBoundary.copyDetails", {
                    defaultValue: "Copy details",
                  })}
                </>
              )}
            </Button>
          </CardFooter>
        </Card>
      </div>
    );
  }
}

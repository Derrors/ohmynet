import * as React from "react";
import { useNavigate, useSearchParams } from "react-router-dom";
import { useTranslation } from "react-i18next";
import {
  AlertCircle,
  Eye,
  EyeOff,
  KeyRound,
  Loader2,
  ShieldCheck,
} from "lucide-react";
import { toast } from "sonner";
import { useAuth } from "@/lib/auth";
import { formatApiError } from "@/lib/format-api-error";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ThemeToggle } from "@/components/common/theme-toggle";
import { LanguageSwitcher } from "@/components/common/language-switcher";

export function SetupPage() {
  const { t } = useTranslation();
  const { setup } = useAuth();
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();

  const [setupToken, setSetupToken] = React.useState(
    () => searchParams.get("token")?.trim() ?? "",
  );
  const [email, setEmail] = React.useState("");
  const [name, setName] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [confirmPassword, setConfirmPassword] = React.useState("");
  const [showPassword, setShowPassword] = React.useState(false);
  const [submitting, setSubmitting] = React.useState(false);
  const [error, setError] = React.useState("");

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError("");

    if (!setupToken.trim()) {
      setError(t("auth.setupTokenRequired"));
      return;
    }
    if (password.length < 8) {
      setError(t("auth.passwordTooShort"));
      return;
    }
    if (password !== confirmPassword) {
      setError(t("auth.passwordMismatch"));
      return;
    }

    setSubmitting(true);
    try {
      await setup(setupToken.trim(), email.trim(), password, name.trim());
      toast.success(t("auth.setupSuccess"));
      navigate("/", { replace: true });
    } catch (err) {
      setError(
        formatApiError(t, err, { domain: "auth", authAction: "setup" }),
      );
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col bg-background">
      <div className="flex items-center justify-end gap-1 p-4">
        <LanguageSwitcher />
        <ThemeToggle />
      </div>

      <div className="flex-1 flex items-center justify-center px-4 pb-12">
        <Card className="w-full max-w-md shadow-lg border-border/60">
          <CardHeader className="space-y-3 text-center">
            <div className="mx-auto w-14 h-14 rounded-[22.66%] overflow-hidden shadow-md dark:ring-1 dark:ring-white/10">
              <img
                src="/favicon.svg"
                alt={t("app.name")}
                className="w-full h-full object-cover"
              />
            </div>
            <div>
              <CardTitle className="text-2xl font-bold tracking-tight flex items-center justify-center gap-2">
                <ShieldCheck className="w-5 h-5 text-primary" />
                {t("auth.setupTitle")}
              </CardTitle>
              <CardDescription className="mt-1.5">
                {t("auth.setupDescription")}
              </CardDescription>
            </div>
          </CardHeader>

          <CardContent>
            <form onSubmit={(e) => void handleSubmit(e)} className="space-y-4">
              <div className="space-y-2">
                <Label htmlFor="setup-token" className="flex items-center gap-1.5">
                  <KeyRound className="w-3.5 h-3.5 text-primary" />
                  {t("auth.setupToken")}
                </Label>
                <Input
                  id="setup-token"
                  type="text"
                  required
                  autoComplete="off"
                  spellCheck={false}
                  placeholder={t("auth.setupTokenPlaceholder")}
                  value={setupToken}
                  onChange={(e) => setSetupToken(e.target.value)}
                  disabled={submitting}
                  className="font-mono text-xs"
                />
                <p className="text-xs text-muted-foreground leading-relaxed">
                  {t("auth.setupTokenHint")}
                </p>
              </div>

              <div className="space-y-2">
                <Label htmlFor="setup-email">{t("auth.email")}</Label>
                <Input
                  id="setup-email"
                  type="email"
                  required
                  autoComplete="email"
                  placeholder={t("auth.emailPlaceholder")}
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  disabled={submitting}
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="setup-name">{t("auth.name")}</Label>
                <Input
                  id="setup-name"
                  type="text"
                  autoComplete="name"
                  placeholder={t("auth.namePlaceholder")}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  disabled={submitting}
                />
              </div>

              <div className="space-y-2">
                <Label htmlFor="setup-password">{t("auth.password")}</Label>
                <div className="relative">
                  <Input
                    id="setup-password"
                    type={showPassword ? "text" : "password"}
                    required
                    minLength={8}
                    autoComplete="new-password"
                    placeholder={t("auth.passwordPlaceholder")}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    disabled={submitting}
                    className="pr-10"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    className="absolute right-3 top-1/2 -translate-y-1/2 text-muted-foreground hover:text-foreground cursor-pointer"
                    tabIndex={-1}
                  >
                    {showPassword ? (
                      <EyeOff className="w-4 h-4" />
                    ) : (
                      <Eye className="w-4 h-4" />
                    )}
                  </button>
                </div>
              </div>

              <div className="space-y-2">
                <Label htmlFor="setup-confirm">
                  {t("auth.confirmPassword")}
                </Label>
                <Input
                  id="setup-confirm"
                  type={showPassword ? "text" : "password"}
                  required
                  minLength={8}
                  autoComplete="new-password"
                  placeholder={t("auth.confirmPasswordPlaceholder")}
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  disabled={submitting}
                />
              </div>

              {error && (
                <div
                  role="alert"
                  className="flex items-center gap-2 rounded-lg border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive"
                >
                  <AlertCircle className="w-4 h-4 shrink-0" />
                  <span>{error}</span>
                </div>
              )}

              <Button type="submit" className="w-full" disabled={submitting}>
                {submitting && <Loader2 className="w-4 h-4 animate-spin" />}
                {submitting ? t("auth.setupSubmitting") : t("auth.setupSubmit")}
              </Button>
            </form>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

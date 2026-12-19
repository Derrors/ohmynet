import { Link } from "react-router-dom";
import { useTranslation } from "react-i18next";
import { ShieldAlert } from "lucide-react";
import { Card, CardContent } from "@/components/ui/card";
import { Button } from "@/components/ui/button";

export function AdminOnlyGuard() {
  const { t } = useTranslation();

  return (
    <Card className="border-destructive/40 bg-destructive/5">
      <CardContent className="flex flex-col items-center justify-center py-12 text-center gap-3">
        <div className="w-12 h-12 rounded-full bg-destructive/10 text-destructive flex items-center justify-center">
          <ShieldAlert className="w-6 h-6" />
        </div>
        <h2 className="text-lg font-semibold">
          {t("settings.forbidden.title")}
        </h2>
        <p className="text-sm text-muted-foreground max-w-md">
          {t("settings.forbidden.description")}
        </p>
        <Button asChild variant="outline" size="sm" className="mt-2">
          <Link to="/">{t("settings.forbidden.backToOverview")}</Link>
        </Button>
      </CardContent>
    </Card>
  );
}

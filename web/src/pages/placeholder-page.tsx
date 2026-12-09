import { useTranslation } from "react-i18next";
import { Construction } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";

export type PlaceholderModule =
  | "traffic"
  | "reachability"
  | "proxy"
  | "devices"
  | "diagnostics";

interface PlaceholderPageProps {
  moduleKey: PlaceholderModule;
}

export function PlaceholderPage({ moduleKey }: PlaceholderPageProps) {
  const { t } = useTranslation();
  const items = t(`placeholder.${moduleKey}.items`, {
    returnObjects: true,
  }) as string[];

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <h1 className="text-2xl font-bold tracking-tight">
          {t(`placeholder.${moduleKey}.title`)}
        </h1>
        <Badge variant="secondary">{t("placeholder.badge")}</Badge>
      </div>

      <Card className="max-w-2xl">
        <CardHeader>
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-primary/10 text-primary flex items-center justify-center shrink-0">
              <Construction className="w-5 h-5" />
            </div>
            <div>
              <CardTitle>{t(`placeholder.${moduleKey}.title`)}</CardTitle>
              <CardDescription className="mt-1">
                {t(`placeholder.${moduleKey}.description`)}
              </CardDescription>
            </div>
          </div>
        </CardHeader>
        <CardContent>
          <p className="text-xs font-medium uppercase tracking-wider text-muted-foreground mb-3">
            {t("placeholder.plannedItems")}
          </p>
          <ul className="space-y-2 text-sm text-muted-foreground">
            {Array.isArray(items) &&
              items.map((item) => (
                <li
                  key={item}
                  className="flex items-center gap-2.5 rounded-lg border border-border/50 bg-secondary/30 px-3 py-2"
                >
                  <span className="h-1.5 w-1.5 rounded-full bg-primary shrink-0" />
                  <span>{item}</span>
                </li>
              ))}
          </ul>
        </CardContent>
      </Card>
    </div>
  );
}

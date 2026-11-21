import { Badge, type BadgeTone } from "@/components/ui/primitives";
import type { Severity } from "@/lib/types";
import { cn } from "@/lib/utils";

export const SEVERITY_TONE: Record<Severity, BadgeTone> = {
  low: "muted",
  medium: "warn",
  high: "danger",
  critical: "danger",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <Badge
      tone={SEVERITY_TONE[severity]}
      className={cn(severity === "critical" && "ring-1 ring-destructive")}
    >
      {severity}
    </Badge>
  );
}

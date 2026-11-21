import { displayUntrusted } from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * The ONLY way attacker-controlled strings reach the DOM.
 * - Rendered as a React text node (escaped), never via dangerouslySetInnerHTML.
 * - Control/bidi/zero-width characters are made visible so the UI can't be visually spoofed.
 * - Length-capped; the full (still escaped) value is in the title tooltip.
 * Lint rule: dangerouslySetInnerHTML is banned repo-wide (eslint.config.mjs).
 */
export function Untrusted({
  value,
  max = 120,
  className,
  mono = true,
}: {
  value: unknown;
  max?: number;
  className?: string;
  mono?: boolean;
}) {
  if (value === null || value === undefined || value === "") {
    return <span className="text-muted-foreground">-</span>;
  }
  const full = displayUntrusted(value, 4096);
  return (
    <span className={cn(mono && "font-mono", "break-all", className)} title={full}>
      {displayUntrusted(value, max)}
    </span>
  );
}

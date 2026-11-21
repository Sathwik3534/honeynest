/** Formatting helpers. Everything here returns plain strings; React escapes them on render. */

export function formatCount(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 10_000) return `${Math.round(n / 1000)}k`;
  if (n >= 1_000) return `${(n / 1000).toFixed(1)}k`;
  return String(n);
}

// C0/C1 controls, zero-width chars and bidi overrides (Trojan-Source style tricks).
// Built from an escaped string so no invisible characters ever live in this source file.
const UNSAFE_CHARS = new RegExp(
  "[\\u0000-\\u001f\\u007f-\\u009f\\u200b-\\u200f\\u202a-\\u202e\\u2066-\\u2069\\ufeff]",
  "g",
);

/**
 * Attacker-controlled strings (usernames, commands, payloads) can contain control characters,
 * ANSI escapes and bidi overrides that make the UI lie about what was sent. Make them visible
 * and cap their length. Output is still rendered as text (never as HTML).
 */
export function displayUntrusted(value: unknown, max = 200): string {
  if (value === null || value === undefined) return "";
  const s = typeof value === "string" ? value : JSON.stringify(value);
  const visible = s.replace(UNSAFE_CHARS, (c) =>
    c === "\n" ? "⏎" : c === "\t" ? "⇥" : `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
  return visible.length > max ? `${visible.slice(0, max)}…` : visible;
}

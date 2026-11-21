import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function timeAgo(iso: string | null, now: number = Date.now()): string {
  if (!iso) return "never";
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

/** ISO-3166 alpha-2 -> regional-indicator flag emoji (pure computation, no lookup tables). */
export function flag(cc: string | null): string {
  if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return "";
  const base = 0x1f1e6 - 65;
  return String.fromCodePoint(
    ...cc
      .toUpperCase()
      .split("")
      .map((c) => base + c.charCodeAt(0)),
  );
}

export const EVENT_LABELS: Record<string, string> = {
  "conn.open": "Connection",
  "ssh.client_version": "SSH client",
  "ssh.login_failed": "Login failed",
  "ssh.login_success": "Login success",
  "ssh.session_start": "Session start",
  "ssh.command": "Command",
  "ssh.session_end": "Session end",
  "http.request": "HTTP request",
  "http.login_attempt": "HTTP login",
  "ics.connect": "ICS connect",
  "s7.setup": "S7 setup",
  "s7.read": "S7 read",
  "s7.write": "S7 write",
  "s7.szl_read": "S7 SZL read",
  "s7.cpu_stop": "S7 CPU STOP",
  "s7.cpu_start": "S7 CPU START",
  "s7.upload": "S7 upload",
  "s7.download": "S7 download",
  "modbus.read": "Modbus read",
  "modbus.write": "Modbus write",
  "modbus.diagnostic": "Modbus diag",
};

export function eventLabel(t: string): string {
  return EVENT_LABELS[t] ?? t;
}

export function eventTone(t: string): "danger" | "warn" | "info" | "muted" {
  if (t === "s7.cpu_stop" || t === "s7.download" || t === "ssh.login_success" || t.endsWith(".write"))
    return "danger";
  if (t === "ssh.command" || t === "http.login_attempt" || t === "ssh.login_failed") return "warn";
  if (t.startsWith("conn.") || t.endsWith("session_end")) return "muted";
  return "info";
}

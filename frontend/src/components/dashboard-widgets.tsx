"use client";

import Link from "next/link";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { Untrusted } from "@/components/untrusted";
import { Badge, Card, CardContent, CardHeader, CardTitle, EmptyState } from "@/components/ui/primitives";
import { formatCount } from "@/lib/format";
import type { FeedMessage, TopItem } from "@/lib/types";
import { eventLabel, eventTone, flag, timeAgo } from "@/lib/utils";

export function Kpi({ label, value, hint }: { label: string; value: number | string; hint?: string }) {
  return (
    <Card>
      <CardContent className="p-4">
        <p className="text-xs text-muted-foreground">{label}</p>
        <p className="mt-1 text-2xl font-semibold tabular-nums">
          {typeof value === "number" ? formatCount(value) : value}
        </p>
        {hint ? <p className="text-[11px] text-muted-foreground">{hint}</p> : null}
      </CardContent>
    </Card>
  );
}

export function TimeSeries({
  data,
  bucketSeconds,
}: {
  data: { ts: string; count: number }[];
  bucketSeconds: number;
}) {
  const fmt = (iso: string) => {
    const d = new Date(iso);
    return bucketSeconds >= 3 * 3600
      ? d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
      : d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  };
  if (data.length === 0) return <EmptyState title="No events in this window" />;
  return (
    <div className="h-56 w-full">
      <ResponsiveContainer>
        <AreaChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: -16 }}>
          <defs>
            <linearGradient id="hnArea" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="var(--color-chart-1)" stopOpacity={0.5} />
              <stop offset="100%" stopColor="var(--color-chart-1)" stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid strokeDasharray="3 3" stroke="var(--color-border)" vertical={false} />
          <XAxis
            dataKey="ts"
            tickFormatter={fmt}
            tick={{ fontSize: 11, fill: "var(--color-muted-foreground)" }}
            minTickGap={32}
          />
          <YAxis allowDecimals={false} tick={{ fontSize: 11, fill: "var(--color-muted-foreground)" }} />
          <Tooltip
            labelFormatter={(v) => new Date(String(v)).toLocaleString()}
            contentStyle={{
              background: "var(--color-card)",
              border: "1px solid var(--color-border)",
              fontSize: 12,
            }}
          />
          <Area
            type="monotone"
            dataKey="count"
            name="events"
            stroke="var(--color-chart-1)"
            fill="url(#hnArea)"
            strokeWidth={2}
          />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}

export function TopList({
  title,
  items,
  hrefFor,
  render,
}: {
  title: string;
  items: TopItem[] | undefined;
  hrefFor?: (v: string) => string;
  render?: (v: string) => React.ReactNode;
}) {
  const max = Math.max(1, ...(items ?? []).map((i) => i.count));
  return (
    <Card>
      <CardHeader>
        <CardTitle>{title}</CardTitle>
      </CardHeader>
      <CardContent>
        {!items || items.length === 0 ? (
          <p className="text-xs text-muted-foreground">No data yet</p>
        ) : (
          <ul className="space-y-1.5">
            {items.map((it) => {
              const label = render ? render(it.value) : <Untrusted value={it.value} max={48} />;
              return (
                <li key={it.value} className="relative text-xs">
                  <div
                    className="absolute inset-y-0 left-0 rounded bg-primary/10"
                    style={{ width: `${(it.count / max) * 100}%` }}
                  />
                  <div className="relative flex items-center justify-between gap-2 px-1.5 py-0.5">
                    {hrefFor ? (
                      <Link href={hrefFor(it.value)} className="min-w-0 truncate hover:underline">
                        {label}
                      </Link>
                    ) : (
                      <span className="min-w-0 truncate">{label}</span>
                    )}
                    <span className="tabular-nums text-muted-foreground">{it.count.toLocaleString()}</span>
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

export function CountryLabel({ cc }: { cc: string }) {
  return (
    <span>
      {flag(cc)} {/^[A-Z]{2}$/.test(cc) ? cc : "??"}
    </span>
  );
}

export function FeedRow({ msg, now }: { msg: FeedMessage; now: number }) {
  if (msg.kind === "alert") {
    return (
      <li className="flex items-start gap-2 border-b px-2 py-1.5 text-xs">
        <Badge tone="danger">alert</Badge>
        <span className="min-w-0 flex-1">
          <Untrusted value={msg.title} mono={false} max={160} />
        </span>
        <span className="text-muted-foreground">{timeAgo(msg.created_at, now)}</span>
      </li>
    );
  }
  if (msg.kind === "sensor_status") {
    return (
      <li className="flex items-center gap-2 border-b px-2 py-1.5 text-xs">
        <Badge tone="muted">sensor</Badge>
        <Untrusted value={msg.name} mono={false} /> went {msg.status}
      </li>
    );
  }
  const creds = msg.username || msg.password ? `user=${msg.username ?? ""} pass=${msg.password ?? ""}` : null;
  const detail =
    msg.command ??
    (msg.http_path ? `${msg.http_method ?? ""} ${msg.http_path}${creds ? `  ${creds}` : ""}` : null) ??
    creds;
  return (
    <li className="flex items-start gap-2 border-b px-2 py-1.5 text-xs" data-testid="feed-row">
      <Badge tone={eventTone(msg.event_type)} className="mt-0.5 w-24 justify-center">
        {eventLabel(msg.event_type)}
      </Badge>
      <div className="min-w-0 flex-1">
        <div className="flex flex-wrap items-center gap-x-2">
          <Link
            href={`/events?src_ip=${encodeURIComponent(msg.src_ip)}`}
            className="font-mono hover:underline"
          >
            {msg.src_ip}
          </Link>
          {msg.country ? (
            <span className="text-muted-foreground">
              <CountryLabel cc={msg.country} />
            </span>
          ) : null}
          {msg.sensor_name ? (
            <span className="text-muted-foreground">
              → <Untrusted value={msg.sensor_name} mono={false} max={32} />
            </span>
          ) : null}
          {msg.tags.slice(0, 3).map((t) => (
            <Badge key={t} tone="danger">
              <Untrusted value={t} mono={false} max={24} />
            </Badge>
          ))}
        </div>
        {detail ? (
          <div className="truncate text-muted-foreground">
            {msg.session_id && msg.event_type === "ssh.command" ? (
              <Link href={`/sessions/${encodeURIComponent(msg.session_id)}`} className="hover:underline">
                <Untrusted value={detail} max={140} />
              </Link>
            ) : (
              <Untrusted value={detail} max={140} />
            )}
          </div>
        ) : null}
      </div>
      <time className="shrink-0 text-muted-foreground" dateTime={msg.ts}>
        {timeAgo(msg.ts, now)}
      </time>
    </li>
  );
}

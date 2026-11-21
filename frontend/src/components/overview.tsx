"use client";

import dynamic from "next/dynamic";
import Link from "next/link";
import { useEffect, useMemo, useState } from "react";
import { CountryLabel, FeedRow, Kpi, TimeSeries, TopList } from "@/components/dashboard-widgets";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardHeader,
  CardTitle,
  ErrorNote,
  Select,
  Skeleton,
} from "@/components/ui/primitives";
import { useLiveFeed, useOverview } from "@/lib/hooks";
import type { FeedEvent } from "@/lib/types";
import { eventLabel } from "@/lib/utils";

const AttackMap = dynamic(() => import("@/components/attack-map"), {
  ssr: false,
  loading: () => <Skeleton className="h-80 w-full" />,
});

export const RANGES = [
  { hours: 1, label: "Last hour" },
  { hours: 6, label: "Last 6 hours" },
  { hours: 24, label: "Last 24 hours" },
  { hours: 168, label: "Last 7 days" },
  { hours: 720, label: "Last 30 days" },
];

export function useNow(intervalMs = 5000) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(t);
  }, [intervalMs]);
  return now;
}

export function Overview({ sensorId, live = true }: { sensorId?: string; live?: boolean }) {
  const [hours, setHours] = useState(24);
  const { data, error, isLoading } = useOverview(hours, sensorId);
  const feed = useLiveFeed(60, live);
  const now = useNow();

  const events = feed.messages.filter((m): m is FeedEvent => m.kind === "event");
  const visibleFeed = sensorId
    ? feed.messages.filter((m) => m.kind !== "event" || m.sensor_id === sensorId)
    : feed.messages;

  const points = useMemo(() => {
    const base = (data?.geo ?? []).map((g) => ({ ...g, key: `g${g.lat},${g.lon}` }));
    const recent = events
      .filter((e) => e.lat !== null && e.lon !== null && (!sensorId || e.sensor_id === sensorId))
      .slice(0, 30)
      .map((e) => ({
        lat: e.lat as number,
        lon: e.lon as number,
        country: e.country,
        count: 1,
        recent: true,
        key: `e${e.id}`,
      }));
    return [...base, ...recent];
  }, [data?.geo, events, sensorId]);

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between gap-2">
        <Select aria-label="Time range" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
          {RANGES.map((r) => (
            <option key={r.hours} value={r.hours}>
              {r.label}
            </option>
          ))}
        </Select>
        <span className="flex items-center gap-1.5 text-xs text-muted-foreground" aria-live="polite">
          <span className={`size-2 rounded-full ${feed.connected ? "bg-success" : "bg-muted-foreground"}`} />
          {feed.connected ? "Live" : "Connecting…"}
        </span>
      </div>
      <ErrorNote error={error} />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        {isLoading || !data ? (
          Array.from({ length: 4 }, (_, i) => <Skeleton key={i} className="h-[88px]" />)
        ) : (
          <>
            <Kpi label="Events" value={data.total_events} />
            <Kpi label="Unique attacker IPs" value={data.unique_ips} />
            <Kpi label="Login attempts" value={data.login_attempts} />
            <Kpi label="Sessions" value={data.sessions} />
          </>
        )}
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <Card className="xl:col-span-2">
          <CardHeader>
            <CardTitle>Attack origins</CardTitle>
          </CardHeader>
          <CardContent>
            <AttackMap points={points} />
          </CardContent>
        </Card>
        <Card className="flex max-h-[420px] flex-col">
          <CardHeader className="flex-row items-center justify-between">
            <CardTitle>Live feed</CardTitle>
            <div className="flex gap-1">
              <Button size="sm" variant="ghost" onClick={feed.togglePause}>
                {feed.paused ? "Resume" : "Pause"}
              </Button>
              <Button size="sm" variant="ghost" asChild>
                <Link href="/live">Open</Link>
              </Button>
            </div>
          </CardHeader>
          <CardContent className="min-h-0 flex-1 overflow-y-auto p-0">
            {visibleFeed.length === 0 ? (
              <p className="p-4 text-xs text-muted-foreground">
                Waiting for attacks… new events appear here instantly.
              </p>
            ) : (
              <ul>
                {visibleFeed.slice(0, 40).map((m, i) => (
                  <FeedRow key={m.kind === "event" ? m.id : `${m.kind}-${i}`} msg={m} now={now} />
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHeader>
          <CardTitle>Events over time</CardTitle>
        </CardHeader>
        <CardContent>
          {data ? (
            <TimeSeries data={data.timeseries} bucketSeconds={data.bucket_seconds} />
          ) : (
            <Skeleton className="h-56" />
          )}
        </CardContent>
      </Card>
      <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <TopList
          title="Top attacker IPs"
          items={data?.top_ips}
          hrefFor={(v) => `/events?src_ip=${encodeURIComponent(v)}`}
          render={(v) => <span className="font-mono">{v}</span>}
        />
        <TopList
          title="Top countries"
          items={data?.top_countries}
          hrefFor={(v) => `/events?country=${encodeURIComponent(v)}`}
          render={(v) => <CountryLabel cc={v} />}
        />
        <TopList title="Top usernames" items={data?.top_usernames} />
        <TopList title="Top passwords" items={data?.top_passwords} />
        <TopList title="Top commands" items={data?.top_commands} />
        <TopList title="Top HTTP paths" items={data?.top_paths} />
        <TopList
          title="Event types"
          items={data?.by_type}
          render={(v) => <span>{eventLabel(v)}</span>}
          hrefFor={(v) => `/events?event_type=${encodeURIComponent(v)}`}
        />
        <TopList title="Top networks (ASN)" items={data?.top_asns} />
      </div>
    </div>
  );
}

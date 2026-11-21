"use client";

import { Download } from "lucide-react";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { Suspense, useMemo, useState } from "react";
import useSWRInfinite from "swr/infinite";
import { PageHeader } from "@/components/app-shell";
import { EventTable } from "@/components/event-table";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  EmptyState,
  ErrorNote,
  Input,
  Select,
  Skeleton,
} from "@/components/ui/primitives";
import { fetcher, qs } from "@/lib/api";
import { useSensors } from "@/lib/hooks";
import type { HNEvent, Page } from "@/lib/types";
import { EVENT_LABELS } from "@/lib/utils";

const FILTER_KEYS = ["q", "event_type", "src_ip", "sensor_id", "country", "session_id", "since"] as const;
type Filters = Partial<Record<(typeof FILTER_KEYS)[number], string>>;

function EventsExplorer() {
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const filters: Filters = useMemo(() => {
    const f: Filters = {};
    for (const k of FILTER_KEYS) {
      const v = params.get(k);
      if (v) f[k] = v;
    }
    return f;
  }, [params]);
  const [q, setQ] = useState(filters.q ?? "");
  const { data: sensors } = useSensors();
  const sensorNames = Object.fromEntries((sensors ?? []).map((s) => [s.id, s.name]));

  const { data, error, size, setSize, isLoading, isValidating } = useSWRInfinite<Page<HNEvent>>(
    (index, prev) => {
      if (prev && !prev.next_cursor) return null;
      return `/events${qs({ ...filters, limit: 100, before_id: index === 0 ? undefined : prev?.next_cursor })}`;
    },
    fetcher,
    { revalidateFirstPage: false },
  );
  const events = data?.flatMap((p) => p.items) ?? [];
  const hasMore = Boolean(data?.[data.length - 1]?.next_cursor);

  function setFilter(key: keyof Filters, value: string) {
    const sp = new URLSearchParams(params.toString());
    if (value) sp.set(key, value);
    else sp.delete(key);
    router.replace(`${pathname}?${sp.toString()}`);
  }

  const exportHref = `/api/v1/events/export.csv${qs(filters)}`;

  return (
    <>
      <PageHeader
        title="Events"
        description="Search everything your sensors recorded."
        actions={
          <Button asChild variant="outline" size="sm">
            <a href={exportHref} download>
              <Download /> Export CSV
            </a>
          </Button>
        }
      />
      <Card className="mb-4">
        <CardContent className="flex flex-wrap items-center gap-2 p-3">
          <form
            className="flex min-w-60 flex-1 gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              setFilter("q", q.trim());
            }}
          >
            <Input
              aria-label="Search"
              placeholder="Search usernames, commands, paths, IPs…"
              value={q}
              maxLength={100}
              onChange={(e) => setQ(e.target.value)}
            />
            <Button type="submit" variant="secondary">
              Search
            </Button>
          </form>
          <Select
            aria-label="Event type"
            value={filters.event_type ?? ""}
            onChange={(e) => setFilter("event_type", e.target.value)}
          >
            <option value="">All types</option>
            <option value="ssh.*">SSH (all)</option>
            <option value="http.*">HTTP (all)</option>
            <option value="s7.*">S7 (all)</option>
            <option value="modbus.*">Modbus (all)</option>
            {Object.entries(EVENT_LABELS).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </Select>
          <Select
            aria-label="Sensor"
            value={filters.sensor_id ?? ""}
            onChange={(e) => setFilter("sensor_id", e.target.value)}
          >
            <option value="">All sensors</option>
            {(sensors ?? []).map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </Select>
          <Input
            aria-label="Source IP"
            className="w-40"
            placeholder="Source IP"
            defaultValue={filters.src_ip ?? ""}
            onKeyDown={(e) => {
              if (e.key === "Enter") setFilter("src_ip", e.currentTarget.value.trim());
            }}
          />
          {Object.keys(filters).length ? (
            <Button variant="ghost" size="sm" onClick={() => router.replace(pathname)}>
              Clear filters
            </Button>
          ) : null}
        </CardContent>
      </Card>
      <ErrorNote error={error} />
      {isLoading ? (
        <Skeleton className="h-64" />
      ) : events.length === 0 ? (
        <EmptyState title="No matching events">Try widening the filters or deploy a sensor.</EmptyState>
      ) : (
        <Card>
          <EventTable events={events} sensorNames={sensorNames} />
          <div className="flex justify-center p-3">
            {hasMore ? (
              <Button
                variant="outline"
                size="sm"
                disabled={isValidating}
                onClick={() => void setSize(size + 1)}
              >
                {isValidating ? "Loading…" : "Load more"}
              </Button>
            ) : (
              <span className="text-xs text-muted-foreground">{events.length} events</span>
            )}
          </div>
        </Card>
      )}
    </>
  );
}

export default function EventsPage() {
  return (
    <Suspense fallback={<Skeleton className="h-64" />}>
      <EventsExplorer />
    </Suspense>
  );
}

"use client";

import Link from "next/link";
import { use } from "react";
import { PageHeader } from "@/components/app-shell";
import { EventTable } from "@/components/event-table";
import { Overview } from "@/components/overview";
import { StatusBadge } from "@/components/sensors";
import { Untrusted } from "@/components/untrusted";
import { Card, CardContent, CardHeader, CardTitle, ErrorNote, Skeleton } from "@/components/ui/primitives";
import { useApi } from "@/lib/hooks";
import type { HNEvent, Page, Sensor } from "@/lib/types";
import { timeAgo } from "@/lib/utils";

export default function SensorDetailPage({ params }: PageProps<"/sensors/[id]">) {
  const { id } = use(params);
  const { data: sensor, error } = useApi<Sensor>(`/sensors/${encodeURIComponent(id)}`, {
    refreshInterval: 15_000,
  });
  const { data: recent } = useApi<Page<HNEvent>>(`/events?sensor_id=${encodeURIComponent(id)}&limit=25`, {
    refreshInterval: 15_000,
  });
  if (error) return <ErrorNote error={error} />;
  if (!sensor) return <Skeleton className="h-96" />;
  return (
    <>
      <PageHeader
        title={sensor.name}
        description={
          <span className="flex flex-wrap items-center gap-2">
            <StatusBadge status={sensor.status} /> {sensor.type.toUpperCase()} · last seen{" "}
            {timeAgo(sensor.last_seen_at)}
            {sensor.last_ip ? (
              <>
                {" "}
                · from <span className="font-mono">{sensor.last_ip}</span>
              </>
            ) : null}
            {sensor.sensor_version ? (
              <>
                {" "}
                · v<Untrusted value={sensor.sensor_version} mono={false} max={16} />
              </>
            ) : null}
          </span>
        }
        actions={
          <Link className="text-sm text-primary hover:underline" href={`/events?sensor_id=${sensor.id}`}>
            All events
          </Link>
        }
      />
      <Overview sensorId={sensor.id} />
      <Card className="mt-4">
        <CardHeader>
          <CardTitle>Latest events</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          {recent ? <EventTable events={recent.items} /> : <Skeleton className="h-40" />}
        </CardContent>
      </Card>
    </>
  );
}

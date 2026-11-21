"use client";

import Link from "next/link";
import { Fragment, useState } from "react";
import { CountryLabel } from "@/components/dashboard-widgets";
import { Untrusted } from "@/components/untrusted";
import { Badge, Table, Td, Th, Tr } from "@/components/ui/primitives";
import type { HNEvent } from "@/lib/types";
import { eventLabel, eventTone } from "@/lib/utils";

export function eventDetail(e: HNEvent): string | null {
  if (e.command) return e.command;
  const creds = e.username || e.password ? `user=${e.username ?? ""} pass=${e.password ?? ""}` : null;
  if (e.http_path) return `${e.http_method ?? ""} ${e.http_path}${creds ? `  ${creds}` : ""}`;
  if (creds) return creds;
  const d = e.data;
  if (typeof d.summary === "string") return d.summary;
  return null;
}

export function EventTable({
  events,
  sensorNames,
}: {
  events: HNEvent[];
  sensorNames?: Record<string, string>;
}) {
  const [open, setOpen] = useState<number | null>(null);
  return (
    <Table>
      <thead>
        <tr className="border-b">
          <Th>Time</Th>
          <Th>Type</Th>
          <Th>Source</Th>
          <Th>Sensor</Th>
          <Th className="w-full">Detail</Th>
        </tr>
      </thead>
      <tbody>
        {events.map((e) => (
          <Fragment key={e.id}>
            <Tr
              className="cursor-pointer"
              onClick={() => setOpen(open === e.id ? null : e.id)}
              data-testid="event-row"
            >
              <Td className="whitespace-nowrap text-xs text-muted-foreground">
                {new Date(e.ts).toLocaleString()}
              </Td>
              <Td>
                <Badge tone={eventTone(e.event_type)}>{eventLabel(e.event_type)}</Badge>
              </Td>
              <Td className="whitespace-nowrap font-mono text-xs">
                {e.src_ip}
                {e.country ? (
                  <span className="ml-1 text-muted-foreground">
                    <CountryLabel cc={e.country} />
                  </span>
                ) : null}
              </Td>
              <Td className="whitespace-nowrap text-xs">
                <Link
                  href={`/sensors/${e.sensor_id}`}
                  className="hover:underline"
                  onClick={(ev) => ev.stopPropagation()}
                >
                  {sensorNames?.[e.sensor_id] ? (
                    <Untrusted value={sensorNames[e.sensor_id]} mono={false} max={24} />
                  ) : (
                    e.sensor_type
                  )}
                </Link>
              </Td>
              <Td className="max-w-[1px] text-xs">
                <div className="truncate">
                  <Untrusted value={eventDetail(e)} max={160} />
                </div>
              </Td>
            </Tr>
            {open === e.id ? (
              <tr className="border-b bg-muted/30">
                <td colSpan={5} className="p-3 text-xs">
                  <dl className="grid gap-x-4 gap-y-1 sm:grid-cols-[max-content_1fr]">
                    {e.session_id ? (
                      <>
                        <dt className="text-muted-foreground">Session</dt>
                        <dd>
                          <Link
                            className="font-mono text-primary hover:underline"
                            href={`/sessions/${encodeURIComponent(e.session_id)}`}
                          >
                            {e.session_id}
                          </Link>
                        </dd>
                      </>
                    ) : null}
                    <dt className="text-muted-foreground">Ports</dt>
                    <dd className="font-mono">
                      {e.src_port ?? "?"} → {e.dst_port ?? "?"}
                    </dd>
                    {e.as_org ? (
                      <>
                        <dt className="text-muted-foreground">Network</dt>
                        <dd>
                          AS{e.asn} <Untrusted value={e.as_org} mono={false} />
                        </dd>
                      </>
                    ) : null}
                    {e.user_agent ? (
                      <>
                        <dt className="text-muted-foreground">User agent</dt>
                        <dd>
                          <Untrusted value={e.user_agent} max={400} />
                        </dd>
                      </>
                    ) : null}
                    {e.tags.length ? (
                      <>
                        <dt className="text-muted-foreground">Tags</dt>
                        <dd className="flex flex-wrap gap-1">
                          {e.tags.map((t) => (
                            <Badge key={t} tone="danger">
                              <Untrusted value={t} mono={false} />
                            </Badge>
                          ))}
                        </dd>
                      </>
                    ) : null}
                    <dt className="text-muted-foreground">Raw data</dt>
                    <dd>
                      {/* JSON.stringify output is rendered as escaped text, never parsed as HTML */}
                      <pre className="max-h-64 overflow-auto whitespace-pre-wrap break-all rounded bg-muted p-2 font-mono">
                        <Untrusted value={JSON.stringify(e.data)} max={4000} />
                      </pre>
                    </dd>
                  </dl>
                </td>
              </tr>
            ) : null}
          </Fragment>
        ))}
      </tbody>
    </Table>
  );
}

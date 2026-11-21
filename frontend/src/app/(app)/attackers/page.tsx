"use client";

import Link from "next/link";
import { useState } from "react";
import { PageHeader } from "@/components/app-shell";
import { CountryLabel } from "@/components/dashboard-widgets";
import { Untrusted } from "@/components/untrusted";
import {
  Badge,
  Card,
  EmptyState,
  ErrorNote,
  Select,
  Skeleton,
  Table,
  Td,
  Th,
  Tr,
} from "@/components/ui/primitives";
import { qs } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import type { Attacker } from "@/lib/types";
import { timeAgo } from "@/lib/utils";

const CLASSES: Record<string, { label: string; tone: "danger" | "warn" | "info" | "muted" }> = {
  ics_tamper: { label: "ICS tampering", tone: "danger" },
  exploit: { label: "Exploit attempt", tone: "danger" },
  brute_forcer: { label: "Brute-forcer", tone: "warn" },
  scanner: { label: "Scanner", tone: "info" },
};

export default function AttackersPage() {
  const [classification, setClassification] = useState("");
  const [sort, setSort] = useState("last_seen");
  const { data, error, isLoading } = useApi<Attacker[]>(
    `/attackers${qs({ classification, sort, limit: 200 })}`,
    {
      refreshInterval: 30_000,
    },
  );
  return (
    <>
      <PageHeader
        title="Attackers"
        description="Source IPs seen by your sensors, classified by behaviour."
        actions={
          <>
            <Select
              aria-label="Classification"
              value={classification}
              onChange={(e) => setClassification(e.target.value)}
            >
              <option value="">All behaviours</option>
              {Object.entries(CLASSES).map(([k, v]) => (
                <option key={k} value={k}>
                  {v.label}
                </option>
              ))}
            </Select>
            <Select aria-label="Sort" value={sort} onChange={(e) => setSort(e.target.value)}>
              <option value="last_seen">Most recent</option>
              <option value="event_count">Most active</option>
            </Select>
          </>
        }
      />
      <ErrorNote error={error} />
      {isLoading ? (
        <Skeleton className="h-64" />
      ) : !data || data.length === 0 ? (
        <EmptyState title="No attackers yet" />
      ) : (
        <Card>
          <Table>
            <thead>
              <tr className="border-b">
                <Th>IP</Th>
                <Th>Origin</Th>
                <Th>Behaviour</Th>
                <Th>Events</Th>
                <Th>Abuse score</Th>
                <Th>First seen</Th>
                <Th>Last seen</Th>
              </tr>
            </thead>
            <tbody>
              {data.map((a) => (
                <Tr key={a.ip}>
                  <Td className="font-mono text-xs">
                    <Link className="hover:underline" href={`/events?src_ip=${encodeURIComponent(a.ip)}`}>
                      {a.ip}
                    </Link>
                  </Td>
                  <Td className="text-xs">
                    {a.country ? <CountryLabel cc={a.country} /> : "-"}
                    {a.as_org ? (
                      <div className="max-w-48 truncate text-muted-foreground">
                        AS{a.asn} <Untrusted value={a.as_org} mono={false} max={40} />
                      </div>
                    ) : null}
                  </Td>
                  <Td>
                    <div className="flex flex-wrap gap-1">
                      {a.classifications.map((c) => (
                        <Badge key={c} tone={CLASSES[c]?.tone ?? "muted"}>
                          {CLASSES[c]?.label ?? "other"}
                        </Badge>
                      ))}
                    </div>
                  </Td>
                  <Td className="tabular-nums">{a.event_count.toLocaleString()}</Td>
                  <Td className="tabular-nums">{a.abuse_score ?? "-"}</Td>
                  <Td className="whitespace-nowrap text-xs text-muted-foreground">{timeAgo(a.first_seen)}</Td>
                  <Td className="whitespace-nowrap text-xs text-muted-foreground">{timeAgo(a.last_seen)}</Td>
                </Tr>
              ))}
            </tbody>
          </Table>
        </Card>
      )}
    </>
  );
}

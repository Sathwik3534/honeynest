"use client";

import Link from "next/link";
import { useState } from "react";
import { canManage, PageHeader, useCurrentUser } from "@/components/app-shell";
import { SeverityBadge } from "@/components/severity";
import { Untrusted } from "@/components/untrusted";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  EmptyState,
  ErrorNote,
  Input,
  Label,
  Select,
  Skeleton,
  Table,
  Td,
  Th,
  Tr,
} from "@/components/ui/primitives";
import { api, qs } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import type { Alert, Page, Rule } from "@/lib/types";
import { EVENT_LABELS, timeAgo } from "@/lib/utils";

function AlertsList() {
  const me = useCurrentUser();
  const [status, setStatus] = useState("open");
  const [severity, setSeverity] = useState("");
  const { data, error, mutate, isLoading } = useApi<Page<Alert>>(
    `/alerts${qs({ status, severity, limit: 100 })}`,
    { refreshInterval: 15_000 },
  );
  const [actionError, setActionError] = useState<unknown>(null);
  const manage = canManage(me);

  async function setAlertStatus(a: Alert, s: Alert["status"]) {
    try {
      await api(`/alerts/${a.id}`, { method: "PATCH", json: { status: s } });
      await mutate();
    } catch (e) {
      setActionError(e);
    }
  }

  return (
    <Card>
      <CardHeader className="flex-row flex-wrap items-center justify-between gap-2">
        <div>
          <CardTitle>Alerts</CardTitle>
          <CardDescription>{data?.total ?? 0} open</CardDescription>
        </div>
        <div className="flex gap-2">
          <Select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="resolved">Resolved</option>
            <option value="">All</option>
          </Select>
          <Select aria-label="Severity" value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">Any severity</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </Select>
        </div>
      </CardHeader>
      <CardContent className="p-0">
        <ErrorNote error={error ?? actionError} />
        {isLoading ? (
          <Skeleton className="m-4 h-32" />
        ) : !data || data.items.length === 0 ? (
          <div className="p-4">
            <EmptyState title="No alerts here">
              Detections appear when rules match incoming events.
            </EmptyState>
          </div>
        ) : (
          <Table>
            <thead>
              <tr className="border-b">
                <Th>Severity</Th>
                <Th className="w-full">Alert</Th>
                <Th>Source</Th>
                <Th>Events</Th>
                <Th>Last seen</Th>
                {manage ? <Th /> : null}
              </tr>
            </thead>
            <tbody>
              {data.items.map((a) => (
                <Tr key={a.id} data-testid="alert-row">
                  <Td>
                    <SeverityBadge severity={a.severity} />
                  </Td>
                  <Td className="max-w-[1px]">
                    <div className="truncate text-sm">
                      <Untrusted value={a.title} mono={false} max={200} />
                    </div>
                    <div className="text-xs text-muted-foreground">
                      {a.rule_key} · {a.status}
                      {a.notified_at ? " · notified" : ""}
                    </div>
                  </Td>
                  <Td className="whitespace-nowrap font-mono text-xs">
                    {a.src_ip ? (
                      <Link
                        className="hover:underline"
                        href={`/events?src_ip=${encodeURIComponent(a.src_ip)}`}
                      >
                        {a.src_ip}
                      </Link>
                    ) : (
                      "-"
                    )}
                  </Td>
                  <Td className="tabular-nums">{a.count}</Td>
                  <Td className="whitespace-nowrap text-xs text-muted-foreground">
                    {timeAgo(a.last_seen_at)}
                  </Td>
                  {manage ? (
                    <Td className="whitespace-nowrap text-right">
                      {a.status === "open" ? (
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => void setAlertStatus(a, "acknowledged")}
                        >
                          Ack
                        </Button>
                      ) : null}
                      {a.status !== "resolved" ? (
                        <Button size="sm" variant="ghost" onClick={() => void setAlertStatus(a, "resolved")}>
                          Resolve
                        </Button>
                      ) : (
                        <Button size="sm" variant="ghost" onClick={() => void setAlertStatus(a, "open")}>
                          Reopen
                        </Button>
                      )}
                    </Td>
                  ) : null}
                </Tr>
              ))}
            </tbody>
          </Table>
        )}
      </CardContent>
    </Card>
  );
}

function ruleSummary(r: Rule): string {
  const p = r.params;
  if (r.kind === "threshold")
    return `≥ ${p.count} × ${(p.event_types ?? []).map((t) => EVENT_LABELS[t] ?? t).join(", ")} in ${p.window_minutes} min`;
  if (r.kind === "event_match")
    return `any ${(p.event_types ?? []).map((t) => EVENT_LABELS[t] ?? t).join(", ")}`;
  if (p.patterns_key)
    return `built-in “${p.patterns_key}” signatures${p.alert === false ? " (tag only)" : ""}`;
  return `contains: ${(p.contains ?? []).join(", ")}`;
}

function RulesEditor() {
  const me = useCurrentUser();
  const manage = canManage(me);
  const { data: rules, mutate } = useApi<Rule[]>("/rules");
  const [error, setError] = useState<unknown>(null);

  async function patch(r: Rule, body: Record<string, unknown>) {
    setError(null);
    try {
      await api(`/rules/${r.id}`, { method: "PATCH", json: body });
      await mutate();
    } catch (e) {
      setError(e);
    }
  }

  async function create(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const contains = String(f.get("contains") ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    setError(null);
    try {
      await api("/rules", {
        json: {
          name: f.get("name"),
          kind: "pattern",
          severity: f.get("severity"),
          tag: "custom",
          params: { contains },
        },
      });
      e.currentTarget.reset();
      await mutate();
    } catch (err) {
      setError(err);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Detection rules</CardTitle>
        <CardDescription>
          Built-in rules can be tuned or disabled. Custom rules match plain substrings (no regex),
          case-insensitive.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4 p-0">
        <ErrorNote error={error} />
        <Table>
          <thead>
            <tr className="border-b">
              <Th>On</Th>
              <Th>Rule</Th>
              <Th>Severity</Th>
              <Th className="w-full">Condition</Th>
              {manage ? <Th /> : null}
            </tr>
          </thead>
          <tbody>
            {(rules ?? []).map((r) => (
              <Tr key={r.id} data-testid="rule-row">
                <Td>
                  <input
                    type="checkbox"
                    aria-label={`Enable ${r.name}`}
                    checked={r.enabled}
                    disabled={!manage}
                    onChange={(e) => void patch(r, { enabled: e.target.checked })}
                  />
                </Td>
                <Td className="whitespace-nowrap">
                  <div className="text-sm font-medium">
                    <Untrusted value={r.name} mono={false} />
                  </div>
                  <div className="text-xs text-muted-foreground">{r.builtin ? "built-in" : "custom"}</div>
                </Td>
                <Td>
                  {manage ? (
                    <Select
                      aria-label={`Severity for ${r.name}`}
                      value={r.severity}
                      onChange={(e) => void patch(r, { severity: e.target.value })}
                    >
                      {(["low", "medium", "high", "critical"] as const).map((s) => (
                        <option key={s} value={s}>
                          {s}
                        </option>
                      ))}
                    </Select>
                  ) : (
                    <SeverityBadge severity={r.severity} />
                  )}
                </Td>
                <Td className="text-xs">
                  {manage && r.kind === "threshold" ? (
                    <span className="flex flex-wrap items-center gap-1">
                      ≥
                      <Input
                        type="number"
                        min={1}
                        className="h-7 w-20"
                        defaultValue={r.params.count}
                        aria-label={`Threshold for ${r.name}`}
                        onBlur={(e) => void patch(r, { params: { count: Number(e.target.value) } })}
                      />
                      events in
                      <Input
                        type="number"
                        min={1}
                        className="h-7 w-20"
                        defaultValue={r.params.window_minutes}
                        aria-label={`Window for ${r.name}`}
                        onBlur={(e) => void patch(r, { params: { window_minutes: Number(e.target.value) } })}
                      />
                      min
                    </span>
                  ) : (
                    <Untrusted value={ruleSummary(r)} mono={false} max={200} />
                  )}
                </Td>
                {manage ? (
                  <Td>
                    {!r.builtin ? (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() =>
                          void api(`/rules/${r.id}`, { method: "DELETE" })
                            .then(() => mutate())
                            .catch(setError)
                        }
                      >
                        Delete
                      </Button>
                    ) : null}
                  </Td>
                ) : null}
              </Tr>
            ))}
          </tbody>
        </Table>
        {manage ? (
          <form className="flex flex-wrap items-end gap-2 border-t p-4" onSubmit={create}>
            <div className="space-y-1">
              <Label htmlFor="rule-name">New custom rule</Label>
              <Input
                id="rule-name"
                name="name"
                required
                minLength={3}
                maxLength={100}
                placeholder="Canary token used"
              />
            </div>
            <div className="min-w-60 flex-1 space-y-1">
              <Label htmlFor="rule-contains">Matches any of (comma separated)</Label>
              <Input id="rule-contains" name="contains" required placeholder="AKIA-CANARY, /secret-admin" />
            </div>
            <Select name="severity" defaultValue="high" aria-label="Severity">
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </Select>
            <Button type="submit" variant="secondary">
              Add rule
            </Button>
          </form>
        ) : null}
      </CardContent>
    </Card>
  );
}

export default function AlertsPage() {
  return (
    <>
      <PageHeader title="Alerts" description="Detections raised by the rule engine." />
      <div className="space-y-4">
        <AlertsList />
        <RulesEditor />
      </div>
    </>
  );
}

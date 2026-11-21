"use client";

import { KeyRound, Plus, Trash2 } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { canManage, PageHeader, useCurrentUser } from "@/components/app-shell";
import { CredentialsDialog, StatusBadge, TYPE_LABEL } from "@/components/sensors";
import { Untrusted } from "@/components/untrusted";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";
import {
  Card,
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
import { api } from "@/lib/api";
import { formatCount } from "@/lib/format";
import { useSensors } from "@/lib/hooks";
import type { Sensor, SensorCredentials, SensorType } from "@/lib/types";
import { timeAgo } from "@/lib/utils";

function CreateSensor({ onCreated }: { onCreated: (c: SensorCredentials) => void }) {
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  async function submit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    setBusy(true);
    setError(null);
    try {
      const creds = await api<SensorCredentials>("/sensors", {
        json: { name: f.get("name"), type: f.get("type") },
      });
      setOpen(false);
      onCreated(creds);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <Button size="sm" onClick={() => setOpen(true)}>
        <Plus /> New sensor
      </Button>
      <DialogContent>
        <DialogTitle>New sensor</DialogTitle>
        <form className="space-y-3" onSubmit={submit}>
          <div className="space-y-1">
            <Label htmlFor="sensor-name">Name</Label>
            <Input
              id="sensor-name"
              name="name"
              required
              maxLength={64}
              pattern="[A-Za-z0-9][A-Za-z0-9 ._\-]{0,63}"
              placeholder="edge-fra-1"
            />
          </div>
          <div className="space-y-1">
            <Label htmlFor="sensor-type">Type</Label>
            <Select id="sensor-type" name="type" className="w-full" defaultValue="ssh">
              {(Object.keys(TYPE_LABEL) as SensorType[]).map((t) => (
                <option key={t} value={t}>
                  {TYPE_LABEL[t]}
                </option>
              ))}
            </Select>
          </div>
          <ErrorNote error={error} />
          <Button type="submit" disabled={busy}>
            Create sensor
          </Button>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export default function SensorsPage() {
  const me = useCurrentUser();
  const { data: sensors, error, mutate, isLoading } = useSensors();
  const [creds, setCreds] = useState<SensorCredentials | null>(null);
  const [actionError, setActionError] = useState<unknown>(null);
  const manage = canManage(me);

  async function rotate(s: Sensor) {
    if (!confirm(`Rotate the key for "${s.name}"? The running sensor stops reporting until redeployed.`))
      return;
    try {
      setCreds(await api<SensorCredentials>(`/sensors/${s.id}/rotate-key`, { method: "POST" }));
      await mutate();
    } catch (e) {
      setActionError(e);
    }
  }

  async function remove(s: Sensor) {
    if (prompt(`Type the sensor name to delete it:`) !== s.name) return;
    try {
      await api(`/sensors/${s.id}`, { method: "DELETE" });
      await mutate();
    } catch (e) {
      setActionError(e);
    }
  }

  return (
    <>
      <PageHeader
        title="Sensors"
        description="Honeypots reporting to this organization."
        actions={
          manage ? (
            <CreateSensor
              onCreated={(c) => {
                setCreds(c);
                void mutate();
              }}
            />
          ) : null
        }
      />
      <ErrorNote error={error ?? actionError} />
      {isLoading ? (
        <Skeleton className="h-40" />
      ) : !sensors || sensors.length === 0 ? (
        <EmptyState title="No sensors yet">
          Create one and run the generated docker command on a spare host.
        </EmptyState>
      ) : (
        <Card>
          <Table>
            <thead>
              <tr className="border-b">
                <Th>Name</Th>
                <Th>Type</Th>
                <Th>Status</Th>
                <Th>Last seen</Th>
                <Th>Events</Th>
                <Th>Key id</Th>
                {manage ? <Th className="text-right">Actions</Th> : null}
              </tr>
            </thead>
            <tbody>
              {sensors.map((s) => (
                <Tr key={s.id} data-testid="sensor-row">
                  <Td>
                    <Link className="font-medium hover:underline" href={`/sensors/${s.id}`}>
                      <Untrusted value={s.name} mono={false} />
                    </Link>
                  </Td>
                  <Td>{TYPE_LABEL[s.type]}</Td>
                  <Td>
                    <StatusBadge status={s.status} />
                  </Td>
                  <Td className="text-xs text-muted-foreground">{timeAgo(s.last_seen_at)}</Td>
                  <Td className="tabular-nums">{formatCount(s.event_count)}</Td>
                  <Td className="font-mono text-xs text-muted-foreground">{s.key_id.slice(0, 8)}…</Td>
                  {manage ? (
                    <Td className="text-right">
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => void rotate(s)}
                        aria-label={`Rotate key for ${s.name}`}
                      >
                        <KeyRound />
                      </Button>
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => void remove(s)}
                        aria-label={`Delete ${s.name}`}
                      >
                        <Trash2 />
                      </Button>
                    </Td>
                  ) : null}
                </Tr>
              ))}
            </tbody>
          </Table>
        </Card>
      )}
      <CredentialsDialog creds={creds} onClose={() => setCreds(null)} />
    </>
  );
}

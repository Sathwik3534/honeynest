"use client";

import { Pause, Play, RotateCcw } from "lucide-react";
import Link from "next/link";
import { use, useEffect, useMemo, useState } from "react";
import { PageHeader } from "@/components/app-shell";
import { Untrusted } from "@/components/untrusted";
import { Button } from "@/components/ui/button";
import { Badge, Card, CardContent, ErrorNote, Skeleton } from "@/components/ui/primitives";
import { displayUntrusted } from "@/lib/format";
import { useApi } from "@/lib/hooks";
import type { SessionReplay } from "@/lib/types";
import { eventLabel } from "@/lib/utils";

/** Terminal-style replay of an SSH session. Every line is attacker text rendered as escaped text. */
export default function SessionPage({ params }: PageProps<"/sessions/[id]">) {
  const { id } = use(params);
  const { data, error } = useApi<SessionReplay>(`/sessions/${encodeURIComponent(id)}`);
  const steps = useMemo(() => (data?.events ?? []).filter((e) => e.event_type !== "conn.open"), [data]);
  const [shown, setShown] = useState<number | null>(null); // null = everything visible
  const [playing, setPlaying] = useState(false);
  const visible = shown ?? steps.length;

  useEffect(() => {
    if (!playing) return;
    const t = setTimeout(() => {
      const next = (shown ?? 0) + 1;
      if (next >= steps.length) {
        setPlaying(false);
        setShown(null);
      } else {
        setShown(next);
      }
    }, 500);
    return () => clearTimeout(t);
  }, [playing, shown, steps.length]);

  if (error) return <ErrorNote error={error} />;
  if (!data) return <Skeleton className="h-96" />;
  const duration = (new Date(data.ended_at).getTime() - new Date(data.started_at).getTime()) / 1000;

  return (
    <>
      <PageHeader
        title="Session replay"
        description={
          <span className="font-mono">
            {data.src_ip} · {new Date(data.started_at).toLocaleString()} · {duration.toFixed(1)}s
          </span>
        }
        actions={
          <>
            <Button
              size="sm"
              variant="outline"
              onClick={() => {
                if (playing) {
                  setPlaying(false);
                } else {
                  setShown(shown === null ? 0 : shown);
                  setPlaying(true);
                }
              }}
            >
              {playing ? <Pause /> : <Play />} {playing ? "Pause" : "Replay"}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                setPlaying(false);
                setShown(null);
              }}
            >
              <RotateCcw /> Show all
            </Button>
          </>
        }
      />
      <div className="mb-3 flex flex-wrap gap-2 text-xs">
        <Link
          href={`/events?src_ip=${encodeURIComponent(data.src_ip)}`}
          className="text-primary hover:underline"
        >
          All events from this IP
        </Link>
        {data.username ? (
          <span>
            Logged in as <Untrusted value={data.username} /> / <Untrusted value={data.password} />
          </span>
        ) : null}
      </div>
      <Card className="bg-black text-[13px] text-green-300">
        <CardContent className="max-h-[70dvh] space-y-0.5 overflow-y-auto p-4 font-mono" data-testid="replay">
          {steps.slice(0, visible).map((e) => (
            <div key={e.id} className="whitespace-pre-wrap break-all">
              {e.event_type === "ssh.command" ? (
                <>
                  <span className="text-green-500">{`${displayUntrusted(e.username ?? "root", 32)}@honeypot:~# `}</span>
                  <span className="text-white">{displayUntrusted(e.command, 4096)}</span>
                </>
              ) : (
                <span className="text-zinc-500">
                  # {eventLabel(e.event_type)}
                  {e.username ? ` user=${displayUntrusted(e.username, 64)}` : ""}
                  {e.password ? ` pass=${displayUntrusted(e.password, 64)}` : ""}
                  {"  "}
                  <Badge tone="muted" className="ml-1">
                    {new Date(e.ts).toLocaleTimeString()}
                  </Badge>
                </span>
              )}
            </div>
          ))}
          {playing ? <span className="animate-pulse">▌</span> : null}
        </CardContent>
      </Card>
    </>
  );
}

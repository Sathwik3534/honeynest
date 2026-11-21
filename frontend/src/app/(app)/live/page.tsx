"use client";

import { PageHeader } from "@/components/app-shell";
import { FeedRow } from "@/components/dashboard-widgets";
import { useNow } from "@/components/overview";
import { Button } from "@/components/ui/button";
import { Card, EmptyState } from "@/components/ui/primitives";
import { useLiveFeed } from "@/lib/hooks";

export default function LivePage() {
  const feed = useLiveFeed(500);
  const now = useNow(2000);
  return (
    <>
      <PageHeader
        title="Live feed"
        description={
          <span className="flex items-center gap-1.5">
            <span
              className={`size-2 rounded-full ${feed.connected ? "bg-success" : "bg-muted-foreground"}`}
            />
            {feed.connected ? "Streaming events as they happen" : "Connecting…"}
          </span>
        }
        actions={
          <>
            <Button variant="outline" size="sm" onClick={feed.togglePause}>
              {feed.paused ? "Resume" : "Pause"}
            </Button>
            <Button variant="ghost" size="sm" onClick={feed.clear}>
              Clear
            </Button>
          </>
        }
      />
      {feed.messages.length === 0 ? (
        <EmptyState title="Waiting for the first attack">
          Deploy a sensor or run <code className="font-mono">make simulate</code> to generate traffic.
        </EmptyState>
      ) : (
        <Card>
          <ul aria-live="off" data-testid="live-feed">
            {feed.messages.map((m, i) => (
              <FeedRow key={m.kind === "event" ? m.id : `${m.kind}-${i}`} msg={m} now={now} />
            ))}
          </ul>
        </Card>
      )}
    </>
  );
}

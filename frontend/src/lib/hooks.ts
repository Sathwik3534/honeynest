"use client";

import { useEffect, useRef, useState } from "react";
import useSWR, { type SWRConfiguration } from "swr";
import { fetcher } from "./api";
import type { FeedMessage, Me, Overview, Sensor } from "./types";

export function useApi<T>(path: string | null, config?: SWRConfiguration<T>) {
  return useSWR<T>(path, fetcher, { revalidateOnFocus: false, ...config });
}

export function useMe() {
  return useApi<Me>("/auth/me", { shouldRetryOnError: false });
}

export function useSensors() {
  return useApi<Sensor[]>("/sensors", { refreshInterval: 30_000 });
}

export function useOverview(hours: number, sensorId?: string) {
  const q = new URLSearchParams({ hours: String(hours) });
  if (sensorId) q.set("sensor_id", sensorId);
  return useApi<Overview>(`/stats/overview?${q.toString()}`, { refreshInterval: 30_000 });
}

/** Parse + shape-check one SSE payload. Anything unexpected is dropped, never rendered. */
export function parseFeedMessage(raw: string): FeedMessage | null {
  try {
    const msg: unknown = JSON.parse(raw);
    if (!msg || typeof msg !== "object" || !("kind" in msg)) return null;
    const kind = (msg as { kind: unknown }).kind;
    if (kind === "event" || kind === "alert" || kind === "sensor_status") return msg as FeedMessage;
    return null;
  } catch {
    return null;
  }
}

/**
 * Subscribe to the org's live feed (SSE). Keeps the newest `max` messages.
 * EventSource reconnects automatically; we also back off if the session expired.
 */
export function useLiveFeed(max = 200, enabled = true) {
  const [messages, setMessages] = useState<FeedMessage[]>([]);
  const [connected, setConnected] = useState(false);
  const paused = useRef(false);
  const [isPaused, setPaused] = useState(false);

  useEffect(() => {
    if (!enabled) return;
    const es = new EventSource("/api/v1/stream/events", { withCredentials: true });
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    es.addEventListener("event", (e) => {
      if (paused.current) return;
      const msg = parseFeedMessage((e as MessageEvent<string>).data);
      if (msg) setMessages((prev) => [msg, ...prev].slice(0, max));
    });
    return () => es.close();
  }, [max, enabled]);

  return {
    messages,
    connected,
    paused: isPaused,
    togglePause: () => {
      paused.current = !paused.current;
      setPaused(paused.current);
    },
    clear: () => setMessages([]),
  };
}

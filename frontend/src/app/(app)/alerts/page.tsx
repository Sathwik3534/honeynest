"use client";

import { PageHeader } from "@/components/app-shell";
import { EmptyState } from "@/components/ui/primitives";

export default function AlertsPage() {
  return (
    <>
      <PageHeader title="Alerts" description="Detections raised by the rule engine." />
      <EmptyState title="Detection engine not configured yet" />
    </>
  );
}

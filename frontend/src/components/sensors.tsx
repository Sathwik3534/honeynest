"use client";

import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogTitle } from "@/components/ui/dialog";
import { Badge, Label } from "@/components/ui/primitives";
import type { Sensor, SensorCredentials, SensorType } from "@/lib/types";

export const TYPE_LABEL: Record<SensorType, string> = { ssh: "SSH", http: "HTTP", ics: "ICS (S7 + Modbus)" };

export function StatusBadge({ status }: { status: Sensor["status"] }) {
  const tone = status === "online" ? "success" : status === "offline" ? "danger" : "muted";
  return <Badge tone={tone}>{status.replace("_", " ")}</Badge>;
}

function CopyBlock({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="space-y-1">
      <div className="flex items-center justify-between">
        <Label>{label}</Label>
        <Button
          size="sm"
          variant="ghost"
          onClick={() => {
            void navigator.clipboard.writeText(value).then(() => {
              setCopied(true);
              setTimeout(() => setCopied(false), 1500);
            });
          }}
        >
          {copied ? <Check /> : <Copy />} {copied ? "Copied" : "Copy"}
        </Button>
      </div>
      <pre className="max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-md border bg-muted p-2 font-mono text-xs">
        {value}
      </pre>
    </div>
  );
}

export function CredentialsDialog({
  creds,
  onClose,
}: {
  creds: SensorCredentials | null;
  onClose: () => void;
}) {
  return (
    <Dialog open={creds !== null} onOpenChange={(o) => !o && onClose()}>
      <DialogContent className="max-w-2xl">
        {creds ? (
          <>
            <DialogTitle>Deploy “{creds.sensor.name}”</DialogTitle>
            <DialogDescription>
              Copy the API key now. It is shown once and cannot be retrieved later (rotate it if lost).
            </DialogDescription>
            <CopyBlock
              label="Docker one-liner (hardened: read-only, no capabilities, non-root)"
              value={creds.docker_command}
            />
            <CopyBlock label="docker-compose snippet" value={creds.compose_snippet} />
            <CopyBlock label="API key" value={creds.api_key} />
            <p className="text-xs text-muted-foreground">
              Run sensors on a separate, disposable host and restrict its outbound traffic to the HoneyNest
              API. See docs/DEPLOY.md.
            </p>
          </>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}

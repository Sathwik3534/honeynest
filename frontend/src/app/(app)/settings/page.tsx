"use client";

import { useState } from "react";
import { canManage, PageHeader, useCurrentUser } from "@/components/app-shell";
import { Untrusted } from "@/components/untrusted";
import { Button } from "@/components/ui/button";
import {
  Badge,
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
  ErrorNote,
  Input,
  Select,
  Table,
  Td,
  Th,
  Tr,
} from "@/components/ui/primitives";
import { api } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import type { AlertSettings, AuditEntry, BillingStatus, Member, Page, Role } from "@/lib/types";
import { cn } from "@/lib/utils";

function Members() {
  const me = useCurrentUser();
  const { data: members, mutate } = useApi<Member[]>("/org/members");
  const [error, setError] = useState<unknown>(null);
  const [inviteUrl, setInviteUrl] = useState<string | null>(null);
  const isOwner = me.role === "owner" && !me.org.is_demo;

  async function invite(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    setError(null);
    try {
      const r = await api<{ accept_url: string }>("/org/invites", {
        json: { email: f.get("email"), role: f.get("role") },
      });
      setInviteUrl(r.accept_url);
      e.currentTarget.reset();
    } catch (err) {
      setError(err);
    }
  }

  async function setRole(userId: string, role: Role) {
    try {
      await api(`/org/members/${userId}`, { method: "PATCH", json: { role } });
      await mutate();
    } catch (err) {
      setError(err);
    }
  }

  async function remove(m: Member) {
    if (!confirm(`Remove ${m.email} from ${me.org.name}?`)) return;
    try {
      await api(`/org/members/${m.user_id}`, { method: "DELETE" });
      await mutate();
    } catch (err) {
      setError(err);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Members</CardTitle>
        <CardDescription>
          Owners manage members and billing; admins manage sensors and rules; viewers are read-only.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-4">
        <Table>
          <thead>
            <tr className="border-b">
              <Th>Email</Th>
              <Th>Role</Th>
              <Th>Joined</Th>
              {isOwner ? <Th /> : null}
            </tr>
          </thead>
          <tbody>
            {(members ?? []).map((m) => (
              <Tr key={m.user_id}>
                <Td>{m.email}</Td>
                <Td>
                  {isOwner && m.user_id !== me.id ? (
                    <Select
                      aria-label={`Role for ${m.email}`}
                      value={m.role}
                      onChange={(e) => void setRole(m.user_id, e.target.value as Role)}
                    >
                      <option value="viewer">viewer</option>
                      <option value="admin">admin</option>
                      <option value="owner">owner</option>
                    </Select>
                  ) : (
                    <Badge tone="primary">{m.role}</Badge>
                  )}
                </Td>
                <Td className="text-xs text-muted-foreground">
                  {new Date(m.joined_at).toLocaleDateString()}
                </Td>
                {isOwner ? (
                  <Td className="text-right">
                    {m.user_id !== me.id ? (
                      <Button size="sm" variant="ghost" onClick={() => void remove(m)}>
                        Remove
                      </Button>
                    ) : null}
                  </Td>
                ) : null}
              </Tr>
            ))}
          </tbody>
        </Table>
        {canManage(me) ? (
          <form className="flex flex-wrap items-end gap-2" onSubmit={invite}>
            <Input
              name="email"
              type="email"
              required
              placeholder="colleague@example.com"
              className="max-w-xs"
              aria-label="Invite email"
            />
            <Select name="role" defaultValue="viewer" aria-label="Invite role">
              <option value="viewer">viewer</option>
              <option value="admin">admin</option>
              {me.role === "owner" ? <option value="owner">owner</option> : null}
            </Select>
            <Button type="submit" variant="secondary">
              Send invite
            </Button>
          </form>
        ) : null}
        {inviteUrl ? (
          <p className="break-all rounded-md bg-muted p-2 font-mono text-xs">
            Invite link (also emailed): {inviteUrl}
          </p>
        ) : null}
        <ErrorNote error={error} />
      </CardContent>
    </Card>
  );
}

function Notifications() {
  const me = useCurrentUser();
  const manage = canManage(me);
  const { data, mutate } = useApi<AlertSettings>("/org/alert-settings");
  const [error, setError] = useState<unknown>(null);
  const [saved, setSaved] = useState<string | null>(null);
  if (!data) return null;

  async function save(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const f = new FormData(e.currentTarget);
    const body: AlertSettings = {
      email_enabled: f.get("email_enabled") === "on",
      emails: String(f.get("emails") ?? "")
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean),
      telegram_enabled: f.get("telegram_enabled") === "on",
      telegram_chat_id: String(f.get("telegram_chat_id") ?? "").trim() || null,
      min_severity: f.get("min_severity") as AlertSettings["min_severity"],
    };
    setError(null);
    setSaved(null);
    try {
      await api("/org/alert-settings", { method: "PUT", json: body });
      await mutate();
      setSaved("Saved.");
    } catch (err) {
      setError(err);
    }
  }

  async function test() {
    setError(null);
    try {
      const r = await api<{ email: boolean | null; telegram: boolean | null }>("/org/alert-settings/test", {
        method: "POST",
      });
      setSaved(`Test sent: email ${String(r.email ?? "off")}, telegram ${String(r.telegram ?? "off")}`);
    } catch (err) {
      setError(err);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Alert notifications</CardTitle>
        <CardDescription>
          Email and Telegram for alerts at or above a severity. At most 30 notifications per hour per
          organization.
        </CardDescription>
      </CardHeader>
      <CardContent>
        <form className="grid gap-3 sm:grid-cols-2" onSubmit={save}>
          <fieldset disabled={!manage} className="contents">
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" name="email_enabled" defaultChecked={data.email_enabled} /> Email
            </label>
            <Input
              name="emails"
              placeholder="soc@example.com, oncall@example.com"
              defaultValue={data.emails.join(", ")}
              aria-label="Alert emails"
            />
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" name="telegram_enabled" defaultChecked={data.telegram_enabled} />{" "}
              Telegram
            </label>
            <Input
              name="telegram_chat_id"
              placeholder="Chat id (e.g. -1001234567890) or @channel"
              defaultValue={data.telegram_chat_id ?? ""}
              aria-label="Telegram chat id"
            />
            <label className="text-sm" htmlFor="min_severity">
              Minimum severity
            </label>
            <Select id="min_severity" name="min_severity" defaultValue={data.min_severity}>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </Select>
            {manage ? (
              <div className="flex gap-2 sm:col-span-2">
                <Button type="submit">Save</Button>
                <Button type="button" variant="outline" onClick={() => void test()}>
                  Send test
                </Button>
              </div>
            ) : null}
          </fieldset>
        </form>
        <div className="mt-3 space-y-2">
          <ErrorNote error={error} />
          {saved ? <p className="text-xs text-muted-foreground">{saved}</p> : null}
        </div>
      </CardContent>
    </Card>
  );
}

function Billing() {
  const me = useCurrentUser();
  const { data } = useApi<BillingStatus>("/billing");
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  if (!data) return null;
  const isOwner = me.role === "owner" && !me.org.is_demo;

  async function go(path: "/billing/checkout" | "/billing/portal") {
    setBusy(true);
    setError(null);
    try {
      const { url } = await api<{ url: string }>(path, { method: "POST" });
      // Only ever redirect to Stripe-hosted pages returned by our API.
      const host = new URL(url).hostname;
      if (host !== "checkout.stripe.com" && host !== "billing.stripe.com")
        throw new Error("Unexpected redirect");
      window.location.assign(url);
    } catch (e) {
      setError(e);
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>Plan & billing</CardTitle>
        <CardDescription>
          {data.plan === "pro" ? "Pro" : "Free"} plan · {data.sensors_used} of {data.sensor_limit} sensors
          used. Payments run in Stripe test mode.
        </CardDescription>
      </CardHeader>
      <CardContent className="space-y-3">
        <div className="grid gap-3 sm:grid-cols-2">
          {data.plans.map((p) => (
            <div
              key={p.id}
              className={cn("rounded-md border p-3 text-sm", p.id === data.plan && "border-primary")}
            >
              <div className="flex items-center justify-between font-medium">
                {p.name}
                <span>{p.price_usd_month ? "$" + String(p.price_usd_month) + "/mo" : "Free"}</span>
              </div>
              <p className="text-xs text-muted-foreground">
                Up to {p.max_sensors} sensors · {p.retention_days}-day retention
              </p>
            </div>
          ))}
        </div>
        {isOwner && data.stripe_enabled ? (
          <div className="flex gap-2">
            {data.plan !== "pro" ? (
              <Button disabled={busy} onClick={() => void go("/billing/checkout")}>
                Upgrade to Pro
              </Button>
            ) : null}
            {data.has_customer ? (
              <Button variant="outline" disabled={busy} onClick={() => void go("/billing/portal")}>
                Manage billing
              </Button>
            ) : null}
          </div>
        ) : !data.stripe_enabled ? (
          <p className="text-xs text-muted-foreground">Billing isn&apos;t configured on this deployment.</p>
        ) : null}
        <ErrorNote error={error} />
      </CardContent>
    </Card>
  );
}

function AuditLog() {
  const me = useCurrentUser();
  const { data } = useApi<Page<AuditEntry>>(
    canManage(me) || me.role !== "viewer" ? "/org/audit?limit=100" : null,
  );
  if (me.role === "viewer") return null;
  return (
    <Card>
      <CardHeader>
        <CardTitle>Audit log</CardTitle>
        <CardDescription>Administrative actions in this organization.</CardDescription>
      </CardHeader>
      <CardContent className="p-0">
        <Table>
          <thead>
            <tr className="border-b">
              <Th>When</Th>
              <Th>Who</Th>
              <Th>Action</Th>
              <Th>Details</Th>
              <Th>IP</Th>
            </tr>
          </thead>
          <tbody>
            {(data?.items ?? []).map((a) => (
              <Tr key={a.id}>
                <Td className="whitespace-nowrap text-xs text-muted-foreground">
                  {new Date(a.created_at).toLocaleString()}
                </Td>
                <Td className="text-xs">{a.actor_email ?? "system"}</Td>
                <Td>
                  <Badge>{a.action}</Badge>
                </Td>
                <Td className="max-w-[1px] text-xs">
                  <div className="truncate">
                    <Untrusted value={JSON.stringify(a.details)} max={200} />
                  </div>
                </Td>
                <Td className="font-mono text-xs">{a.ip ?? ""}</Td>
              </Tr>
            ))}
          </tbody>
        </Table>
      </CardContent>
    </Card>
  );
}

export default function SettingsPage() {
  return (
    <>
      <PageHeader title="Settings" description="Organization, members and audit trail." />
      <div className="space-y-4">
        <Members />
        <Notifications />
        <Billing />
        <AuditLog />
      </div>
    </>
  );
}

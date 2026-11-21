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
import type { AuditEntry, Member, Page, Role } from "@/lib/types";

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
        <AuditLog />
      </div>
    </>
  );
}

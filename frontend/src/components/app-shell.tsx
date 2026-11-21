"use client";

import {
  Activity,
  Bell,
  Bug,
  Crosshair,
  LayoutDashboard,
  LogOut,
  Radar,
  Search,
  Settings,
  Shield,
} from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { createContext, useContext, useEffect } from "react";
import { mutate } from "swr";
import { Button } from "@/components/ui/button";
import { Badge, Select, Skeleton } from "@/components/ui/primitives";
import { api, ApiError } from "@/lib/api";
import { useMe } from "@/lib/hooks";
import type { Me } from "@/lib/types";
import { cn } from "@/lib/utils";

const NAV = [
  { href: "/dashboard", label: "Overview", icon: LayoutDashboard },
  { href: "/live", label: "Live feed", icon: Activity },
  { href: "/events", label: "Events", icon: Search },
  { href: "/attackers", label: "Attackers", icon: Crosshair },
  { href: "/sensors", label: "Sensors", icon: Radar },
  { href: "/alerts", label: "Alerts", icon: Bell },
  { href: "/settings", label: "Settings", icon: Settings },
];

const MeContext = createContext<Me | null>(null);

export function useCurrentUser(): Me {
  const me = useContext(MeContext);
  if (!me) throw new Error("useCurrentUser outside AppShell");
  return me;
}

export function canManage(me: Me): boolean {
  return (me.role === "owner" || me.role === "admin") && !me.org.is_demo;
}

export function Logo({ className }: { className?: string }) {
  return (
    <span className={cn("flex items-center gap-2 font-semibold tracking-tight", className)}>
      <span className="grid size-7 place-items-center rounded-md bg-primary text-primary-foreground">
        <Bug className="size-4" />
      </span>
      HoneyNest
    </span>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const { data: me, error } = useMe();
  const router = useRouter();
  const pathname = usePathname();

  useEffect(() => {
    if (error instanceof ApiError && error.status === 401) {
      router.replace(`/login?next=${encodeURIComponent(pathname)}`);
    }
  }, [error, router, pathname]);

  async function logout() {
    await api("/auth/logout", { method: "POST" }).catch(() => undefined);
    await mutate(() => true, undefined, { revalidate: false });
    router.replace("/login");
  }

  async function switchOrg(orgId: string) {
    await api("/auth/switch-org", { json: { org_id: orgId } });
    await mutate(() => true);
    router.refresh();
  }

  if (!me) {
    return (
      <div className="flex min-h-dvh">
        <aside className="hidden w-56 border-r p-4 md:block">
          <Logo />
        </aside>
        <main className="flex-1 space-y-4 p-6">
          <Skeleton className="h-8 w-48" />
          <Skeleton className="h-40 w-full" />
        </main>
      </div>
    );
  }

  return (
    <MeContext.Provider value={me}>
      <div className="flex min-h-dvh">
        <aside className="sticky top-0 hidden h-dvh w-56 shrink-0 flex-col border-r bg-card/40 p-3 md:flex">
          <Link href="/dashboard" className="px-2 py-2">
            <Logo />
          </Link>
          <nav className="mt-4 flex flex-col gap-0.5" aria-label="Main">
            {NAV.map(({ href, label, icon: Icon }) => {
              const active = pathname === href || pathname.startsWith(`${href}/`);
              return (
                <Link
                  key={href}
                  href={href}
                  className={cn(
                    "flex items-center gap-2 rounded-md px-2 py-1.5 text-sm text-muted-foreground hover:bg-muted hover:text-foreground",
                    active && "bg-muted font-medium text-foreground",
                  )}
                >
                  <Icon className="size-4" />
                  {label}
                </Link>
              );
            })}
          </nav>
          <div className="mt-auto space-y-2 border-t pt-3 text-xs">
            {me.orgs.length > 1 ? (
              <Select
                aria-label="Organization"
                className="w-full"
                value={me.org.id}
                onChange={(e) => void switchOrg(e.target.value)}
              >
                {me.orgs.map((m) => (
                  <option key={m.org.id} value={m.org.id}>
                    {m.org.name}
                  </option>
                ))}
              </Select>
            ) : (
              <p className="truncate px-1 font-medium">{me.org.name}</p>
            )}
            <div className="flex items-center justify-between gap-2 px-1">
              <span className="truncate text-muted-foreground" title={me.email}>
                {me.email}
              </span>
              <Badge tone="primary">{me.role}</Badge>
            </div>
            <Button variant="ghost" size="sm" className="w-full justify-start" onClick={() => void logout()}>
              <LogOut /> Sign out
            </Button>
          </div>
        </aside>
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="flex items-center gap-3 border-b px-4 py-2 md:hidden">
            <Logo />
            <nav className="ml-auto flex gap-1 overflow-x-auto" aria-label="Main mobile">
              {NAV.map(({ href, icon: Icon, label }) => (
                <Link key={href} href={href} aria-label={label} className="rounded p-1.5 hover:bg-muted">
                  <Icon className="size-4" />
                </Link>
              ))}
            </nav>
          </header>
          {me.org.is_demo ? (
            <div className="flex items-center gap-2 border-b bg-primary/10 px-4 py-1.5 text-xs">
              <Shield className="size-3.5" /> Read-only demo organization with sample data.
            </div>
          ) : !me.email_verified ? (
            <div className="border-b bg-warning/10 px-4 py-1.5 text-xs">
              Check your inbox to verify {me.email}. Verification is required to accept invites.
            </div>
          ) : null}
          <main className="min-w-0 flex-1 p-4 md:p-6">{children}</main>
        </div>
      </div>
    </MeContext.Provider>
  );
}

export function PageHeader({
  title,
  description,
  actions,
}: {
  title: string;
  description?: React.ReactNode;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {description ? <p className="text-sm text-muted-foreground">{description}</p> : null}
      </div>
      {actions ? <div className="flex items-center gap-2">{actions}</div> : null}
    </div>
  );
}

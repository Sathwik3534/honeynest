"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useState } from "react";
import { mutate } from "swr";
import { Logo } from "@/components/app-shell";
import { Button } from "@/components/ui/button";
import { Card, CardContent, ErrorNote, Input, Label } from "@/components/ui/primitives";
import { api } from "@/lib/api";

/** Only allow same-site relative redirects after login (no open redirect via ?next=). */
export function safeNext(next: string | null): string {
  if (!next || !next.startsWith("/") || next.startsWith("//") || next.startsWith("/\\")) return "/dashboard";
  return next;
}

export function AuthCard({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="flex min-h-dvh items-center justify-center p-4">
      <div className="w-full max-w-sm space-y-6">
        <Link href="/" className="flex justify-center">
          <Logo className="text-lg" />
        </Link>
        <Card>
          <CardContent className="space-y-4 p-6">
            <h1 className="text-lg font-semibold">{title}</h1>
            {children}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}

export function AuthForm({ mode }: { mode: "login" | "signup" }) {
  const router = useRouter();
  const params = useSearchParams();
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function onSubmit(e: React.FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    setBusy(true);
    setError(null);
    try {
      const body =
        mode === "login"
          ? { email: form.get("email"), password: form.get("password") }
          : { email: form.get("email"), password: form.get("password"), org_name: form.get("org_name") };
      await api(`/auth/${mode}`, { json: body });
      await mutate("/auth/me");
      router.replace(safeNext(params.get("next")));
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthCard title={mode === "login" ? "Sign in" : "Create your account"}>
      <form className="space-y-3" onSubmit={onSubmit}>
        {mode === "signup" ? (
          <div className="space-y-1">
            <Label htmlFor="org_name">Organization</Label>
            <Input
              id="org_name"
              name="org_name"
              required
              maxLength={64}
              pattern="[A-Za-z0-9][A-Za-z0-9 ._\-]{0,63}"
              placeholder="Acme Security"
            />
          </div>
        ) : null}
        <div className="space-y-1">
          <Label htmlFor="email">Email</Label>
          <Input id="email" name="email" type="email" autoComplete="email" required />
        </div>
        <div className="space-y-1">
          <Label htmlFor="password">Password</Label>
          <Input
            id="password"
            name="password"
            type="password"
            autoComplete={mode === "login" ? "current-password" : "new-password"}
            minLength={mode === "signup" ? 12 : 1}
            maxLength={128}
            required
          />
          {mode === "signup" ? (
            <p className="text-xs text-muted-foreground">At least 12 characters.</p>
          ) : null}
        </div>
        <ErrorNote error={error} />
        <Button type="submit" className="w-full" disabled={busy}>
          {busy ? "Please wait…" : mode === "login" ? "Sign in" : "Create account"}
        </Button>
      </form>
      <p className="text-center text-sm text-muted-foreground">
        {mode === "login" ? (
          <>
            No account?{" "}
            <Link className="text-primary hover:underline" href="/signup">
              Sign up
            </Link>
          </>
        ) : (
          <>
            Have an account?{" "}
            <Link className="text-primary hover:underline" href="/login">
              Sign in
            </Link>
          </>
        )}
      </p>
    </AuthCard>
  );
}

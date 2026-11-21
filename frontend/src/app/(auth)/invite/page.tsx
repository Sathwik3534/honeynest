"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useState } from "react";
import { Button } from "@/components/ui/button";
import { ErrorNote } from "@/components/ui/primitives";
import { api } from "@/lib/api";
import type { Org } from "@/lib/types";
import { AuthCard } from "../auth-form";

function Accept() {
  const token = useSearchParams().get("token") ?? "";
  const router = useRouter();
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  async function accept() {
    setBusy(true);
    try {
      const org = await api<Org>("/invites/accept", { json: { token } });
      await api("/auth/switch-org", { json: { org_id: org.id } });
      router.replace("/dashboard");
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthCard title="Join organization">
      <p className="text-sm text-muted-foreground">
        Sign in with the invited (verified) email address, then accept the invitation.
      </p>
      <ErrorNote error={error} />
      <Button className="w-full" disabled={busy || !token} onClick={() => void accept()}>
        Accept invitation
      </Button>
      <Link
        href={`/login?next=${encodeURIComponent(`/invite?token=${token}`)}`}
        className="block text-center text-sm text-primary hover:underline"
      >
        Sign in first
      </Link>
    </AuthCard>
  );
}

export default function InvitePage() {
  return (
    <Suspense>
      <Accept />
    </Suspense>
  );
}

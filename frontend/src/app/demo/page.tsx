"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { mutate } from "swr";
import { AuthCard } from "@/app/(auth)/auth-form";
import { api, ApiError } from "@/lib/api";

/** Starts a read-only viewer session in the seeded demo organization. */
export default function DemoPage() {
  const router = useRouter();
  const [error, setError] = useState<string | null>(null);
  const started = useRef(false);

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    api("/auth/demo", { method: "POST" })
      .then(async () => {
        await mutate("/auth/me");
        router.replace("/dashboard");
      })
      .catch((e: unknown) =>
        setError(
          e instanceof ApiError && e.status === 404
            ? "The public demo isn't enabled on this deployment."
            : "Couldn't start the demo. Please try again.",
        ),
      );
  }, [router]);

  return (
    <AuthCard title="Live demo">
      <p className="text-sm text-muted-foreground" role="status">
        {error ?? "Opening the read-only demo dashboard…"}
      </p>
      {error ? (
        <Link href="/signup" className="text-sm text-primary hover:underline">
          Create a free account instead
        </Link>
      ) : null}
    </AuthCard>
  );
}

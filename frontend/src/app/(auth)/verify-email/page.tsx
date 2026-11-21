"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import { AuthCard } from "../auth-form";

function Verify() {
  const token = useSearchParams().get("token");
  const [state, setState] = useState<"working" | "ok" | "error">(token ? "working" : "error");
  const ran = useRef(false);
  useEffect(() => {
    if (ran.current || !token) return;
    ran.current = true;
    api("/auth/verify-email", { json: { token } })
      .then(() => setState("ok"))
      .catch(() => setState("error"));
  }, [token]);
  return (
    <AuthCard title="Email verification">
      <p className="text-sm" role="status">
        {state === "working" && "Verifying…"}
        {state === "ok" && "Your email address is verified."}
        {state === "error" && "This verification link is invalid or was already used."}
      </p>
      <Link href="/dashboard" className="text-sm text-primary hover:underline">
        Continue to dashboard
      </Link>
    </AuthCard>
  );
}

export default function VerifyEmailPage() {
  return (
    <Suspense>
      <Verify />
    </Suspense>
  );
}

import type { Metadata } from "next";
import { PageHeader } from "@/components/app-shell";
import { Overview } from "@/components/overview";

export const metadata: Metadata = { title: "Overview" };

export default function DashboardPage() {
  return (
    <>
      <PageHeader title="Overview" description="Attacks against all of your sensors." />
      <Overview />
    </>
  );
}

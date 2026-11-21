import { Activity, Factory, Radar, ShieldCheck, Terminal } from "lucide-react";
import Link from "next/link";
import { Logo } from "@/components/app-shell";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/primitives";

const FEATURES = [
  {
    icon: Terminal,
    title: "SSH, HTTP & ICS sensors",
    body: "Fake shells, admin panels, Siemens S7 and Modbus PLCs. Deploy each with one docker command.",
  },
  {
    icon: Activity,
    title: "Live attack feed",
    body: "Every login, command and payload streamed to your dashboard within a second.",
  },
  {
    icon: Radar,
    title: "Enrichment & detection",
    body: "GeoIP/ASN enrichment and a rule engine that flags brute force, exploits and PLC tampering.",
  },
  {
    icon: ShieldCheck,
    title: "Built like a security product",
    body: "Tenant isolation, sandboxed sensors, signed ingestion, strict CSP. Threat model included.",
  },
];

export default function Landing() {
  return (
    <div className="min-h-dvh">
      <header className="mx-auto flex max-w-5xl items-center justify-between p-4">
        <Logo />
        <nav className="flex gap-2">
          <Button asChild variant="ghost" size="sm">
            <Link href="/demo">Live demo</Link>
          </Button>
          <Button asChild variant="outline" size="sm">
            <Link href="/login">Sign in</Link>
          </Button>
          <Button asChild size="sm">
            <Link href="/signup">Get started</Link>
          </Button>
        </nav>
      </header>
      <main className="mx-auto max-w-5xl px-4 py-16">
        <h1 className="max-w-2xl text-4xl font-semibold tracking-tight md:text-5xl">
          Honeypots as a service. <span className="text-primary">See who&apos;s knocking.</span>
        </h1>
        <p className="mt-4 max-w-xl text-muted-foreground">
          Spin up decoy SSH servers, web apps and industrial controllers in seconds. HoneyNest collects every
          attempt, enriches it, and alerts you when something looks like more than background noise.
        </p>
        <div className="mt-8 flex gap-3">
          <Button asChild size="lg">
            <Link href="/signup">Create a free account</Link>
          </Button>
          <Button asChild size="lg" variant="outline">
            <Link href="/demo">Explore the demo</Link>
          </Button>
        </div>
        <pre className="mt-10 overflow-x-auto rounded-lg border bg-card p-4 text-xs">
          <code>
            {
              "docker run -d --read-only --cap-drop ALL --user 10001:10001 -p 22:2222 \\\n  -e HN_SENSOR_KEY=hnk_… honeynest/sensor ssh"
            }
          </code>
        </pre>
        <div className="mt-12 grid gap-4 sm:grid-cols-2">
          {FEATURES.map(({ icon: Icon, title, body }) => (
            <Card key={title}>
              <CardContent className="flex gap-3 p-5">
                <Icon className="mt-0.5 size-5 shrink-0 text-primary" />
                <div>
                  <p className="font-medium">{title}</p>
                  <p className="text-sm text-muted-foreground">{body}</p>
                </div>
              </CardContent>
            </Card>
          ))}
        </div>
        <p className="mt-12 flex items-center gap-2 text-xs text-muted-foreground">
          <Factory className="size-3.5" /> Only deploy sensors on infrastructure you own. Sensors never
          execute attacker input.
        </p>
      </main>
    </div>
  );
}

import type { Metadata } from "next";
import { Geist, Geist_Mono } from "next/font/google";
import { connection } from "next/server";
import "./globals.css";

const geistSans = Geist({ variable: "--font-geist-sans", subsets: ["latin"] });
const geistMono = Geist_Mono({ variable: "--font-geist-mono", subsets: ["latin"] });

export const metadata: Metadata = {
  title: { default: "HoneyNest", template: "%s · HoneyNest" },
  description: "Honeypot-as-a-Service: deploy sensors in one command, watch attacks live.",
  referrer: "strict-origin-when-cross-origin",
};

export default async function RootLayout({ children }: LayoutProps<"/">) {
  // Render per request so proxy.ts can attach a fresh CSP nonce to Next's inline scripts.
  await connection();
  return (
    <html lang="en">
      <body className={`${geistSans.variable} ${geistMono.variable} min-h-dvh antialiased`}>{children}</body>
    </html>
  );
}

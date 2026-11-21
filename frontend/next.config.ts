import type { NextConfig } from "next";

// Where the Next.js server reaches the FastAPI backend. Serialized at build time (standalone
// output), so it is passed as a Docker build arg.
const API_INTERNAL_URL = process.env.API_INTERNAL_URL ?? "http://127.0.0.1:8000";

const nextConfig: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  reactStrictMode: true,
  // Same-origin API: the browser only ever talks to this app, so auth cookies are first-party
  // and SameSite=Strict, and the API's CORS allow-list can stay tight (docs/DECISIONS.md D-005).
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${API_INTERNAL_URL}/api/:path*` }];
  },
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
};

export default nextConfig;

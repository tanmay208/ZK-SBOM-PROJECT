import type { NextConfig } from "next";

const isDev = process.env.NODE_ENV !== "production";

// Conservative baseline CSP compatible with Next.js App Router hydration and next-themes.
// Note: Production edge/TLS terminator remains authoritative for HSTS; HSTS is intentionally
// omitted here so HTTP-only local dev/internal hops never pin TLS prematurely.
// `unsafe-eval` is excluded from production builds (included only for dev HMR).
const cspDirectives = [
  "default-src 'self'",
  isDev
    ? "script-src 'self' 'unsafe-inline' 'unsafe-eval'"
    : "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  `connect-src 'self'${isDev ? " http://localhost:8000 http://127.0.0.1:8000" : ""}${
    process.env.NEXT_PUBLIC_API_URL ? ` ${(() => { try { return new URL(process.env.NEXT_PUBLIC_API_URL).origin; } catch { return ""; } })()}` : ""
  }`,
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
];

const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "no-referrer" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
  { key: "Content-Security-Policy", value: cspDirectives.join("; ") },
];

const nextConfig: NextConfig = {
  allowedDevOrigins: ["127.0.0.1"],
  async headers() {
    return [
      {
        source: "/:path*",
        headers: securityHeaders,
      },
    ];
  },
};

export default nextConfig;

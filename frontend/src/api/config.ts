export function resolveApiBaseUrl(
  rawUrl: string | undefined = process.env.NEXT_PUBLIC_API_URL,
  nodeEnv: string | undefined = process.env.NODE_ENV
): string {
  const trimmed = (rawUrl || "").trim().replace(/\/+$/, "");
  const isProd = nodeEnv === "production";

  if (!trimmed) {
    if (isProd) {
      throw new Error(
        "NEXT_PUBLIC_API_URL must be explicitly configured for production builds."
      );
    }
    return "http://localhost:8000";
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error("NEXT_PUBLIC_API_URL must be a valid absolute URL.");
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("NEXT_PUBLIC_API_URL must use https:// or http://.");
  }

  if (isProd && parsed.protocol !== "https:") {
    throw new Error("NEXT_PUBLIC_API_URL must use https:// in production builds.");
  }

  return trimmed;
}

export const API_CONFIG = {
  // Never silently fall back to localhost in production builds.
  BASE_URL: resolveApiBaseUrl(),
  TIMEOUT_MS: 30000,
};

import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import assert from "node:assert";
import { resolveApiBaseUrl } from "@/api/config";
import { apiClient } from "@/api/client";
import { ApiError } from "@/api/errors";
import { adminService } from "@/api/services/adminService";
import { verificationService } from "@/api/services/verificationService";
import { authTransport } from "@/api/authTransport";

test("MFAP-02-005: resolveApiBaseUrl enforces HTTPS and explicit URL in production", () => {
  const hadApiUrl = Object.prototype.hasOwnProperty.call(process.env, "NEXT_PUBLIC_API_URL");
  const originalApiUrl = process.env.NEXT_PUBLIC_API_URL;
  delete process.env.NEXT_PUBLIC_API_URL;
  try {
    assert.strictEqual(resolveApiBaseUrl(undefined, "development"), "http://localhost:8000");
    assert.strictEqual(resolveApiBaseUrl("http://localhost:8000/", "development"), "http://localhost:8000");
    assert.strictEqual(resolveApiBaseUrl("https://api.example.invalid/", "production"), "https://api.example.invalid");

    assert.throws(() => resolveApiBaseUrl(undefined, "production"), /must be explicitly configured/);
    assert.throws(() => resolveApiBaseUrl("   ", "production"), /must be explicitly configured/);
    assert.throws(() => resolveApiBaseUrl("http://api.example.invalid", "production"), /must use https:\/\//);
    assert.throws(() => resolveApiBaseUrl("not-a-url", "production"), /valid absolute URL/);
    assert.throws(() => resolveApiBaseUrl("ftp://api.example.invalid", "production"), /https:\/\/ or http:\/\//);
  } finally {
    if (hadApiUrl) {
      process.env.NEXT_PUBLIC_API_URL = originalApiUrl;
    } else {
      delete process.env.NEXT_PUBLIC_API_URL;
    }
  }
  assert.strictEqual(
    Object.prototype.hasOwnProperty.call(process.env, "NEXT_PUBLIC_API_URL"),
    hadApiUrl
  );
  assert.strictEqual(process.env.NEXT_PUBLIC_API_URL, originalApiUrl);
});

test("MFAP-02-004: apiClient enforces AbortController timeout and caller cancellation", async () => {
  const originalFetch = globalThis.fetch;
  try {
    globalThis.fetch = ((_url: unknown, init?: RequestInit) =>
      new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          reject(new DOMException("Aborted", "AbortError"));
        });
      })) as typeof fetch;

    await assert.rejects(
      () => apiClient("/api/v1/health", { timeoutMs: 25, skipAuth: true }),
      (err: unknown) => err instanceof ApiError && err.code === "TIMEOUT" && err.status === 0
    );

    const caller = new AbortController();
    const pending = apiClient("/api/v1/health", { timeoutMs: 5000, signal: caller.signal, skipAuth: true });
    caller.abort();
    await assert.rejects(
      () => pending,
      (err: unknown) => err instanceof ApiError && err.code === "ABORTED"
    );

    await assert.rejects(
      () => apiClient("/api/v1/health", { signal: caller.signal, skipAuth: true }),
      (err: unknown) => err instanceof ApiError && err.code === "ABORTED"
    );
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test("MFAP-02-006: adminService URL-encodes userId path segments", async () => {
  const originalFetch = globalThis.fetch;
  const capturedUrls: string[] = [];
  authTransport.setToken("tok-synthetic");
  try {
    globalThis.fetch = (async (url: unknown) => {
      capturedUrls.push(String(url));
      return new Response(JSON.stringify({}), { status: 200, headers: { "Content-Type": "application/json" } });
    }) as typeof fetch;

    const evilId = "a/b?c=1#d";
    const encoded = encodeURIComponent(evilId);
    await adminService.getUser(evilId);
    await adminService.updateUserRole(evilId, { role: "buyer" });
    await adminService.updateUserStatus(evilId, { is_active: false });
    await adminService.deleteUser(evilId);

    assert.strictEqual(capturedUrls.length, 4);
    for (const u of capturedUrls) {
      assert.ok(u.includes(`/api/v1/admin/users/${encoded}`), `Expected encoded ID in ${u}`);
      assert.ok(!u.includes("/a/b?c=1#d"), `Raw reserved characters leaked into ${u}`);
    }
  } finally {
    authTransport.clearToken();
    globalThis.fetch = originalFetch;
  }
});

test("MFAP-02-002: verificationService.lookupShare uses POST body, never URL path token", async () => {
  const originalFetch = globalThis.fetch;
  let seenUrl = "";
  let seenMethod = "";
  let seenBody = "";
  const syntheticToken = "vref_" + "a".repeat(40);
  authTransport.setToken("tok-synthetic");
  try {
    globalThis.fetch = (async (url: unknown, init?: RequestInit) => {
      seenUrl = String(url);
      seenMethod = init?.method || "GET";
      seenBody = String(init?.body || "");
      return new Response(JSON.stringify({ share_token: syntheticToken }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }) as typeof fetch;

    await verificationService.lookupShare(syntheticToken);
    assert.strictEqual(seenMethod, "POST");
    assert.ok(seenUrl.endsWith("/api/v1/verification/shares/lookup"));
    assert.ok(!seenUrl.includes(syntheticToken), "Token must not appear in request URL");
    assert.deepStrictEqual(JSON.parse(seenBody), { share_token: syntheticToken });
  } finally {
    authTransport.clearToken();
    globalThis.fetch = originalFetch;
  }
});

test("MFAP-02-001/002/015: Static invariants on next.config.ts, verify page, and share UI", () => {
  const nextCfg = fs.readFileSync(path.resolve("next.config.ts"), "utf8");
  assert.ok(nextCfg.includes("X-Content-Type-Options"));
  assert.ok(nextCfg.includes("X-Frame-Options"));
  assert.ok(nextCfg.includes("Referrer-Policy"));
  assert.ok(nextCfg.includes("Content-Security-Policy"));
  assert.ok(nextCfg.includes("frame-ancestors 'none'"));
  assert.ok(!nextCfg.includes("Strict-Transport-Security"), "HSTS must not be emitted on HTTP-only dev hops");

  const verifySrc = fs.readFileSync(path.resolve("src/app/verify/page.tsx"), "utf8");
  assert.ok(verifySrc.includes("router.replace("));
  assert.ok(verifySrc.includes("verificationService.lookupShare("));
  assert.ok(!verifySrc.includes("verificationService.getShare("));

  const proofDetailSrc = fs.readFileSync(path.resolve("src/app/proofs/[id]/page.tsx"), "utf8");
  assert.ok(proofDetailSrc.includes("DEFAULT_SHARE_TTL_HOURS = 72"));
  assert.ok(proofDetailSrc.includes("recipient_user_id"));
  assert.ok(!proofDetailSrc.includes("expires_in_hours: 720"));
});

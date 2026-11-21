import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError } from "./api";

function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

afterEach(() => vi.unstubAllGlobals());

describe("api client", () => {
  it("refreshes once on 401 and retries (including /auth/me)", async () => {
    const calls: string[] = [];
    const responses = [json(401, { detail: "expired" }), json(200, {}), json(200, { email: "a@b.c" })];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (url: string) => {
        calls.push(url);
        return responses.shift()!;
      }),
    );
    const me = await api<{ email: string }>("/auth/me");
    expect(me.email).toBe("a@b.c");
    expect(calls).toEqual(["/api/v1/auth/me", "/api/v1/auth/refresh", "/api/v1/auth/me"]);
  });

  it("does not try to refresh on bad login credentials", async () => {
    const f = vi.fn(async () => json(401, { detail: "Invalid email or password" }));
    vi.stubGlobal("fetch", f);
    await expect(api("/auth/login", { json: {} })).rejects.toBeInstanceOf(ApiError);
    expect(f).toHaveBeenCalledTimes(1);
  });

  it("sends the CSRF header on unsafe methods only", async () => {
    vi.stubGlobal("document", { cookie: "hn_csrf=tok123; other=1" });
    const f = vi.fn<(url: string, init: RequestInit) => Promise<Response>>(async () => json(200, {}));
    vi.stubGlobal("fetch", f);
    await api("/sensors");
    await api("/sensors", { json: { name: "x" } });
    const getHeaders = new Headers(f.mock.calls[0]![1].headers);
    const postHeaders = new Headers(f.mock.calls[1]![1].headers);
    expect(getHeaders.get("x-csrf-token")).toBeNull();
    expect(postHeaders.get("x-csrf-token")).toBe("tok123");
    expect(f.mock.calls[1]![1].credentials).toBe("same-origin");
  });

  it("surfaces validation messages", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => json(422, { detail: [{ loc: ["body", "name"], msg: "too short" }] })),
    );
    await expect(api("/sensors", { json: {} })).rejects.toThrow("name: too short");
  });
});

import { describe, expect, it } from "vitest";
import { buildCsp } from "@/proxy";
import { safeNext } from "@/app/(auth)/auth-form";
import { parseFeedMessage } from "./hooks";
import { qs } from "./api";
import { flag } from "./utils";

describe("safeNext (open-redirect guard)", () => {
  it("allows same-site paths", () => {
    expect(safeNext("/events?q=1")).toBe("/events?q=1");
  });
  it("rejects absolute, protocol-relative and backslash URLs", () => {
    for (const bad of [
      "https://evil.example",
      "//evil.example",
      "/\\evil.example",
      "javascript:alert(1)",
      null,
    ]) {
      expect(safeNext(bad)).toBe("/dashboard");
    }
  });
});

describe("buildCsp", () => {
  it("locks scripts to the nonce in production", () => {
    const csp = buildCsp("abc", false);
    expect(csp).toContain("script-src 'self' 'nonce-abc' 'strict-dynamic'");
    expect(csp).not.toContain("unsafe-eval");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).toContain("object-src 'none'");
    expect(csp).toContain("connect-src 'self'");
  });
});

describe("parseFeedMessage", () => {
  it("accepts known kinds only", () => {
    expect(parseFeedMessage('{"kind":"event","id":1}')).not.toBeNull();
    expect(parseFeedMessage('{"kind":"__proto__"}')).toBeNull();
    expect(parseFeedMessage("not json")).toBeNull();
    expect(parseFeedMessage("null")).toBeNull();
  });
});

describe("helpers", () => {
  it("qs drops empty values and encodes", () => {
    expect(qs({ a: "x y", b: "", c: null, d: 3 })).toBe("?a=x+y&d=3");
  });
  it("flag only accepts two letters", () => {
    expect(flag("de")).toHaveLength(4);
    expect(flag("<b>")).toBe("");
  });
});

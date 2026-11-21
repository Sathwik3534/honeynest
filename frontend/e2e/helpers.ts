import { createHmac, randomBytes } from "node:crypto";
import { expect, type APIRequestContext, type Page } from "@playwright/test";

export function uniqueEmail(tag: string): string {
  return `e2e-${tag}-${randomBytes(4).toString("hex")}@example.com`;
}

export const PASSWORD = "playwright-password-123";

export async function signup(page: Page, tag: string, org = "Playwright Org"): Promise<string> {
  const email = uniqueEmail(tag);
  await page.goto("/signup");
  await page.getByLabel("Organization").fill(org);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Create account" }).click();
  await expect(page).toHaveURL(/\/dashboard/);
  return email;
}

/** Same signing scheme as the real sensor (sensors/honeynest_sensor/reporter.py). */
export async function ingest(request: APIRequestContext, apiKey: string, events: object[]): Promise<number> {
  const m = /^hnk_([a-f0-9]{24})_([a-f0-9]{64})$/.exec(apiKey);
  if (!m) throw new Error("bad api key");
  const [, keyId, secret] = m as unknown as [string, string, string];
  const body = JSON.stringify({ sensor_version: "e2e", events });
  const ts = String(Math.floor(Date.now() / 1000));
  const nonce = randomBytes(16).toString("hex");
  const sig = createHmac("sha256", secret).update(`${ts}.${nonce}.${body}`).digest("hex");
  const res = await request.post("/api/v1/ingest/events", {
    data: body,
    headers: {
      "content-type": "application/json",
      "x-hn-key-id": keyId,
      "x-hn-timestamp": ts,
      "x-hn-nonce": nonce,
      "x-hn-signature": sig,
    },
  });
  return res.status();
}

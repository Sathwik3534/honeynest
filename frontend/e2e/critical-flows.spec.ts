import { expect, test } from "@playwright/test";
import { ingest, PASSWORD, signup } from "./helpers";

test("protected pages redirect to login", async ({ page }) => {
  await page.goto("/dashboard");
  await expect(page).toHaveURL(/\/login\?next=%2Fdashboard/);
});

test("signup, create a sensor, see the deploy one-liner, logout and log back in", async ({ page }) => {
  const email = await signup(page, "flow");
  await expect(page.getByRole("heading", { name: "Overview" })).toBeVisible();

  await page.getByRole("link", { name: "Sensors" }).first().click();
  await page.getByRole("button", { name: "New sensor" }).click();
  await page.getByLabel("Name").fill("pw-edge-1");
  await page.getByLabel("Type").selectOption("ssh");
  await page.getByRole("button", { name: "Create sensor" }).click();

  const dialog = page.getByRole("dialog");
  await expect(dialog.getByText(/Deploy/)).toBeVisible();
  const cmd = dialog.locator("pre").first();
  await expect(cmd).toContainText("docker run");
  await expect(cmd).toContainText("--read-only");
  await expect(cmd).toContainText("--cap-drop ALL");
  await expect(dialog.locator("pre").nth(2)).toContainText(/^hnk_/);
  await page.keyboard.press("Escape");
  await expect(page.getByTestId("sensor-row")).toContainText("pw-edge-1");
  await expect(page.getByTestId("sensor-row")).toContainText("never seen");

  await page.getByRole("button", { name: "Sign out" }).click();
  await expect(page).toHaveURL(/\/login/);
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password").fill(PASSWORD);
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).toHaveURL(/\/dashboard/);
});

test("attacker payloads render as inert text (no stored XSS)", async ({ page, request }) => {
  const dialogs: string[] = [];
  page.on("dialog", (d) => {
    dialogs.push(d.message());
    void d.dismiss();
  });
  await signup(page, "xss", "XSS Test Org");

  const creds = await page.evaluate(async () => {
    const csrf =
      document.cookie
        .split("; ")
        .find((c) => c.startsWith("hn_csrf="))
        ?.split("=")[1] ?? "";
    const r = await fetch("/api/v1/sensors", {
      method: "POST",
      headers: { "content-type": "application/json", "x-csrf-token": decodeURIComponent(csrf) },
      body: JSON.stringify({ name: "xss-target", type: "http" }),
    });
    return (await r.json()) as { api_key: string };
  });

  const payloads = {
    username: "<img src=x onerror=alert('xss-user')>",
    password: "\"><script>alert('xss-pass')</script>",
    user_agent: "<svg onload=alert('xss-ua')>",
    http_path: "/<script>alert('xss-path')</script>",
  };
  const status = await ingest(request, creds.api_key, [
    { event_type: "http.login_attempt", src_ip: "198.51.100.66", http_method: "POST", ...payloads },
  ]);
  expect(status).toBe(202);

  await page.goto("/events?q=xss");
  const row = page.getByTestId("event-row").first();
  await expect(row).toContainText("<img src=x onerror=alert('xss-user')>");
  await row.click();
  await expect(page.getByText("<svg onload=alert('xss-ua')>")).toBeVisible();

  // Nothing executed, and no attacker markup became real DOM.
  expect(dialogs).toEqual([]);
  expect(await page.locator("img[src='x']").count()).toBe(0);
  expect(await page.locator("svg[onload]").count()).toBe(0);

  // The strict nonce CSP is in place.
  const res = await page.request.get("/events");
  expect(res.headers()["content-security-policy"]).toContain("'strict-dynamic'");
});

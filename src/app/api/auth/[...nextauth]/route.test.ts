import { NextRequest } from "next/server";
import { beforeEach, describe, expect, it, vi } from "vitest";

const nextAuthHandler = vi.hoisted(() => vi.fn(async () => new Response("handled", { status: 200 })));
const consumeRequestLimits = vi.hoisted(() => vi.fn());
const recordAuthSecurityEvent = vi.hoisted(() => vi.fn(async () => undefined));

vi.mock("next-auth", () => ({ default: () => nextAuthHandler }));
vi.mock("@/server/auth/options", () => ({ authOptions: {} }));
vi.mock("@/server/auth/route-security", () => ({ consumeRequestLimits }));
vi.mock("@/server/auth/events", () => ({ recordAuthSecurityEvent }));

import { POST } from "./route";

const URL_CREDENTIALS = "http://localhost:3000/api/auth/callback/credentials";
const credentials = { email: "victim@example.test", password: "not-a-real-password", csrfToken: "synthetic-csrf" };

function credentialsRequest(contentType: string, body: string) {
  return new NextRequest(URL_CREDENTIALS, { method: "POST", headers: { "content-type": contentType }, body });
}

describe("credentials sign-in route rate limiting", () => {
  beforeEach(() => {
    nextAuthHandler.mockClear();
    recordAuthSecurityEvent.mockClear();
    consumeRequestLimits.mockReset();
    consumeRequestLimits.mockResolvedValue({ allowed: true, retryAfterSeconds: 0, clientIp: "203.0.113.9" });
  });

  it("limits a urlencoded login by the submitted email", async () => {
    const body = new URLSearchParams(credentials).toString();
    const response = await POST(credentialsRequest("application/x-www-form-urlencoded", body), {});
    expect(response.status).toBe(200);
    expect(consumeRequestLimits).toHaveBeenCalledWith(expect.anything(), credentials.email, "login", "login_ip");
    expect(nextAuthHandler).toHaveBeenCalledTimes(1);
  });

  it("limits a JSON login by the submitted email", async () => {
    await POST(credentialsRequest("application/json", JSON.stringify(credentials)), {});
    expect(consumeRequestLimits).toHaveBeenCalledWith(expect.anything(), credentials.email, "login", "login_ip");
    expect(nextAuthHandler).toHaveBeenCalledTimes(1);
  });

  it("limits a body whose content type declares both JSON and urlencoded, the way next-auth reads it (bypass regression)", async () => {
    const contentType = "application/x-www-form-urlencoded; charset=application/json";
    await POST(credentialsRequest(contentType, JSON.stringify(credentials)), {});
    expect(consumeRequestLimits).toHaveBeenCalledWith(expect.anything(), credentials.email, "login", "login_ip");
  });

  it("refuses with 429 and does not authenticate once the limit is exhausted, even for the crafted content type", async () => {
    consumeRequestLimits.mockResolvedValue({ allowed: false, retryAfterSeconds: 600, clientIp: "203.0.113.9" });
    const contentType = "application/x-www-form-urlencoded; charset=application/json";
    const response = await POST(credentialsRequest(contentType, JSON.stringify(credentials)), {});
    expect(response.status).toBe(429);
    expect(response.headers.get("Retry-After")).toBe("600");
    expect(nextAuthHandler).not.toHaveBeenCalled();
    expect(recordAuthSecurityEvent).toHaveBeenCalledWith(expect.objectContaining({ outcome: "rate_limited" }));
  });

  it.each([
    ["an unsupported content type", "text/plain", JSON.stringify(credentials)],
    ["a JSON body that is not valid JSON", "application/json", "{not json"],
    ["a body without an email", "application/json", JSON.stringify({ password: "x" })],
    ["a multipart body next-auth cannot read", "multipart/form-data; boundary=x", "--x--"],
  ])("never forwards %s to next-auth and returns the generic failure", async (_label, contentType, body) => {
    const response = await POST(credentialsRequest(contentType, body), {});
    expect(response.status).toBe(401);
    expect(await response.json()).toEqual({ url: "http://localhost:3000/login?error=CredentialsSignin" });
    expect(nextAuthHandler).not.toHaveBeenCalled();
    expect(consumeRequestLimits).not.toHaveBeenCalled();
  });

  it("passes non-credentials auth posts straight through", async () => {
    const request = new NextRequest("http://localhost:3000/api/auth/signout", { method: "POST", headers: { "content-type": "text/plain" }, body: "x" });
    const response = await POST(request, {});
    expect(response.status).toBe(200);
    expect(nextAuthHandler).toHaveBeenCalledTimes(1);
    expect(consumeRequestLimits).not.toHaveBeenCalled();
  });
});

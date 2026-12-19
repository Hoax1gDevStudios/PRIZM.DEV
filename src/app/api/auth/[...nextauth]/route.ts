import NextAuth from "next-auth";
import type { NextRequest } from "next/server";
import { NextResponse } from "next/server";
import { loginSchema } from "@/modules/auth/validation";
import { recordAuthSecurityEvent } from "@/server/auth/events";
import { authOptions } from "@/server/auth/options";
import { consumeRequestLimits } from "@/server/auth/route-security";

const handler = NextAuth(authOptions);

export { handler as GET };

/**
 * Reads the credentials body exactly the way next-auth does (JSON is checked before urlencoded, by substring), so the
 * address that is rate limited is always the address that is authenticated. Parsing it any other way, for example as
 * form data, lets a request that declares both types be limited as an empty form but authenticated as JSON.
 */
async function readCredentialsBody(request: NextRequest): Promise<unknown> {
  const contentType = request.headers.get("content-type") ?? "";
  try {
    if (contentType.includes("application/json")) return await request.clone().json();
    if (contentType.includes("application/x-www-form-urlencoded")) {
      return Object.fromEntries(new URLSearchParams(await request.clone().text()));
    }
  } catch {
    return null;
  }
  return null;
}

export async function POST(request: NextRequest, context: unknown) {
  if (!request.nextUrl.pathname.endsWith("/callback/credentials")) {
    return handler(request, context);
  }

  const parsed = loginSchema.safeParse(await readCredentialsBody(request));
  if (!parsed.success) {
    // Never forward credentials that were not rate limited: refuse with the same generic failure as a wrong password.
    return NextResponse.json(
      { url: new URL("/login?error=CredentialsSignin", request.url).toString() },
      { status: 401, headers: { "Cache-Control": "no-store" } },
    );
  }

  const limit = await consumeRequestLimits(request, parsed.data.email, "login", "login_ip");
  if (!limit.allowed) {
    await recordAuthSecurityEvent({
      eventType: "login",
      outcome: "rate_limited",
      identifier: parsed.data.email,
      clientIp: limit.clientIp,
    });
    return NextResponse.json(
      { url: new URL("/login?error=CredentialsSignin", request.url).toString() },
      {
        status: 429,
        headers: {
          "Cache-Control": "no-store",
          "Retry-After": String(limit.retryAfterSeconds),
        },
      },
    );
  }

  return handler(request, context);
}

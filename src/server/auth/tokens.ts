import { createHash, randomBytes } from "node:crypto";
import { and, eq, gt, isNull, sql } from "drizzle-orm";
import { getServerEnv } from "@/config/env";
import { passwordSchema } from "@/modules/auth/validation";
import { hashPassword } from "@/modules/auth/password";
import { getDatabase } from "@/server/db";
import { accounts, authActionTokens, sessions, users } from "@/server/db/schema";
import { getConfiguredAuthEmailDelivery } from "./delivery-config";
import type { AuthEmailDelivery } from "./email-delivery";
import { recordAuthSecurityEvent } from "./events";

type TokenPurpose = "email_verification" | "password_reset";
export type AuthEmailDeliveryOutcome = "provider_accepted" | "provider_failed" | "provider_unavailable" | "ineligible";
type RequestContext = Readonly<{ clientIp?: string | null }>;
type TokenRequestDeps = Readonly<{
  delivery?: AuthEmailDelivery | null;
  now?: Date;
  baseUrl?: string;
  tokenFactory?: () => string;
}>;

const VERIFICATION_TTL_MS = 24 * 60 * 60_000;
const RESET_TTL_MS = 30 * 60_000;

function tokenHash(token: string): string {
  return createHash("sha256").update(token).digest("hex");
}

function secureToken(): string {
  return randomBytes(32).toString("base64url");
}

async function issueToken(
  userId: string,
  purpose: TokenPurpose,
  now: Date,
  ttlMs: number,
  factory: () => string,
): Promise<{ rawToken: string; expiresAt: Date }> {
  const rawToken = factory();
  const expiresAt = new Date(now.getTime() + ttlMs);
  await getDatabase().transaction(async (tx) => {
    await tx.update(authActionTokens).set({ usedAt: now }).where(and(
      eq(authActionTokens.userId, userId),
      eq(authActionTokens.purpose, purpose),
      isNull(authActionTokens.usedAt),
    ));
    await tx.insert(authActionTokens).values({ userId, purpose, tokenHash: tokenHash(rawToken), expiresAt, createdAt: now });
  });
  return { rawToken, expiresAt };
}

export async function requestEmailVerification(
  email: string,
  context: RequestContext = {},
  deps: TokenRequestDeps = {},
): Promise<{ accepted: true; deliveryOutcome: AuthEmailDeliveryOutcome }> {
  const now = deps.now ?? new Date();
  const [user] = await getDatabase().select({ id: users.id, email: users.email, name: users.name, emailVerified: users.emailVerified })
    .from(users).where(eq(users.email, email)).limit(1);
  if (!user || user.emailVerified) {
    await recordAuthSecurityEvent({ eventType: "email_verification_requested", outcome: "accepted", identifier: email, clientIp: context.clientIp });
    return { accepted: true, deliveryOutcome: "ineligible" };
  }
  const delivery = deps.delivery === undefined ? getConfiguredAuthEmailDelivery() : deps.delivery;
  if (!delivery) {
    await recordAuthSecurityEvent({ eventType: "email_verification_requested", outcome: "delivery_unavailable", userId: user.id, identifier: email, clientIp: context.clientIp });
    return { accepted: true, deliveryOutcome: "provider_unavailable" };
  }

  const issued = await issueToken(user.id, "email_verification", now, VERIFICATION_TTL_MS, deps.tokenFactory ?? secureToken);
  const url = new URL("/verify-email", deps.baseUrl ?? getServerEnv().NEXTAUTH_URL);
  url.searchParams.set("token", issued.rawToken);
  try {
    await delivery.sendVerification({ email: user.email, name: user.name, verificationUrl: url.toString(), expiresAt: issued.expiresAt });
    await recordAuthSecurityEvent({ eventType: "email_verification_requested", outcome: "provider_accepted", userId: user.id, identifier: email, clientIp: context.clientIp });
    return { accepted: true, deliveryOutcome: "provider_accepted" };
  } catch {
    await getDatabase().update(authActionTokens).set({ usedAt: now }).where(eq(authActionTokens.tokenHash, tokenHash(issued.rawToken)));
    await recordAuthSecurityEvent({ eventType: "email_verification_requested", outcome: "delivery_failed", userId: user.id, identifier: email, clientIp: context.clientIp });
    return { accepted: true, deliveryOutcome: "provider_failed" };
  }
}

/**
 * Completes email verification. A password stored on an account whose email was never verified was chosen by whoever
 * submitted the registration form, who need not own the mailbox (registering a victim's address with the attacker's
 * password would otherwise hand the account to the attacker once the victim clicks the link). So on the first
 * verification that credential is discarded and a single-use password-setup token is issued instead: the person who
 * proved control of the mailbox chooses the password.
 */
export async function verifyEmailToken(
  rawToken: string,
  context: RequestContext = {},
  now = new Date(),
  deps: Pick<TokenRequestDeps, "tokenFactory"> = {},
): Promise<{ passwordSetupToken: string | null } | null> {
  const hash = tokenHash(rawToken);
  const result = await getDatabase().transaction(async (tx) => {
    const [claimed] = await tx.update(authActionTokens).set({ usedAt: now }).where(and(
      eq(authActionTokens.tokenHash, hash),
      eq(authActionTokens.purpose, "email_verification"),
      isNull(authActionTokens.usedAt),
      gt(authActionTokens.expiresAt, now),
    )).returning({ userId: authActionTokens.userId });
    if (!claimed) return null;
    const [account] = await tx.select({ emailVerified: users.emailVerified, passwordHash: users.passwordHash })
      .from(users).where(eq(users.id, claimed.userId)).limit(1).for("update");
    const unprovenCredential = Boolean(account && !account.emailVerified && account.passwordHash);
    if (!unprovenCredential) {
      await tx.update(users).set({ emailVerified: now, updatedAt: now }).where(eq(users.id, claimed.userId));
      return { userId: claimed.userId, passwordSetupToken: null };
    }
    const setupToken = (deps.tokenFactory ?? secureToken)();
    await tx.update(users).set({
      emailVerified: now,
      passwordHash: null,
      authVersion: sql`${users.authVersion} + 1`,
      updatedAt: now,
    }).where(eq(users.id, claimed.userId));
    await tx.delete(sessions).where(eq(sessions.userId, claimed.userId));
    await tx.update(authActionTokens).set({ usedAt: now }).where(and(
      eq(authActionTokens.userId, claimed.userId),
      eq(authActionTokens.purpose, "password_reset"),
      isNull(authActionTokens.usedAt),
    ));
    await tx.insert(authActionTokens).values({
      userId: claimed.userId, purpose: "password_reset", tokenHash: tokenHash(setupToken),
      expiresAt: new Date(now.getTime() + RESET_TTL_MS), createdAt: now,
    });
    return { userId: claimed.userId, passwordSetupToken: setupToken };
  });
  await recordAuthSecurityEvent({
    eventType: "email_verification_completed",
    outcome: result ? (result.passwordSetupToken ? "success_password_setup_required" : "success") : "invalid_or_expired",
    userId: result?.userId ?? null, identifier: hash, clientIp: context.clientIp,
  });
  return result ? { passwordSetupToken: result.passwordSetupToken } : null;
}

async function hasLinkedProvider(userId: string): Promise<boolean> {
  const [linked] = await getDatabase().select({ provider: accounts.provider }).from(accounts).where(eq(accounts.userId, userId)).limit(1);
  return Boolean(linked);
}

export async function requestPasswordReset(
  email: string,
  context: RequestContext = {},
  deps: TokenRequestDeps = {},
): Promise<{ accepted: true; deliveryOutcome: AuthEmailDeliveryOutcome }> {
  const now = deps.now ?? new Date();
  const [user] = await getDatabase().select({ id: users.id, email: users.email, name: users.name, passwordHash: users.passwordHash, emailVerified: users.emailVerified })
    .from(users).where(eq(users.email, email)).limit(1);
  // A verified, password-less account with no linked sign-in provider is a registrant who has not finished choosing a
  // password (their setup link expired or was lost). Proof of the mailbox was already given, so it may be reissued.
  // Accounts that sign in through a provider (for example GitHub) never get a password this way.
  const awaitingPasswordSetup = Boolean(user && !user.passwordHash && user.emailVerified && !(await hasLinkedProvider(user.id)));
  if (!user || (!user.passwordHash && !awaitingPasswordSetup)) {
    await recordAuthSecurityEvent({ eventType: "password_reset_requested", outcome: "accepted", identifier: email, clientIp: context.clientIp });
    return { accepted: true, deliveryOutcome: "ineligible" };
  }
  const delivery = deps.delivery === undefined ? getConfiguredAuthEmailDelivery() : deps.delivery;
  if (!delivery) {
    await recordAuthSecurityEvent({ eventType: "password_reset_requested", outcome: "delivery_unavailable", userId: user.id, identifier: email, clientIp: context.clientIp });
    return { accepted: true, deliveryOutcome: "provider_unavailable" };
  }

  const issued = await issueToken(user.id, "password_reset", now, RESET_TTL_MS, deps.tokenFactory ?? secureToken);
  const url = new URL("/reset-password", deps.baseUrl ?? getServerEnv().NEXTAUTH_URL);
  url.searchParams.set("token", issued.rawToken);
  try {
    await delivery.sendPasswordReset({ email: user.email, name: user.name, resetUrl: url.toString(), expiresAt: issued.expiresAt });
    await recordAuthSecurityEvent({ eventType: "password_reset_requested", outcome: "provider_accepted", userId: user.id, identifier: email, clientIp: context.clientIp });
    return { accepted: true, deliveryOutcome: "provider_accepted" };
  } catch {
    await getDatabase().update(authActionTokens).set({ usedAt: now }).where(eq(authActionTokens.tokenHash, tokenHash(issued.rawToken)));
    await recordAuthSecurityEvent({ eventType: "password_reset_requested", outcome: "delivery_failed", userId: user.id, identifier: email, clientIp: context.clientIp });
    return { accepted: true, deliveryOutcome: "provider_failed" };
  }
}

export async function resetPasswordWithToken(
  rawToken: string,
  newPassword: string,
  context: RequestContext = {},
  now = new Date(),
): Promise<boolean> {
  const parsedPassword = passwordSchema.safeParse(newPassword);
  if (!parsedPassword.success) return false;
  const hash = tokenHash(rawToken);
  const passwordHash = await hashPassword(parsedPassword.data);
  const userId = await getDatabase().transaction(async (tx) => {
    const [claimed] = await tx.update(authActionTokens).set({ usedAt: now }).where(and(
      eq(authActionTokens.tokenHash, hash),
      eq(authActionTokens.purpose, "password_reset"),
      isNull(authActionTokens.usedAt),
      gt(authActionTokens.expiresAt, now),
    )).returning({ userId: authActionTokens.userId });
    if (!claimed) return null;
    await tx.update(users).set({
      passwordHash,
      authVersion: sql`${users.authVersion} + 1`,
      passwordChangedAt: now,
      updatedAt: now,
    }).where(eq(users.id, claimed.userId));
    await tx.delete(sessions).where(eq(sessions.userId, claimed.userId));
    await tx.update(authActionTokens).set({ usedAt: now }).where(and(
      eq(authActionTokens.userId, claimed.userId),
      isNull(authActionTokens.usedAt),
    ));
    return claimed.userId;
  });
  await recordAuthSecurityEvent({ eventType: "password_reset_completed", outcome: userId ? "success" : "invalid_or_expired", userId, identifier: hash, clientIp: context.clientIp });
  return Boolean(userId);
}

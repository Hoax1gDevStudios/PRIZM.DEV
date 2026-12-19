// @vitest-environment node

import { createHash } from "node:crypto";
import { PGlite } from "@electric-sql/pglite";
import { and, eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/pglite";
import { migrate } from "drizzle-orm/pglite/migrator";
import { describe, expect, it, vi } from "vitest";
import { hashPassword, verifyPassword } from "@/modules/auth/password";
import { authActionTokens, users } from "@/server/db/schema";
import type { AuthEmailDelivery } from "./email-delivery";

const ATTACKER_PASSWORD = "AttackerChosen-Password1";
const VICTIM_PASSWORD = "VictimChosen-Password-2";

async function setup() {
  const client = new PGlite();
  const db = drizzle(client);
  await migrate(db, { migrationsFolder: "drizzle" });
  vi.resetModules();
  vi.doMock("@/server/db", () => ({ getDatabase: () => db }));
  vi.doMock("@/config/env", () => ({ getServerEnv: () => ({ AUTH_SECRET: "test-auth-secret-that-is-at-least-thirty-two-characters", NEXTAUTH_URL: "https://app.example.test" }) }));
  const tokens = await import("./tokens");
  const delivery: AuthEmailDelivery = {
    async sendVerification() {},
    async sendPasswordReset() {},
    async sendAccountStatus() {},
    async sendPendingRegistration() {},
  };
  return { client, db, tokens, delivery };
}

describe("registration takeover (attacker registers a victim's address with their own password)", () => {
  it("discards the unproven password on first verification so only the mailbox owner can set one", async () => {
    const { client, db, tokens, delivery } = await setup();
    // The attacker submits the registration form for the victim's address.
    const [account] = await db.insert(users).values({ email: "victim@example.test", passwordHash: await hashPassword(ATTACKER_PASSWORD), accountStatus: "pending" }).returning();
    if (!account) throw new Error("fixture");
    const verificationToken = "a".repeat(43);
    const setupToken = "b".repeat(43);
    // The verification link is mailed to the real owner, who clicks it.
    await tokens.requestEmailVerification(account.email, {}, { delivery, now: new Date("2026-12-19T10:00:00Z"), tokenFactory: () => verificationToken });
    await expect(tokens.verifyEmailToken(verificationToken, {}, new Date("2026-12-19T10:05:00Z"), { tokenFactory: () => setupToken }))
      .resolves.toEqual({ passwordSetupToken: setupToken });

    const [after] = await db.select().from(users).where(eq(users.id, account.id));
    expect(after?.emailVerified).not.toBeNull();
    expect(after?.passwordHash).toBeNull();
    expect(after?.authVersion).toBe(account.authVersion + 1);

    // The attacker's password no longer authenticates anything; the owner chooses their own.
    await expect(tokens.resetPasswordWithToken(setupToken, VICTIM_PASSWORD, {}, new Date("2026-12-19T10:06:00Z"))).resolves.toBe(true);
    const [finalAccount] = await db.select().from(users).where(eq(users.id, account.id));
    expect(finalAccount?.passwordHash).not.toBeNull();
    await expect(verifyPassword(VICTIM_PASSWORD, finalAccount?.passwordHash ?? "")).resolves.toBe(true);
    await expect(verifyPassword(ATTACKER_PASSWORD, finalAccount?.passwordHash ?? "")).resolves.toBe(false);
    await expect(tokens.resetPasswordWithToken(setupToken, ATTACKER_PASSWORD, {}, new Date("2026-12-19T10:07:00Z"))).resolves.toBe(false);
    await client.close();
  });

  it("stores only a hash of the setup token and gives it the reset lifetime", async () => {
    const { client, db, tokens, delivery } = await setup();
    const [account] = await db.insert(users).values({ email: "owner@example.test", passwordHash: await hashPassword(ATTACKER_PASSWORD), accountStatus: "pending" }).returning();
    if (!account) throw new Error("fixture");
    const now = new Date("2026-12-19T10:00:00Z");
    await tokens.requestEmailVerification(account.email, {}, { delivery, now, tokenFactory: () => "c".repeat(43) });
    await tokens.verifyEmailToken("c".repeat(43), {}, now, { tokenFactory: () => "d".repeat(43) });
    const [stored] = await db.select().from(authActionTokens).where(and(eq(authActionTokens.userId, account.id), eq(authActionTokens.purpose, "password_reset")));
    expect(stored?.tokenHash).toMatch(/^[a-f0-9]{64}$/);
    expect(JSON.stringify(stored)).not.toContain("d".repeat(43));
    expect((stored?.expiresAt.getTime() ?? 0) - now.getTime()).toBe(30 * 60_000);
    // An expired setup token is refused.
    await expect(tokens.resetPasswordWithToken("d".repeat(43), VICTIM_PASSWORD, {}, new Date("2026-12-19T10:31:00Z"))).resolves.toBe(false);
    await client.close();
  });

  it("leaves the password of an already verified account untouched and issues no setup token", async () => {
    const { client, db, tokens } = await setup();
    const hash = await hashPassword(VICTIM_PASSWORD);
    const [account] = await db.insert(users).values({ email: "verified@example.test", passwordHash: hash, emailVerified: new Date("2026-12-01T00:00:00Z"), accountStatus: "approved" }).returning();
    if (!account) throw new Error("fixture");
    // requestEmailVerification refuses verified accounts, so a stale link is modelled by inserting its token directly.
    await db.insert(authActionTokens).values({ userId: account.id, purpose: "email_verification", tokenHash: createHash("sha256").update("e".repeat(43)).digest("hex"), expiresAt: new Date("2026-12-20T00:00:00Z"), createdAt: new Date("2026-12-19T09:00:00Z") });
    await expect(tokens.verifyEmailToken("e".repeat(43), {}, new Date("2026-12-19T10:00:00Z"))).resolves.toEqual({ passwordSetupToken: null });
    const [after] = await db.select().from(users).where(eq(users.id, account.id));
    expect(after?.passwordHash).toBe(hash);
    expect(await db.select().from(authActionTokens).where(and(eq(authActionTokens.userId, account.id), eq(authActionTokens.purpose, "password_reset")))).toHaveLength(0);
    await client.close();
  });
});

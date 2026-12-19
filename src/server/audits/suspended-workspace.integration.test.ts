// @vitest-environment node

import { PGlite } from "@electric-sql/pglite";
import { eq } from "drizzle-orm";
import { drizzle } from "drizzle-orm/pglite";
import { migrate } from "drizzle-orm/pglite/migrator";
import { describe, expect, it, vi } from "vitest";
import { createWorkspaceScope } from "@/modules/workspaces/scope";
import { auditJobs, companies, users, workspaceMembers, workspaces } from "@/server/db/schema";

describe("audit worker and workspace status", () => {
  it("does not claim a queued job while its workspace is suspended, and claims it once the workspace is active again", async () => {
    const client = new PGlite();
    const db = drizzle(client);
    await migrate(db, { migrationsFolder: "drizzle" });
    const [alice] = await db.insert(users).values({ email: "alice@example.test" }).returning({ id: users.id });
    const [bob] = await db.insert(users).values({ email: "bob@example.test" }).returning({ id: users.id });
    const [aliceWs, bobWs] = await db.insert(workspaces).values([{ name: "Alice Co", slug: "alice-co" }, { name: "Bob Co", slug: "bob-co" }]).returning({ id: workspaces.id });
    if (!alice || !bob || !aliceWs || !bobWs) throw new Error("Test fixtures were not created");
    await db.insert(workspaceMembers).values([
      { workspaceId: aliceWs.id, userId: alice.id, role: "developer", status: "active" },
      { workspaceId: bobWs.id, userId: bob.id, role: "developer", status: "active" },
    ]);
    const [aliceCompany] = await db.insert(companies).values({ workspaceId: aliceWs.id, name: "Alice Target", dedupeKey: "domain:alice-target.example.test", website: "https://alice-target.example.test", domain: "alice-target.example.test" }).returning({ id: companies.id });
    const [bobCompany] = await db.insert(companies).values({ workspaceId: bobWs.id, name: "Bob Target", dedupeKey: "domain:bob-target.example.test", website: "https://bob-target.example.test", domain: "bob-target.example.test" }).returning({ id: companies.id });
    if (!aliceCompany || !bobCompany) throw new Error("Company fixtures were not created");

    vi.resetModules();
    vi.doMock("@/server/db", () => ({ getDatabase: () => db }));
    vi.doMock("@/server/audits/availability", () => ({ isWebsiteAuditingEnabled: () => true }));
    const { claimNextAuditJob, queueWebsiteAudit } = await import("./service");
    const aliceAudit = await queueWebsiteAudit(createWorkspaceScope({ workspaceId: aliceWs.id, userId: alice.id, role: "developer" }), { companyId: aliceCompany.id, authorizationConfirmed: true });
    await queueWebsiteAudit(createWorkspaceScope({ workspaceId: bobWs.id, userId: bob.id, role: "developer" }), { companyId: bobCompany.id, authorizationConfirmed: true });

    await db.update(workspaces).set({ status: "suspended" }).where(eq(workspaces.id, aliceWs.id));

    // Only Bob's job may be claimed; Alice's stays queued and untouched.
    const first = await claimNextAuditJob("test-worker");
    expect(first?.workspaceId).toBe(bobWs.id);
    await expect(claimNextAuditJob("test-worker")).resolves.toBeNull();
    const [stillQueued] = await db.select().from(auditJobs).where(eq(auditJobs.auditId, aliceAudit.id));
    expect(stillQueued).toMatchObject({ status: "queued", attempts: 0 });

    // A deleting workspace is also not served.
    await db.update(workspaces).set({ status: "deleting" }).where(eq(workspaces.id, aliceWs.id));
    await expect(claimNextAuditJob("test-worker")).resolves.toBeNull();

    // Reactivation resumes the queued work.
    await db.update(workspaces).set({ status: "active" }).where(eq(workspaces.id, aliceWs.id));
    const resumed = await claimNextAuditJob("test-worker");
    expect(resumed).toMatchObject({ workspaceId: aliceWs.id, auditId: aliceAudit.id });
  }, 60000);
});

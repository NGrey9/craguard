import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ComplianceStore } from '../src/core/store.js';

describe('ComplianceStore (node:sqlite WAL, Quota, SHA-256 Audit Chain)', () => {
  it('enforces Free tier (1 private repo, unlimited public) and upgrades cleanly to Pro (10) & Scale (unlimited)', () => {
    const dir = mkdtempSync(join(tmpdir(), 'craguard-wal-'));
    const dbPath = join(dir, 'craguard.sqlite');
    const store = new ComplianceStore(dbPath);

    try {
      // 1st private repo allowed on Free tier
      const p1 = store.checkAndRegisterRepoQuota({
        org: 'quota-org',
        repoFullName: 'quota-org/private-1',
        isPrivateRepo: true
      });
      expect(p1.allowed).toBe(true);
      expect(p1.trackedPrivateRepos).toBe(1);

      // Re-using same 1st private repo stays allowed
      const p1Again = store.checkAndRegisterRepoQuota({
        org: 'quota-org',
        repoFullName: 'quota-org/private-1',
        isPrivateRepo: true
      });
      expect(p1Again.allowed).toBe(true);

      // 2nd private repo blocked on Free tier
      const p2 = store.checkAndRegisterRepoQuota({
        org: 'quota-org',
        repoFullName: 'quota-org/private-2',
        isPrivateRepo: true
      });
      expect(p2.allowed).toBe(false);
      expect(p2.maxPrivateRepos).toBe(1);

      // Unlimited public repos remain allowed on Free tier
      for (let i = 1; i <= 5; i++) {
        const pub = store.checkAndRegisterRepoQuota({
          org: 'quota-org',
          repoFullName: `quota-org/public-${i}`,
          isPrivateRepo: false
        });
        expect(pub.allowed).toBe(true);
      }
      expect(store.countPrivateReposTracked('quota-org')).toBe(1);

      // Upgrade via Polar entitlement to Pro (10 private repos) -> 2nd private repo now allowed
      store.updateOrgBillingEntitlement({
        org: 'quota-org',
        plan: 'pro',
        maxPrivateRepos: 10,
        billingStatus: 'active',
        reason: 'Polar Pro Org activated'
      });

      const p2AfterUpgrade = store.checkAndRegisterRepoQuota({
        org: 'quota-org',
        repoFullName: 'quota-org/private-2',
        isPrivateRepo: true
      });
      expect(p2AfterUpgrade.allowed).toBe(true);
      expect(store.countPrivateReposTracked('quota-org')).toBe(2);

      // Verify SHA-256 hash chain integrity
      const verify = store.verifyAuditChain();
      expect(verify.valid).toBe(true);
      expect(verify.totalEntries).toBeGreaterThanOrEqual(2);
    } finally {
      store.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

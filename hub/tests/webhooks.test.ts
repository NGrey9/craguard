import { createHmac } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { signGitHubPayload } from '../src/github/hmac.js';
import { createCraGuardServer } from '../src/server/app.js';

describe('GitHub & Polar Webhook Handlers', () => {
  it('verifies X-Hub-Signature-256 (401 on missing/invalid) and processes ping, installation, release, push with idempotency', async () => {
    const ghSecret = 'gh_webhook_super_secret';
    const { app, store } = createCraGuardServer({
      githubWebhookSecret: ghSecret,
      logLevel: 'silent'
    });

    async function sendGitHub(event: string, deliveryId: string, bodyObj: Record<string, unknown>, sigOverride?: string) {
      const raw = Buffer.from(JSON.stringify(bodyObj), 'utf8');
      const headers: Record<string, string> = {
        'content-type': 'application/json',
        'x-github-event': event,
        'x-github-delivery': deliveryId
      };
      if (sigOverride !== 'OMIT') {
        headers['x-hub-signature-256'] = sigOverride ?? signGitHubPayload(raw, ghSecret);
      }
      return app.inject({
        method: 'POST',
        url: '/webhooks/github',
        headers,
        payload: raw
      });
    }

    try {
      // Missing signature -> 401
      const missingSig = await sendGitHub('ping', 'del-0', { zen: 'Keep it safe' }, 'OMIT');
      expect(missingSig.statusCode).toBe(401);

      // Bad signature -> 401
      const badSig = await sendGitHub(
        'ping',
        'del-1',
        { zen: 'Keep it safe' },
        `sha256=${'a'.repeat(64)}`
      );
      expect(badSig.statusCode).toBe(401);

      // Valid ping -> 200
      const ping = await sendGitHub('ping', 'del-ping', { zen: 'CRA ready', organization: { login: 'eu-org' } });
      expect(ping.statusCode).toBe(200);
      expect(ping.json().pong).toBe(true);

      // Duplicate delivery -> idempotent 200 duplicate:true
      const dupPing = await sendGitHub('ping', 'del-ping', { zen: 'CRA ready', organization: { login: 'eu-org' } });
      expect(dupPing.statusCode).toBe(200);
      expect(dupPing.json().duplicate).toBe(true);

      // Valid installation -> 200
      const inst = await sendGitHub('installation', 'del-inst', {
        action: 'created',
        installation: { id: 42, account: { login: 'eu-org' } }
      });
      expect(inst.statusCode).toBe(200);
      expect(inst.json().org).toBe('eu-org');

      // Valid release with embedded CycloneDX 1.6 SBOM containing KEV lodash 4.17.20
      const rel = await sendGitHub('release', 'del-rel-1', {
        action: 'published',
        repository: { full_name: 'eu-org/payments-core', private: true },
        release: {
          tag_name: 'v2.0.0',
          target_commitish: 'abcdef123456',
          published_at: '2026-12-26T01:00:00.000Z'
        },
        craguard_sbom: {
          bomFormat: 'CycloneDX',
          specVersion: '1.6',
          serialNumber: 'urn:uuid:33333333-3333-4333-8333-333333333333',
          version: 1,
          components: [
            {
              type: 'library',
              name: 'lodash',
              version: '4.17.20',
              purl: 'pkg:npm/lodash@4.17.20',
              hashes: []
            }
          ]
        }
      });
      expect(rel.statusCode).toBe(200);
      expect(rel.json().newFindingsCount).toBe(1);
      expect(rel.json().enisa24hRequired).toBe(true);

      // Valid push event on public repo
      const push = await sendGitHub('push', 'del-push-1', {
        repository: { full_name: 'eu-org/open-sdk', private: false },
        ref: 'refs/heads/main',
        after: '999988887777'
      });
      expect(push.statusCode).toBe(200);
      expect(push.json().event).toBe('push');

      // 2nd private repo on Free tier -> planLimitExceeded: true
      const priv2 = await sendGitHub('release', 'del-rel-2', {
        action: 'published',
        repository: { full_name: 'eu-org/second-private', private: true },
        release: { tag_name: 'v1.0.0', target_commitish: 'main' }
      });
      expect(priv2.statusCode).toBe(200);
      expect(priv2.json().planLimitExceeded).toBe(true);
      expect(store.countPrivateReposTracked('eu-org')).toBe(1);
      expect(store.verifyAuditChain().valid).toBe(true);
    } finally {
      await app.close();
    }
  });

  it('handles full Polar.sh subscription upgrade and cancellation lifecycle', async () => {
    const rawKey = Buffer.from('craguard-polar-test-secret-32byt', 'utf8');
    const polarSecret = `whsec_${rawKey.toString('base64')}`;
    const { app, store } = createCraGuardServer({
      githubWebhookSecret: 'gh-sec',
      polarWebhookSecret: polarSecret,
      logLevel: 'silent'
    });

    async function sendPolar(id: string, bodyObj: Record<string, unknown>) {
      const raw = JSON.stringify(bodyObj);
      const ts = String(Math.floor(Date.now() / 1000));
      const sig = createHmac('sha256', rawKey).update(`${id}.${ts}.${raw}`).digest('base64');
      return app.inject({
        method: 'POST',
        url: '/webhooks/polar',
        headers: {
          'content-type': 'application/json',
          'webhook-id': id,
          'webhook-timestamp': ts,
          'webhook-signature': `v1,${sig}`
        },
        payload: raw
      });
    }

    try {
      const upPro = await sendPolar('sub-1', {
        type: 'subscription.created',
        data: {
          id: 'sub_pro_1',
          customer_id: 'cus_1',
          status: 'active',
          product: { name: 'CRAGuard Pro Org ($29/mo)' },
          metadata: { github_org: 'billing-org' }
        }
      });
      expect(upPro.statusCode).toBe(200);
      expect(upPro.json().plan).toBe('pro');
      expect(store.getOrgPolicyOrDefault('billing-org').maxPrivateRepos).toBe(10);

      const upScale = await sendPolar('sub-2', {
        type: 'subscription.updated',
        data: {
          id: 'sub_pro_1',
          status: 'active',
          product: { name: 'CRAGuard Scale Unlimited ($79/mo)' },
          metadata: { github_org: 'billing-org' }
        }
      });
      expect(upScale.statusCode).toBe(200);
      expect(upScale.json().plan).toBe('scale');
      expect(store.getOrgPolicyOrDefault('billing-org').maxPrivateRepos).toBe(10000);

      const cancel = await sendPolar('sub-3', {
        type: 'subscription.canceled',
        data: {
          id: 'sub_pro_1',
          status: 'canceled',
          metadata: { github_org: 'billing-org' }
        }
      });
      expect(cancel.statusCode).toBe(200);
      expect(cancel.json().plan).toBe('free');
      expect(store.getOrgPolicyOrDefault('billing-org').plan).toBe('free');
    } finally {
      await app.close();
    }
  });
});

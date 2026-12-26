import { createHmac } from 'node:crypto';
import { createServer, type Server } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import {
  buildSafeContentDisposition,
  exportComplianceFindingsCsv,
  sanitizeCsvCell
} from '../src/core/csv.js';
import { signGitHubPayload } from '../src/github/hmac.js';
import { decodePolarWebhookKey, verifyPolarWebhookSignature } from '../src/security/billing.js';
import { STRICT_DASHBOARD_CSP } from '../src/security/html.js';
import {
  isBlockedIp,
  safeFetchWithSsrfGuard,
  SsrfBlockedError,
  validateOutboundUrl
} from '../src/security/ssrf.js';
import { createCraGuardServer } from '../src/server/app.js';

describe('Security Hardening Regressions (CRAGuard Hub)', () => {
  const servers: Server[] = [];

  afterEach(async () => {
    for (const s of servers.splice(0)) {
      await new Promise<void>((resolve) => s.close(() => resolve()));
    }
  });

  it('locks GET / with 401 when CRAGUARD_API_KEY is set, leaks 0 telemetry, causes 0 DB pollution on GET, 0 innerHTML/onclick, and enforces strict CSP', async () => {
    const apiKey = 'cg_prod_secret_key_999';
    const { app, store } = createCraGuardServer({
      githubWebhookSecret: 'gh-sec',
      apiKey,
      defaultOrg: 'default-org',
      logLevel: 'silent'
    });

    try {
      store.ingestReleaseSnapshot({
        org: 'victim-eu',
        repoFullName: 'victim-eu/secret-banking-core',
        releaseTag: 'v9.9.9-internal',
        commitSha: 'deadbeef',
        isPrivateRepo: true,
        sbom: {
          bomFormat: 'CycloneDX',
          specVersion: '1.6',
          serialNumber: 'urn:uuid:44444444-4444-4444-8444-444444444444',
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

      // 1. Unauthenticated GET /?org=victim-eu MUST return 401 and leak ZERO data
      const unauth = await app.inject({ method: 'GET', url: '/?org=victim-eu' });
      expect(unauth.statusCode).toBe(401);
      expect(unauth.headers['content-security-policy']).toBe(STRICT_DASHBOARD_CSP);
      expect(unauth.body).not.toContain('secret-banking-core');
      expect(unauth.body).not.toContain('v9.9.9-internal');
      expect(unauth.body).not.toContain('pkg:npm/lodash@4.17.20');
      expect(unauth.body).not.toContain('innerHTML');
      expect(unauth.body).not.toMatch(/\sonclick\s*=/i);

      // 2. Unauthenticated GET /?org=spam-org-1 MUST NOT pollute org_policies
      const unauthSpam = await app.inject({ method: 'GET', url: '/?org=spam-org-1' });
      expect(unauthSpam.statusCode).toBe(401);
      expect(store.hasOrgPolicyRow('spam-org-1')).toBe(false);

      // 3. Authenticated read-only GETs MUST NOT pollute org_policies
      const authRoUi = await app.inject({
        method: 'GET',
        url: '/?org=ro-check-ui',
        headers: { authorization: `Bearer ${apiKey}` }
      });
      expect(authRoUi.statusCode).toBe(200);
      expect(store.hasOrgPolicyRow('ro-check-ui')).toBe(false);

      const authRoApi = await app.inject({
        method: 'GET',
        url: '/api/org/policy?org=ro-check-api',
        headers: { 'x-craguard-api-key': apiKey }
      });
      expect(authRoApi.statusCode).toBe(200);
      expect(store.hasOrgPolicyRow('ro-check-api')).toBe(false);

      // 4. Invalid org slug returns 400
      const badSlug = await app.inject({
        method: 'GET',
        url: '/?org=..%2Fevil-org',
        headers: { authorization: `Bearer ${apiKey}` }
      });
      expect(badSlug.statusCode).toBe(400);

      // 5. Authenticated GET /?org=victim-eu returns 200 with full UI, 0 innerHTML, 0 onclick
      const authVictim = await app.inject({
        method: 'GET',
        url: '/?org=victim-eu',
        headers: { authorization: `Bearer ${apiKey}` }
      });
      expect(authVictim.statusCode).toBe(200);
      expect(authVictim.body).toContain('victim-eu/secret-banking-core');
      expect(authVictim.body).not.toContain('innerHTML');
      expect(authVictim.body).not.toMatch(/\sonclick\s*=/i);

      // Verify /assets/dashboard.js also contains 0 innerHTML
      const jsAsset = await app.inject({ method: 'GET', url: '/assets/dashboard.js' });
      expect(jsAsset.statusCode).toBe(200);
      expect(jsAsset.body).not.toContain('innerHTML');
    } finally {
      await app.close();
    }
  });

  it('rejects self-upgrade / privileged fields on PUT /api/org/policy with 403 and blocks cross-org spoofing on POST /api/releases/ingest', async () => {
    const apiKey = 'cg_policy_key';
    const { app, store } = createCraGuardServer({
      githubWebhookSecret: 'gh-sec',
      apiKey,
      logLevel: 'silent'
    });

    try {
      const forbiddenAttempts = [
        { plan: 'scale' },
        { maxPrivateRepos: 9999 },
        { isEnterprise: true },
        { billingStatus: 'active' },
        { polarSubscriptionId: 'sub_fake' },
        { role: 'superadmin' }
      ];

      for (const payload of forbiddenAttempts) {
        const res = await app.inject({
          method: 'PUT',
          url: '/api/org/policy?org=attacker-org',
          headers: { authorization: `Bearer ${apiKey}` },
          payload
        });
        expect(res.statusCode).toBe(403);
      }

      // Unknown field returns 400
      const unknownField = await app.inject({
        method: 'PUT',
        url: '/api/org/policy?org=attacker-org',
        headers: { authorization: `Bearer ${apiKey}` },
        payload: { totallyUnknownField: 123 }
      });
      expect(unknownField.statusCode).toBe(400);

      // Plan remains strictly Free
      expect(store.getOrgPolicyOrDefault('attacker-org').plan).toBe('free');

      // Cross-org spoofing on POST /api/releases/ingest returns 403
      const spoof = await app.inject({
        method: 'POST',
        url: '/api/releases/ingest',
        headers: { authorization: `Bearer ${apiKey}` },
        payload: {
          org: 'victim-org',
          repo: 'attacker-org/evil-repo',
          releaseTag: 'v1.0.0',
          sbom: { bomFormat: 'CycloneDX', specVersion: '1.6', components: [] }
        }
      });
      expect(spoof.statusCode).toBe(403);

      // Cross-org IDOR isolation: org B cannot fetch org A's release SBOM, OpenVEX, ENISA draft, or mutate VEX
      const ingested = store.ingestReleaseSnapshot({
        org: 'tenant-alpha',
        repoFullName: 'tenant-alpha/core',
        releaseTag: 'v1.0.0',
        commitSha: 'aaaa1111',
        isPrivateRepo: true,
        sbom: {
          bomFormat: 'CycloneDX',
          specVersion: '1.6',
          components: [{ name: 'lodash', version: '4.17.20', purl: 'pkg:npm/lodash@4.17.20' }]
        }
      });
      const relId = ingested.release.id;
      const findId = ingested.newFindings[0]!.id;

      const crossSbom = await app.inject({
        method: 'GET',
        url: `/api/releases/${relId}/sbom?org=tenant-beta`,
        headers: { authorization: `Bearer ${apiKey}` }
      });
      expect(crossSbom.statusCode).toBe(404);

      const crossDraft = await app.inject({
        method: 'GET',
        url: `/api/enisa/draft/${findId}?org=tenant-beta`,
        headers: { authorization: `Bearer ${apiKey}` }
      });
      expect(crossDraft.statusCode).toBe(404);

      const crossVex = await app.inject({
        method: 'POST',
        url: `/api/findings/${findId}/vex?org=tenant-beta`,
        headers: { authorization: `Bearer ${apiKey}` },
        payload: { status: 'not_affected', justification: 'component_not_present' }
      });
      expect(crossVex.statusCode).toBe(404);
    } finally {
      await app.close();
    }
  });

  it('enforces strict Polar.sh whsec_<base64>, timestamp replay <=300s, 6-event subscription.* allowlist, incomplete block, and non-downgrade on missing product', async () => {
    expect(decodePolarWebhookKey('whsec_!!!bad-base64!!!')).toBeNull();
    expect(decodePolarWebhookKey('whsec_abc')).toBeNull();

    const rawKey = Buffer.from('craguard-strict-whsec-32bytekey!', 'utf8');
    const polarSecret = `whsec_${rawKey.toString('base64')}`;
    const nowSec = Math.floor(Date.now() / 1000);

    // Reject trailing garbage in timestamp
    const badTs = `${nowSec}xyz`;
    const sampleBody = Buffer.from('{"type":"subscription.active"}', 'utf8');
    const badTsSig = createHmac('sha256', rawKey)
      .update(`msg_1.${badTs}.${sampleBody.toString('utf8')}`)
      .digest('base64');
    expect(
      verifyPolarWebhookSignature({
        rawBody: sampleBody,
        secret: polarSecret,
        webhookId: 'msg_1',
        webhookTimestamp: badTs,
        webhookSignature: `v1,${badTsSig}`,
        nowSeconds: nowSec
      }).valid
    ).toBe(false);

    // Reject stale replay > 300s
    const oldTs = String(nowSec - 301);
    const oldSig = createHmac('sha256', rawKey)
      .update(`msg_old.${oldTs}.${sampleBody.toString('utf8')}`)
      .digest('base64');
    expect(
      verifyPolarWebhookSignature({
        rawBody: sampleBody,
        secret: polarSecret,
        webhookId: 'msg_old',
        webhookTimestamp: oldTs,
        webhookSignature: `v1,${oldSig}`,
        nowSeconds: nowSec
      }).valid
    ).toBe(false);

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
      // 1. Incomplete checkout MUST NOT upgrade free org to Scale
      const incomplete = await sendPolar('p-inc', {
        type: 'subscription.created',
        data: {
          id: 'sub_inc',
          status: 'incomplete',
          product: { name: 'Scale Unlimited' },
          metadata: { github_org: 'polar-sec-org' }
        }
      });
      expect(incomplete.statusCode).toBe(200);
      expect(incomplete.json().applied).toBe(false);
      expect(store.getOrgPolicyOrDefault('polar-sec-org').plan).toBe('free');

      // 2. Non-subscription event (benefit_grant.created / checkout.updated / order.created) MUST be ignored
      for (const nonSubType of ['benefit_grant.created', 'checkout.updated', 'order.created']) {
        const res = await sendPolar(`p-${nonSubType}`, {
          type: nonSubType,
          data: {
            id: 'obj_1',
            status: 'active',
            product: { name: 'Scale Unlimited' },
            metadata: { github_org: 'polar-sec-org' }
          }
        });
        expect(res.statusCode).toBe(200);
        expect(res.json().applied).toBe(false);
      }
      expect(store.getOrgPolicyOrDefault('polar-sec-org').plan).toBe('free');

      // 3. Valid subscription.active upgrades to Scale
      const active = await sendPolar('p-act', {
        type: 'subscription.active',
        data: {
          id: 'sub_scale',
          status: 'active',
          product: { name: 'CRAGuard Scale' },
          metadata: { github_org: 'polar-sec-org' }
        }
      });
      expect(active.statusCode).toBe(200);
      expect(active.json().plan).toBe('scale');

      // 4. Partial subscription.updated missing product MUST NOT downgrade Scale -> Free
      const partial = await sendPolar('p-part', {
        type: 'subscription.updated',
        data: {
          id: 'sub_scale',
          status: 'active',
          metadata: { github_org: 'polar-sec-org' }
        }
      });
      expect(partial.statusCode).toBe(200);
      expect(partial.json().applied).toBe(false);
      expect(store.getOrgPolicyOrDefault('polar-sec-org').plan).toBe('scale');

      // 5. Invalid github_org slug returns 400
      const badOrg = await sendPolar('p-bad-org', {
        type: 'subscription.active',
        data: {
          status: 'active',
          product: { name: 'Scale' },
          metadata: { github_org: '../evil\r\n<svg>' }
        }
      });
      expect(badOrg.statusCode).toBe(400);
    } finally {
      await app.close();
    }
  });

  it('blocks all SSRF vectors: private IPv4, hex/octal/uint32, IPv6/IPv4-mapped/NAT64, DNS rebind, HTTP 3xx redirects, and rejects SSRF in PUT /api/org/policy', async () => {
    const blockedLiterals = [
      '127.0.0.1',
      '10.0.0.1',
      '172.16.0.5',
      '192.168.1.10',
      '169.254.169.254',
      '100.64.0.1',
      '0x7f000001',
      '2130706433',
      '0177.0.0.1',
      '::1',
      '::',
      'fc00::1',
      'fd12:3456::1',
      'fe80::1%eth0',
      '::ffff:127.0.0.1',
      '::ffff:7f00:1',
      '::ffff:169.254.169.254',
      '::ffff:0:127.0.0.1',
      '64:ff9b::169.254.169.254',
      '64:ff9b:1::10.0.0.1',
      '2001::1',
      '2002:7f00:0001::1'
    ];
    for (const ip of blockedLiterals) {
      expect(isBlockedIp(ip), `Expected IP ${ip} to be blocked`).toBe(true);
    }
    expect(isBlockedIp('93.184.216.34')).toBe(false);
    expect(isBlockedIp('2606:2800:220:1:248:1893:25c8:1946')).toBe(false);

    const blockedUrls = [
      'http://hooks.webhook.example/webhook',
      'https://user:pass@hooks.webhook.example/webhook',
      'https://localhost/hook',
      'https://metadata.google.internal/computeMetadata/v1/',
      'https://169.254.169.254/latest/meta-data/',
      'https://[::ffff:127.0.0.1]/hook',
      'https://[64:ff9b::169.254.169.254]/hook'
    ];
    for (const url of blockedUrls) {
      await expect(validateOutboundUrl(url)).rejects.toThrow(SsrfBlockedError);
    }

    // DNS resolving to private IPv4-mapped IPv6 MUST be blocked
    await expect(
      validateOutboundUrl('https://rebind.attacker.example/hook', {
        dnsResolver: async () => [{ address: '::ffff:169.254.169.254', family: 6 }]
      })
    ).rejects.toThrow(SsrfBlockedError);

    // HTTP 3xx redirect to cloud metadata MUST be blocked by safeFetchWithSsrfGuard
    const redirector = createServer((_req, res) => {
      res.writeHead(302, { Location: 'http://169.254.169.254/latest/meta-data/' });
      res.end();
    });
    servers.push(redirector);
    await new Promise<void>((resolve) => redirector.listen(0, '127.0.0.1', resolve));
    const port = (redirector.address() as { port: number }).port;

    await expect(
      safeFetchWithSsrfGuard(`http://127.0.0.1:${port}/start`, {
        allowHttpForTests: true,
        allowLoopbackHostsForTests: ['127.0.0.1']
      })
    ).rejects.toThrow(SsrfBlockedError);

    // PUT /api/org/policy rejects SSRF alertWebhookUrl directly with 400 SSRF_BLOCKED
    const { app } = createCraGuardServer({
      githubWebhookSecret: 'gh-sec',
      apiKey: 'cg_ssrf_key',
      logLevel: 'silent'
    });
    try {
      const badHook = await app.inject({
        method: 'PUT',
        url: '/api/org/policy?org=ssrf-org',
        headers: { authorization: 'Bearer cg_ssrf_key' },
        payload: { alertWebhookUrl: 'https://[::ffff:127.0.0.1]/steal' }
      });
      expect(badHook.statusCode).toBe(400);
      expect(badHook.json().code).toBe('SSRF_BLOCKED');
    } finally {
      await app.close();
    }
  });

  it('neutralizes CSV Formula Injection (= + - @ \\t \\r \\n) and sanitizes Content-Disposition', async () => {
    const triggers = [
      '=cmd|\' /C calc\'!A0',
      '+SUM(1,2)',
      '-2+3',
      '@SUM(A1:A5)',
      '\t=1+1',
      '\r\n=IMPORTXML("http://evil")',
      '   =HYPERLINK("http://evil")'
    ];
    for (const payload of triggers) {
      const cell = sanitizeCsvCell(payload);
      expect(cell.startsWith('"\''), `Expected formula neutralization on ${JSON.stringify(payload)}, got ${cell}`).toBe(true);
      expect(cell).not.toMatch(/[\r\n]/);
    }

    const disposition = buildSafeContentDisposition('../../evil"\r\nX-Injected: 1', '2026-12-26', 'csv');
    expect(disposition).not.toMatch(/[\r\n]/);
    expect(disposition).not.toContain('..');
    expect(disposition).toMatch(/^attachment; filename="craguard-[A-Za-z0-9._-]+-2026-12-26\.csv"$/);

    // End-to-end CSV export check via HTTP route
    const { app, store } = createCraGuardServer({
      githubWebhookSecret: 'gh-sec',
      apiKey: 'cg_csv_key',
      logLevel: 'silent'
    });
    try {
      store.upsertAdvisory({
        id: 'OSV-CSV-INJ',
        cve: 'CVE-2026-00001',
        ecosystem: 'npm',
        packageName: 'evil-pkg',
        introduced: '0.0.0',
        fixed: '2.0.0',
        severity: 'HIGH',
        activelyExploited: true,
        cisaKev: true,
        summary: '=HYPERLINK("https://evil.example","Click")',
        publishedAt: '2026-12-26T00:00:00.000Z'
      });
      store.ingestReleaseSnapshot({
        org: 'csv-org',
        repoFullName: 'csv-org/app',
        releaseTag: 'v1.0.0',
        commitSha: '1234',
        isPrivateRepo: false,
        sbom: {
          bomFormat: 'CycloneDX',
          specVersion: '1.6',
          components: [{ name: 'evil-pkg', version: '1.0.0', purl: 'pkg:npm/evil-pkg@1.0.0' }]
        }
      });

      const csvRes = await app.inject({
        method: 'GET',
        url: '/api/export/csv?org=csv-org',
        headers: { authorization: `Bearer cg_csv_key` }
      });
      expect(csvRes.statusCode).toBe(200);
      expect(csvRes.headers['content-type']).toContain('text/csv');
      expect(csvRes.headers['content-disposition']).toMatch(/^attachment; filename="craguard-csv-org-\d{4}-\d{2}-\d{2}\.csv"$/);
      expect(csvRes.body).toContain('"\'=HYPERLINK(""https://evil.example"",""Click"")"');

      // Direct unit helper check
      const directCsv = exportComplianceFindingsCsv(store.listFindings('csv-org'));
      expect(directCsv).toContain('"\'=HYPERLINK');
    } finally {
      await app.close();
    }
  });

  it('Security Audit Regressions: preserves OpenVEX triage on re-ingest, blocks private-repo flag downgrade paywall bypass, deduplicates headerless webhooks, and strictly parses :id params', async () => {
    const apiKey = 'cg_audit133_key';
    const ghSecret = 'gh_audit133_sec';
    const rawPolarKey = Buffer.from('audit133-polar-strict-key-32byte', 'utf8');
    const polarSecret = `whsec_${rawPolarKey.toString('base64')}`;

    const { app, store } = createCraGuardServer({
      githubWebhookSecret: ghSecret,
      polarWebhookSecret: polarSecret,
      apiKey,
      logLevel: 'silent'
    });

    const vulnSbom = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      serialNumber: 'urn:uuid:55555555-5555-4555-8555-555555555555',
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
    };

    try {
      // --- Regression: Re-ingesting same releaseTag MUST preserve human OpenVEX triage ---
      const ing1 = await app.inject({
        method: 'POST',
        url: '/api/releases/ingest',
        headers: { authorization: `Bearer ${apiKey}` },
        payload: {
          repo: 'eu-maker/firmware',
          releaseTag: 'v1.0.0',
          commitSha: 'aaa111',
          isPrivateRepo: false,
          sbom: vulnSbom
        }
      });
      expect(ing1.statusCode).toBe(201);
      const releaseId = ing1.json().release.id as number;
      const findingId = ing1.json().findings[0].id as number;

      const triage = await app.inject({
        method: 'POST',
        url: `/api/findings/${findingId}/vex?org=eu-maker`,
        headers: { authorization: `Bearer ${apiKey}` },
        payload: {
          status: 'not_affected',
          justification: 'vulnerable_code_not_in_execute_path',
          notes: 'Template compiler disabled in firmware.'
        }
      });
      expect(triage.statusCode).toBe(200);

      // Re-ingest exact same releaseTag v1.0.0 (e.g. CI re-run or release edited)
      const ing2 = await app.inject({
        method: 'POST',
        url: '/api/releases/ingest',
        headers: { authorization: `Bearer ${apiKey}` },
        payload: {
          repo: 'eu-maker/firmware',
          releaseTag: 'v1.0.0',
          commitSha: 'aaa111',
          isPrivateRepo: false,
          sbom: vulnSbom
        }
      });
      expect(ing2.statusCode).toBe(201);

      const vexAfterReingest = await app.inject({
        method: 'GET',
        url: `/api/releases/${releaseId}/openvex?org=eu-maker`,
        headers: { authorization: `Bearer ${apiKey}` }
      });
      expect(vexAfterReingest.statusCode).toBe(200);
      expect(vexAfterReingest.json().statements[0].status).toBe('not_affected');
      expect(vexAfterReingest.json().statements[0].justification).toBe(
        'vulnerable_code_not_in_execute_path'
      );

      // --- Regression: /api/releases/ingest with isPrivateRepo:false MUST NOT downgrade private repo ---
      const privWebhookBody = Buffer.from(
        JSON.stringify({
          action: 'published',
          repository: { full_name: 'paywall-org/secret-one', private: true },
          release: { tag_name: 'v1.0.0', target_commitish: 'main' }
        }),
        'utf8'
      );
      const wh1 = await app.inject({
        method: 'POST',
        url: '/webhooks/github',
        headers: {
          'content-type': 'application/json',
          'x-github-event': 'release',
          'x-github-delivery': 'pw-fix-1',
          'x-hub-signature-256': signGitHubPayload(privWebhookBody, ghSecret)
        },
        payload: privWebhookBody
      });
      expect(wh1.statusCode).toBe(200);
      expect(store.countPrivateReposTracked('paywall-org')).toBe(1);

      // Action calls /api/releases/ingest without GITHUB_REPOSITORY_VISIBILITY -> isPrivateRepo: false
      const actionIngest = await app.inject({
        method: 'POST',
        url: '/api/releases/ingest',
        headers: { authorization: `Bearer ${apiKey}` },
        payload: {
          repo: 'paywall-org/secret-one',
          releaseTag: 'v1.0.1',
          isPrivateRepo: false,
          sbom: vulnSbom
        }
      });
      expect(actionIngest.statusCode).toBe(201);
      // Private repo count MUST STILL BE 1!
      expect(store.countPrivateReposTracked('paywall-org')).toBe(1);

      // 2nd private repo MUST STILL BE BLOCKED on Free tier!
      const secondPriv = await app.inject({
        method: 'POST',
        url: '/api/releases/ingest',
        headers: { authorization: `Bearer ${apiKey}` },
        payload: {
          repo: 'paywall-org/secret-two',
          releaseTag: 'v1.0.0',
          isPrivateRepo: true,
          sbom: vulnSbom
        }
      });
      expect(secondPriv.statusCode).toBe(402);
      expect(secondPriv.json().planLimitExceeded).toBe(true);

      // --- Regression: Headerless webhook dedup + strict /^\d+$/ path param validation ---
      const headerlessGhBody = Buffer.from(
        JSON.stringify({
          action: 'published',
          repository: { full_name: 'dedup-org/public-app', private: false },
          release: { tag_name: 'v2.0.0', target_commitish: 'main' }
        }),
        'utf8'
      );
      const ghSig = signGitHubPayload(headerlessGhBody, ghSecret);

      const firstNoHdr = await app.inject({
        method: 'POST',
        url: '/webhooks/github',
        headers: {
          'content-type': 'application/json',
          'x-github-event': 'release',
          'x-hub-signature-256': ghSig
        },
        payload: headerlessGhBody
      });
      expect(firstNoHdr.statusCode).toBe(200);
      expect(firstNoHdr.json().duplicate).toBeUndefined();

      const replayNoHdr = await app.inject({
        method: 'POST',
        url: '/webhooks/github',
        headers: {
          'content-type': 'application/json',
          'x-github-event': 'release',
          'x-hub-signature-256': ghSig
        },
        payload: headerlessGhBody
      });
      expect(replayNoHdr.statusCode).toBe(200);
      expect(replayNoHdr.json().duplicate).toBe(true);

      // Polar legacy signature without webhook-id also deduplicates via sha256(rawBody)
      const polarBody = JSON.stringify({
        type: 'subscription.active',
        data: {
          id: 'sub_leg_1',
          status: 'active',
          product: { name: 'CRAGuard Pro Org' },
          metadata: { github_org: 'dedup-org' }
        }
      });
      const polarLegacySig = `sha256=${createHmac('sha256', rawPolarKey).update(polarBody).digest('hex')}`;
      const pFirst = await app.inject({
        method: 'POST',
        url: '/webhooks/polar',
        headers: {
          'content-type': 'application/json',
          'x-polar-signature-256': polarLegacySig
        },
        payload: polarBody
      });
      expect(pFirst.statusCode).toBe(200);
      expect(pFirst.json().applied).toBe(true);

      const pReplay = await app.inject({
        method: 'POST',
        url: '/webhooks/polar',
        headers: {
          'content-type': 'application/json',
          'x-polar-signature-256': polarLegacySig
        },
        payload: polarBody
      });
      expect(pReplay.statusCode).toBe(200);
      expect(pReplay.json().duplicate).toBe(true);

      // Strict /^\d+$/ path params reject trailing garbage like "1abc" with 400
      const badSbomId = await app.inject({
        method: 'GET',
        url: `/api/releases/${releaseId}abc/sbom?org=eu-maker`,
        headers: { authorization: `Bearer ${apiKey}` }
      });
      expect(badSbomId.statusCode).toBe(400);

      const badVexId = await app.inject({
        method: 'GET',
        url: `/api/releases/${releaseId}abc/openvex?org=eu-maker`,
        headers: { authorization: `Bearer ${apiKey}` }
      });
      expect(badVexId.statusCode).toBe(400);

      const badFindVex = await app.inject({
        method: 'POST',
        url: `/api/findings/${findingId}xyz/vex?org=eu-maker`,
        headers: { authorization: `Bearer ${apiKey}` },
        payload: { status: 'fixed' }
      });
      expect(badFindVex.statusCode).toBe(400);

      const badDraftId = await app.inject({
        method: 'GET',
        url: `/api/enisa/draft/${findingId}xyz?org=eu-maker`,
        headers: { authorization: `Bearer ${apiKey}` }
      });
      expect(badDraftId.statusCode).toBe(400);
    } finally {
      await app.close();
    }
  });
});

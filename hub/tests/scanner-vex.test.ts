import { createServer, type Server } from 'node:http';
import { afterEach, describe, expect, it } from 'vitest';
import { OPENVEX_CONTEXT_URL } from '../src/core/scanner.js';
import { createCraGuardServer } from '../src/server/app.js';

describe('Continuous Post-Release Monitoring & OpenVEX v0.2.0 Lifecycle', () => {
  const servers: Server[] = [];

  afterEach(async () => {
    for (const s of servers.splice(0)) {
      await new Promise<void>((resolve) => s.close(() => resolve()));
    }
  });

  it('catches newly disclosed CISA KEV affecting a historical release months after shipping and dispatches 24h alert', async () => {
    const receivedAlerts: Record<string, unknown>[] = [];
    const alertSink = createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => {
        body += String(chunk);
      });
      req.on('end', () => {
        receivedAlerts.push(JSON.parse(body) as Record<string, unknown>);
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end('{"ok":true}');
      });
    });
    servers.push(alertSink);
    await new Promise<void>((resolve) => alertSink.listen(0, '127.0.0.1', resolve));
    const port = (alertSink.address() as { port: number }).port;

    const apiKey = 'cg_monitor_key';
    const { app } = createCraGuardServer({
      githubWebhookSecret: 'gh-sec',
      apiKey,
      logLevel: 'silent',
      alertOptions: {
        allowHttpForTests: true,
        allowLoopbackHostsForTests: ['127.0.0.1']
      }
    });

    try {
      // 1. Configure org alert webhook
      const policyRes = await app.inject({
        method: 'PUT',
        url: '/api/org/policy?org=postrel-org',
        headers: { authorization: `Bearer ${apiKey}` },
        payload: {
          manufacturerName: 'PostRel SaaS BV',
          csirtMemberState: 'NL',
          alertWebhookUrl: `http://127.0.0.1:${port}/cra-alert`,
          alertProvider: 'json',
          enisa24hAutoAlert: true
        }
      });
      expect(policyRes.statusCode).toBe(200);

      // 2. Ship release v1.0.0 with clean dependency (fastify 5.7.4 has 0 advisories at release time)
      const ingestRes = await app.inject({
        method: 'POST',
        url: '/api/releases/ingest',
        headers: { authorization: `Bearer ${apiKey}` },
        payload: {
          repo: 'postrel-org/gateway',
          releaseTag: 'v1.0.0',
          commitSha: '1111aaaa',
          isPrivateRepo: false,
          releasedAt: '2026-09-15T00:00:00.000Z',
          sbom: {
            bomFormat: 'CycloneDX',
            specVersion: '1.6',
            serialNumber: 'urn:uuid:22222222-2222-4222-8222-222222222222',
            version: 1,
            components: [
              {
                type: 'library',
                name: 'fastify',
                version: '5.7.4',
                purl: 'pkg:npm/fastify@5.7.4',
                hashes: []
              }
            ]
          }
        }
      });
      expect(ingestRes.statusCode).toBe(201);
      expect(ingestRes.json().findings).toHaveLength(0);
      expect(ingestRes.json().enisa24hRequired).toBe(false);
      const releaseId = ingestRes.json().release.id as number;

      // 3. Months later, a zero-day CISA KEV advisory hits fastify < 5.8.0!
      const advRes = await app.inject({
        method: 'POST',
        url: '/api/advisories',
        headers: { authorization: `Bearer ${apiKey}` },
        payload: {
          id: 'OSV-2026-9999',
          cve: 'CVE-2026-88888',
          ecosystem: 'npm',
          packageName: 'fastify',
          introduced: '5.0.0',
          fixed: '5.8.0',
          severity: 'CRITICAL',
          activelyExploited: true,
          cisaKev: true,
          summary: 'Post-release zero-day KEV in fastify < 5.8.0'
        }
      });
      expect(advRes.statusCode).toBe(201);

      // 4. Trigger Continuous Post-Release Monitor scan across all stored historical releases
      const scanRes = await app.inject({
        method: 'POST',
        url: '/api/monitor/scan?org=postrel-org',
        headers: { authorization: `Bearer ${apiKey}` },
        payload: { detectedAt: '2026-12-26T00:00:00.000Z' }
      });
      expect(scanRes.statusCode).toBe(200);
      const scanJson = scanRes.json();
      expect(scanJson.releasesScanned).toBe(1);
      expect(scanJson.newlyDetectedCount).toBe(1);
      expect(scanJson.enisa24hAlertsTriggered).toBe(1);
      expect(receivedAlerts).toHaveLength(1);
      expect(receivedAlerts[0]?.cve).toBe('CVE-2026-88888');
      expect(receivedAlerts[0]?.releaseTag).toBe('v1.0.0');

      const findingId = scanJson.newlyDetectedFindings[0].id as number;

      // 5. Update OpenVEX statement to not_affected with valid justification and verify updated OpenVEX v0.2.0 doc
      const vexUpdate = await app.inject({
        method: 'POST',
        url: `/api/findings/${findingId}/vex?org=postrel-org`,
        headers: { authorization: `Bearer ${apiKey}` },
        payload: {
          status: 'not_affected',
          justification: 'vulnerable_code_not_in_execute_path',
          notes: 'Vulnerable HTTP/3 parser disabled in gateway configuration.'
        }
      });
      expect(vexUpdate.statusCode).toBe(200);
      expect(vexUpdate.json().finding.vexStatus).toBe('not_affected');

      const vexDocRes = await app.inject({
        method: 'GET',
        url: `/api/releases/${releaseId}/openvex?org=postrel-org`,
        headers: { authorization: `Bearer ${apiKey}` }
      });
      expect(vexDocRes.statusCode).toBe(200);
      const vexDoc = vexDocRes.json();
      expect(vexDoc['@context']).toBe(OPENVEX_CONTEXT_URL);
      expect(vexDoc.statements).toHaveLength(1);
      expect(vexDoc.statements[0].status).toBe('not_affected');
      expect(vexDoc.statements[0].justification).toBe('vulnerable_code_not_in_execute_path');

      // 6. Verify stored CycloneDX 1.6 SBOM retrieval
      const sbomDocRes = await app.inject({
        method: 'GET',
        url: `/api/releases/${releaseId}/sbom?org=postrel-org`,
        headers: { authorization: `Bearer ${apiKey}` }
      });
      expect(sbomDocRes.statusCode).toBe(200);
      expect(sbomDocRes.json().bomFormat).toBe('CycloneDX');
      expect(sbomDocRes.json().specVersion).toBe('1.6');
    } finally {
      await app.close();
    }
  });
});

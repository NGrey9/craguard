import { describe, expect, it } from 'vitest';
import {
  buildEnisaEarlyWarningDraft,
  computeCraSlaClock,
  ENISA_LEGAL_DISCLAIMER,
  renderEnisaDraftMarkdown
} from '../src/core/sla.js';
import { createCraGuardServer } from '../src/server/app.js';

describe('EU CRA Article 14 SLA Clock & ENISA CSIRT Draft Generator', () => {
  it('computes exact 24h Early Warning, 72h Notification, and 14d Final Report deadlines', () => {
    const detectedAt = '2026-09-11T08:00:00.000Z';

    const t0 = computeCraSlaClock({
      detectedAt,
      activelyExploited: true,
      now: new Date('2026-09-11T08:00:00.000Z')
    });
    expect(t0.earlyWarning24hDeadline).toBe('2026-09-12T08:00:00.000Z');
    expect(t0.vulnerabilityNotification72hDeadline).toBe('2026-09-14T08:00:00.000Z');
    expect(t0.finalReport14dDeadline).toBe('2026-09-25T08:00:00.000Z');
    expect(t0.earlyWarningRemainingSeconds).toBe(86400);
    expect(t0.vulnerabilityNotificationRemainingSeconds).toBe(259200);
    expect(t0.finalReportRemainingSeconds).toBe(1209600);
    expect(t0.enisa24hRequired).toBe(true);
    expect(t0.urgency).toBe('ACTIVE_24H_WINDOW');

    const t20 = computeCraSlaClock({
      detectedAt,
      activelyExploited: true,
      now: new Date('2026-09-12T04:00:00.000Z')
    });
    expect(t20.urgency).toBe('CRITICAL_UNDER_6H');

    const t26 = computeCraSlaClock({
      detectedAt,
      activelyExploited: true,
      now: new Date('2026-09-12T10:00:00.000Z')
    });
    expect(t26.urgency).toBe('BREACHED_24H');
    expect(t26.earlyWarningRemainingSeconds).toBe(-7200);

    const mitigated = computeCraSlaClock({
      detectedAt,
      activelyExploited: true,
      vexStatus: 'not_affected',
      now: new Date('2026-09-11T09:00:00.000Z')
    });
    expect(mitigated.enisa24hRequired).toBe(false);
    expect(mitigated.urgency).toBe('MITIGATED');
  });

  it('serves ENISA CSIRT Early Warning Draft in JSON and Markdown with mandatory legal disclaimer', async () => {
    const apiKey = 'cg_enisa_test_key';
    const { app, store } = createCraGuardServer({
      githubWebhookSecret: 'gh-sec',
      apiKey,
      logLevel: 'silent'
    });

    try {
      store.updateOrgPolicy('eu-acme', {
        manufacturerName: 'EU Acme Robotics GmbH',
        csirtMemberState: 'DE',
        securityContactEmail: 'psirt@eu-acme.example'
      });

      const ingested = store.ingestReleaseSnapshot({
        org: 'eu-acme',
        repoFullName: 'eu-acme/robot-controller',
        releaseTag: 'v3.1.0',
        commitSha: 'deadbeef1234',
        isPrivateRepo: true,
        sbom: {
          bomFormat: 'CycloneDX',
          specVersion: '1.6',
          serialNumber: 'urn:uuid:11111111-1111-4111-8111-111111111111',
          version: 1,
          components: [
            {
              type: 'library',
              name: 'rustls',
              version: '0.23.4',
              purl: 'pkg:cargo/rustls@0.23.4',
              hashes: [{ alg: 'SHA-256', content: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad' }]
            }
          ]
        }
      });

      expect(ingested.newFindings).toHaveLength(1);
      const findingId = ingested.newFindings[0]!.id;

      // JSON draft via API
      const jsonRes = await app.inject({
        method: 'GET',
        url: `/api/enisa/draft/${findingId}?org=eu-acme&format=json`,
        headers: { authorization: `Bearer ${apiKey}` }
      });
      expect(jsonRes.statusCode).toBe(200);
      const payload = jsonRes.json();
      expect(payload.ok).toBe(true);
      expect(payload.draft.humanSubmissionRequired).toBe(true);
      expect(payload.draft.legalDisclaimer).toBe(ENISA_LEGAL_DISCLAIMER);
      expect(payload.draft.organization.manufacturerName).toBe('EU Acme Robotics GmbH');
      expect(payload.draft.organization.csirtMemberState).toBe('DE');
      expect(payload.draft.vulnerability.cve).toBe('CVE-2024-32650');
      expect(payload.draft.craArticle14Sla.enisa24hRequired).toBe(true);

      // Markdown draft via API
      const mdRes = await app.inject({
        method: 'GET',
        url: `/api/enisa/draft/${findingId}?org=eu-acme&format=markdown`,
        headers: { authorization: `Bearer ${apiKey}` }
      });
      expect(mdRes.statusCode).toBe(200);
      expect(mdRes.headers['content-type']).toContain('text/markdown');
      expect(mdRes.headers['content-disposition']).toMatch(/^attachment; filename="craguard-eu-acme-finding-\d+-\d{4}-\d{2}-\d{2}\.md"$/);
      expect(mdRes.body).toContain('HUMAN SUBMISSION REQUIRED');
      expect(mdRes.body).toContain('EU Acme Robotics GmbH');
      expect(mdRes.body).toContain('CVE-2024-32650');

      // Direct unit check on renderEnisaDraftMarkdown
      const directDraft = buildEnisaEarlyWarningDraft({
        policy: store.getOrgPolicyOrDefault('eu-acme'),
        release: ingested.release,
        finding: ingested.newFindings[0]!
      });
      const rendered = renderEnisaDraftMarkdown(directDraft);
      expect(rendered).toContain('Stage 1 — 24h Early Warning Deadline');
      expect(rendered).toContain('Stage 2 — 72h Vulnerability Notification Deadline');
      expect(rendered).toContain('Stage 3 — 14d Final Report Deadline');
    } finally {
      await app.close();
    }
  });
});

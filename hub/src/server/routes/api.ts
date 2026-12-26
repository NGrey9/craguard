import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import {
  buildSafeContentDisposition,
  exportComplianceFindingsCsv
} from '../../core/csv.js';
import {
  buildEnisaEarlyWarningDraft,
  computeCraSlaClock,
  renderEnisaDraftMarkdown
} from '../../core/sla.js';
import type { ComplianceStore } from '../../core/store.js';
import type { EcosystemType, VexJustification, VexStatus } from '../../core/types.js';
import { dispatchCraAlertWebhook, type SendAlertOptions } from '../../github/alerts.js';
import {
  assertSafeGitHubSegment,
  assertSafeReleaseTag,
  GitHubValidationError,
  parseRepoFullName
} from '../../github/validation.js';
import { authorizeApiRequest } from '../../security/auth.js';
import {
  PLAN_ENTITLEMENTS,
  validatePolicyUpdatePayload
} from '../../security/billing.js';
import { redactWebhookUrl } from '../../security/html.js';
import { SsrfBlockedError, validateOutboundUrl } from '../../security/ssrf.js';

export interface ApiRoutesDeps {
  readonly store: ComplianceStore;
  readonly apiKey: string;
  readonly defaultOrg: string;
  readonly alertOptions?: SendAlertOptions;
}

const VALID_VEX_STATUSES = new Set<VexStatus>([
  'affected',
  'not_affected',
  'fixed',
  'under_investigation'
]);

const VALID_VEX_JUSTIFICATIONS = new Set<VexJustification>([
  'component_not_present',
  'vulnerable_code_not_present',
  'vulnerable_code_not_in_execute_path',
  'vulnerable_code_cannot_be_controlled_by_adversary',
  'inline_mitigations_already_exist'
]);

const STRICT_POSITIVE_INT_RE = /^\d+$/;

function parsePositiveIntParam(raw: string | undefined): number | null {
  if (!raw || !STRICT_POSITIVE_INT_RE.test(raw)) return null;
  const n = Number.parseInt(raw, 10);
  if (!Number.isSafeInteger(n) || n <= 0) return null;
  return n;
}

function resolveOrgQuery(
  request: FastifyRequest,
  defaultOrg: string
): { ok: true; org: string } | { ok: false; error: string } {
  const query = (request.query ?? {}) as Record<string, unknown>;
  if (query.org === undefined || query.org === null || String(query.org).trim() === '') {
    return { ok: true, org: defaultOrg };
  }
  if (typeof query.org !== 'string') {
    return { ok: false, error: 'Invalid org query parameter.' };
  }
  try {
    return { ok: true, org: assertSafeGitHubSegment(query.org.trim(), 'owner') };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof GitHubValidationError ? err.message : 'Invalid org slug.'
    };
  }
}

export function registerApiRoutes(app: FastifyInstance, deps: ApiRoutesDeps): void {
  const { store, apiKey, defaultOrg, alertOptions } = deps;

  app.get('/healthz', async () => ({
    ok: true,
    service: 'craguard-hub',
    version: '1.0.0',
    craArticle14Effective: '2026-09-11'
  }));

  const requireAuth = (request: FastifyRequest, reply: FastifyReply): boolean => {
    if (!authorizeApiRequest(request, apiKey)) {
      void reply.code(401).send({ ok: false, error: 'Unauthorized: valid API key required.' });
      return false;
    }
    return true;
  };

  // Pure read-only org dashboard JSON (0 DB pollution)
  app.get('/api/dashboard', async (request, reply) => {
    if (!requireAuth(request, reply)) return;
    const orgRes = resolveOrgQuery(request, defaultOrg);
    if (!orgRes.ok) return reply.code(400).send({ ok: false, error: orgRes.error });

    const now = new Date();
    const policy = store.getOrgPolicyOrDefault(orgRes.org);
    const releases = store.listReleaseSnapshots(orgRes.org, 50);
    const findings = store.listFindings(orgRes.org, 100);
    const auditLogs = store.listAuditLogs(orgRes.org, 30);

    const enrichedFindings = findings.map((f) => ({
      ...f,
      sla: computeCraSlaClock({
        detectedAt: f.detectedAt,
        activelyExploited: f.activelyExploited,
        vexStatus: f.vexStatus,
        now
      })
    }));

    const activeEnisa24hCount = enrichedFindings.filter((f) => f.sla.enisa24hRequired).length;

    return reply.code(200).send({
      ok: true,
      org: orgRes.org,
      policy: {
        ...policy,
        planLabel: PLAN_ENTITLEMENTS[policy.plan].label,
        alertWebhookUrl: redactWebhookUrl(policy.alertWebhookUrl)
      },
      summary: {
        releasesMonitored: releases.length,
        privateReposTracked: store.countPrivateReposTracked(orgRes.org),
        maxPrivateRepos: policy.maxPrivateRepos,
        totalFindings: enrichedFindings.length,
        activeEnisa24hCount
      },
      releases: releases.map((r) => ({
        id: r.id,
        repoFullName: r.repoFullName,
        releaseTag: r.releaseTag,
        commitSha: r.commitSha,
        isPrivateRepo: r.isPrivateRepo,
        sbomSerialNumber: r.sbomSerialNumber,
        sbomSpecVersion: r.sbomSpecVersion,
        componentCount: r.componentCount,
        sbomSha256: r.sbomSha256,
        releasedAt: r.releasedAt
      })),
      findings: enrichedFindings,
      auditLogs
    });
  });

  // Pure read-only GET org policy (0 DB pollution)
  app.get('/api/org/policy', async (request, reply) => {
    if (!requireAuth(request, reply)) return;
    const orgRes = resolveOrgQuery(request, defaultOrg);
    if (!orgRes.ok) return reply.code(400).send({ ok: false, error: orgRes.error });

    const policy = store.getOrgPolicyOrDefault(orgRes.org);
    return reply.code(200).send({
      ok: true,
      org: orgRes.org,
      policy: {
        ...policy,
        planLabel: PLAN_ENTITLEMENTS[policy.plan].label,
        alertWebhookUrl: redactWebhookUrl(policy.alertWebhookUrl)
      }
    });
  });

  // Strictly whitelisted PUT org policy (403 on forbidden billing/privileged fields + SSRF check on webhook URL)
  app.put('/api/org/policy', async (request, reply) => {
    if (!requireAuth(request, reply)) return;
    const orgRes = resolveOrgQuery(request, defaultOrg);
    if (!orgRes.ok) return reply.code(400).send({ ok: false, error: orgRes.error });

    const validation = validatePolicyUpdatePayload(request.body);
    if (!validation.ok) {
      if (validation.statusCode === 403) {
        store.appendAuditLog(orgRes.org, 'FORBIDDEN_POLICY_FIELD_ATTEMPT', null, {
          forbiddenKeys: validation.forbiddenKeys ?? []
        });
      }
      return reply.code(validation.statusCode).send({ ok: false, error: validation.error });
    }

    // Validate alertWebhookUrl against SSRF BEFORE persisting
    if (validation.patch.alertWebhookUrl) {
      try {
        await validateOutboundUrl(validation.patch.alertWebhookUrl, alertOptions);
      } catch (err) {
        const msg = err instanceof SsrfBlockedError ? err.message : 'Blocked alertWebhookUrl.';
        store.appendAuditLog(orgRes.org, 'SSRF_WEBHOOK_URL_BLOCKED', null, { reason: msg });
        return reply.code(400).send({ ok: false, code: 'SSRF_BLOCKED', error: msg });
      }
    }

    const updated = store.updateOrgPolicy(orgRes.org, validation.patch);
    return reply.code(200).send({
      ok: true,
      org: orgRes.org,
      policy: {
        ...updated,
        planLabel: PLAN_ENTITLEMENTS[updated.plan].label,
        alertWebhookUrl: redactWebhookUrl(updated.alertWebhookUrl)
      }
    });
  });

  // Ingest CycloneDX 1.6 SBOM snapshot (from Companion GitHub Action or CLI) with cross-org spoofing guard
  app.post('/api/releases/ingest', async (request, reply) => {
    if (!requireAuth(request, reply)) return;

    const body = (request.body ?? {}) as Record<string, unknown>;
    const repoRaw = typeof body.repo === 'string' ? body.repo : '';
    const releaseTagRaw = typeof body.releaseTag === 'string' ? body.releaseTag : '';
    if (!repoRaw || !releaseTagRaw || !body.sbom) {
      return reply.code(400).send({
        ok: false,
        error: 'Fields "repo", "releaseTag", and "sbom" (CycloneDX 1.6) are required.'
      });
    }

    let parsedRepo: { owner: string; repo: string; fullName: string };
    let releaseTag: string;
    try {
      parsedRepo = parseRepoFullName(repoRaw);
      releaseTag = assertSafeReleaseTag(releaseTagRaw);
    } catch (err) {
      return reply.code(400).send({
        ok: false,
        error: err instanceof GitHubValidationError ? err.message : 'Invalid repo or releaseTag.'
      });
    }

    // Cross-org spoofing protection: caller MUST NOT pass a mismatched org against repo owner
    if (body.org !== undefined && body.org !== null && String(body.org).trim() !== '') {
      if (typeof body.org !== 'string') {
        return reply.code(400).send({ ok: false, error: 'Field "org" must be a string.' });
      }
      if (body.org.trim().toLowerCase() !== parsedRepo.owner.toLowerCase()) {
        return reply.code(403).send({
          ok: false,
          error: 'Forbidden: org does not match repository owner (cross-org spoofing blocked).'
        });
      }
    }

    const org = parsedRepo.owner;
    const isPrivateRepo = body.isPrivateRepo === true;
    const quota = store.checkAndRegisterRepoQuota({
      org,
      repoFullName: parsedRepo.fullName,
      isPrivateRepo
    });

    if (!quota.allowed) {
      return reply.code(402).send({
        ok: false,
        planLimitExceeded: true,
        upgradeRequired: true,
        maxPrivateRepos: quota.maxPrivateRepos,
        trackedPrivateRepos: quota.trackedPrivateRepos,
        error: `Free/current plan limit of ${quota.maxPrivateRepos} private repo(s) reached. Upgrade via Polar.sh.`
      });
    }

    const commitSha =
      typeof body.commitSha === 'string' && body.commitSha.trim()
        ? body.commitSha.trim().slice(0, 64)
        : 'unknown';

    if (body.releasedAt !== undefined && (typeof body.releasedAt !== 'string' || !Number.isFinite(Date.parse(body.releasedAt)))) {
      return reply.code(400).send({ ok: false, error: 'Field "releasedAt" must be a valid ISO-8601 date.' });
    }
    if (body.detectedAt !== undefined && (typeof body.detectedAt !== 'string' || !Number.isFinite(Date.parse(body.detectedAt)))) {
      return reply.code(400).send({ ok: false, error: 'Field "detectedAt" must be a valid ISO-8601 date.' });
    }

    let ingested;
    try {
      ingested = store.ingestReleaseSnapshot({
        org,
        repoFullName: parsedRepo.fullName,
        releaseTag,
        commitSha,
        isPrivateRepo,
        sbom: body.sbom,
        releasedAt: typeof body.releasedAt === 'string' ? new Date(body.releasedAt).toISOString() : undefined,
        detectedAt: typeof body.detectedAt === 'string' ? new Date(body.detectedAt).toISOString() : undefined
      });
    } catch (err) {
      return reply.code(400).send({
        ok: false,
        error: err instanceof Error ? err.message : 'Invalid CycloneDX SBOM payload.'
      });
    }

    const policy = store.getOrgPolicyOrDefault(org);
    const alerts = [];
    if (policy.alertWebhookUrl && policy.enisa24hAutoAlert) {
      for (const f of ingested.newFindings) {
        if (f.activelyExploited || policy.notifyNonKev) {
          const res = await dispatchCraAlertWebhook({
            webhookUrl: policy.alertWebhookUrl,
            provider: policy.alertProvider,
            org,
            finding: f,
            options: alertOptions
          });
          alerts.push({ findingId: f.id, ...res });
        }
      }
    }

    const now = new Date();
    const findingsWithSla = ingested.allFindings.map((f) => ({
      ...f,
      sla: computeCraSlaClock({
        detectedAt: f.detectedAt,
        activelyExploited: f.activelyExploited,
        vexStatus: f.vexStatus,
        now
      })
    }));

    return reply.code(201).send({
      ok: true,
      org,
      release: {
        id: ingested.release.id,
        repoFullName: ingested.release.repoFullName,
        releaseTag: ingested.release.releaseTag,
        sbomSerialNumber: ingested.release.sbomSerialNumber,
        sbomSpecVersion: ingested.release.sbomSpecVersion,
        componentCount: ingested.release.componentCount,
        sbomSha256: ingested.release.sbomSha256
      },
      findings: findingsWithSla,
      enisa24hRequired: findingsWithSla.some((f) => f.sla.enisa24hRequired),
      alertsDispatched: alerts
    });
  });

  app.get('/api/releases', async (request, reply) => {
    if (!requireAuth(request, reply)) return;
    const orgRes = resolveOrgQuery(request, defaultOrg);
    if (!orgRes.ok) return reply.code(400).send({ ok: false, error: orgRes.error });

    const releases = store.listReleaseSnapshots(orgRes.org, 100);
    return reply.code(200).send({
      ok: true,
      org: orgRes.org,
      releases: releases.map((r) => ({
        id: r.id,
        repoFullName: r.repoFullName,
        releaseTag: r.releaseTag,
        commitSha: r.commitSha,
        isPrivateRepo: r.isPrivateRepo,
        sbomSerialNumber: r.sbomSerialNumber,
        sbomSpecVersion: r.sbomSpecVersion,
        componentCount: r.componentCount,
        sbomSha256: r.sbomSha256,
        releasedAt: r.releasedAt
      }))
    });
  });

  app.get('/api/releases/:id/sbom', async (request, reply) => {
    if (!requireAuth(request, reply)) return;
    const orgRes = resolveOrgQuery(request, defaultOrg);
    if (!orgRes.ok) return reply.code(400).send({ ok: false, error: orgRes.error });
    const params = request.params as { id?: string };
    const id = parsePositiveIntParam(params.id);
    if (id === null) {
      return reply.code(400).send({ ok: false, error: 'Invalid release ID.' });
    }
    const rel = store.getReleaseSnapshotById(orgRes.org, id);
    if (!rel) return reply.code(404).send({ ok: false, error: 'Release snapshot not found.' });
    return reply
      .code(200)
      .header('Content-Type', 'application/vnd.cyclonedx+json; charset=utf-8')
      .send(rel.sbomJson);
  });

  app.get('/api/releases/:id/openvex', async (request, reply) => {
    if (!requireAuth(request, reply)) return;
    const orgRes = resolveOrgQuery(request, defaultOrg);
    if (!orgRes.ok) return reply.code(400).send({ ok: false, error: orgRes.error });
    const params = request.params as { id?: string };
    const id = parsePositiveIntParam(params.id);
    if (id === null) {
      return reply.code(400).send({ ok: false, error: 'Invalid release ID.' });
    }
    const rel = store.getReleaseSnapshotById(orgRes.org, id);
    if (!rel) return reply.code(404).send({ ok: false, error: 'Release snapshot not found.' });
    return reply
      .code(200)
      .header('Content-Type', 'application/json; charset=utf-8')
      .send(rel.openvexJson);
  });

  // Ingest a new OSV / CISA-KEV advisory for continuous post-release monitoring
  app.post('/api/advisories', async (request, reply) => {
    if (!requireAuth(request, reply)) return;
    const body = (request.body ?? {}) as Record<string, unknown>;
    const id = typeof body.id === 'string' ? body.id.trim() : '';
    const eco = typeof body.ecosystem === 'string' ? body.ecosystem.trim().toLowerCase() : '';
    const pkg = typeof body.packageName === 'string' ? body.packageName.trim() : '';
    const summary = typeof body.summary === 'string' ? body.summary.trim() : '';

    if (
      !id ||
      id.length > 128 ||
      /[\r\n\0]/.test(id) ||
      !pkg ||
      pkg.length > 200 ||
      !summary ||
      summary.length > 1000 ||
      (eco !== 'npm' && eco !== 'cargo' && eco !== 'pypi')
    ) {
      return reply.code(400).send({
        ok: false,
        error: 'Fields "id", "ecosystem" (npm|cargo|pypi), "packageName", and "summary" are required and bounded.'
      });
    }

    const severityRaw = typeof body.severity === 'string' ? body.severity.toUpperCase() : 'HIGH';
    const severity =
      severityRaw === 'CRITICAL' ||
      severityRaw === 'HIGH' ||
      severityRaw === 'MEDIUM' ||
      severityRaw === 'LOW'
        ? severityRaw
        : 'HIGH';

    const cisaKev = body.cisaKev === true;
    const activelyExploited = body.activelyExploited === true || cisaKev;

    store.upsertAdvisory({
      id,
      cve: typeof body.cve === 'string' && body.cve.trim() ? body.cve.trim() : null,
      ecosystem: eco as EcosystemType,
      packageName: pkg,
      introduced: typeof body.introduced === 'string' ? body.introduced.trim() : '0.0.0',
      fixed: typeof body.fixed === 'string' ? body.fixed.trim() : null,
      severity,
      activelyExploited,
      cisaKev,
      summary,
      publishedAt: new Date().toISOString()
    });

    return reply.code(201).send({ ok: true, id, ecosystem: eco, packageName: pkg, activelyExploited });
  });

  // Continuous post-release scan across ALL historical releases for an org
  app.post('/api/monitor/scan', async (request, reply) => {
    if (!requireAuth(request, reply)) return;
    const orgRes = resolveOrgQuery(request, defaultOrg);
    if (!orgRes.ok) return reply.code(400).send({ ok: false, error: orgRes.error });

    const body = (request.body ?? {}) as Record<string, unknown>;
    const detectedAt = typeof body.detectedAt === 'string' ? body.detectedAt : undefined;
    const scanResult = store.scanHistoricalReleasesForOrg(orgRes.org, detectedAt);

    const policy = store.getOrgPolicyOrDefault(orgRes.org);
    const alerts = [];
    if (policy.alertWebhookUrl && policy.enisa24hAutoAlert) {
      for (const f of scanResult.newlyDetectedFindings) {
        if (f.activelyExploited || policy.notifyNonKev) {
          const res = await dispatchCraAlertWebhook({
            webhookUrl: policy.alertWebhookUrl,
            provider: policy.alertProvider,
            org: orgRes.org,
            finding: f,
            options: alertOptions
          });
          alerts.push({ findingId: f.id, ...res });
        }
      }
    }

    return reply.code(200).send({
      ok: true,
      org: orgRes.org,
      releasesScanned: scanResult.releasesScanned,
      newlyDetectedCount: scanResult.newlyDetectedFindings.length,
      enisa24hAlertsTriggered: scanResult.newlyDetectedFindings.filter((f) => f.activelyExploited)
        .length,
      newlyDetectedFindings: scanResult.newlyDetectedFindings,
      alertsDispatched: alerts
    });
  });

  app.get('/api/findings', async (request, reply) => {
    if (!requireAuth(request, reply)) return;
    const orgRes = resolveOrgQuery(request, defaultOrg);
    if (!orgRes.ok) return reply.code(400).send({ ok: false, error: orgRes.error });

    const now = new Date();
    const findings = store.listFindings(orgRes.org, 200).map((f) => ({
      ...f,
      sla: computeCraSlaClock({
        detectedAt: f.detectedAt,
        activelyExploited: f.activelyExploited,
        vexStatus: f.vexStatus,
        now
      })
    }));
    return reply.code(200).send({ ok: true, org: orgRes.org, findings });
  });

  app.post('/api/findings/:id/vex', async (request, reply) => {
    if (!requireAuth(request, reply)) return;
    const orgRes = resolveOrgQuery(request, defaultOrg);
    if (!orgRes.ok) return reply.code(400).send({ ok: false, error: orgRes.error });

    const params = request.params as { id?: string };
    const findingId = parsePositiveIntParam(params.id);
    if (findingId === null) {
      return reply.code(400).send({ ok: false, error: 'Invalid finding ID.' });
    }

    const body = (request.body ?? {}) as Record<string, unknown>;
    const status = typeof body.status === 'string' ? (body.status.trim() as VexStatus) : null;
    if (!status || !VALID_VEX_STATUSES.has(status)) {
      return reply.code(400).send({
        ok: false,
        error: 'Field "status" must be affected, not_affected, fixed, or under_investigation.'
      });
    }

    let justification: VexJustification | null = null;
    if (body.justification !== undefined && body.justification !== null) {
      const j = typeof body.justification === 'string' ? (body.justification.trim() as VexJustification) : null;
      if (!j || !VALID_VEX_JUSTIFICATIONS.has(j)) {
        return reply.code(400).send({ ok: false, error: 'Invalid OpenVEX justification value.' });
      }
      justification = j;
    }

    const notes = typeof body.notes === 'string' ? body.notes.trim().slice(0, 1000) : null;
    const updated = store.updateFindingVex({
      org: orgRes.org,
      findingId,
      status,
      justification,
      notes
    });

    if (!updated) {
      return reply.code(404).send({ ok: false, error: 'Vulnerability finding not found for org.' });
    }

    return reply.code(200).send({ ok: true, finding: updated });
  });

  // Pure read-only ENISA CSIRT Early Warning Draft (JSON or Markdown) with mandatory legal disclaimer
  app.get('/api/enisa/draft/:findingId', async (request, reply) => {
    if (!requireAuth(request, reply)) return;
    const orgRes = resolveOrgQuery(request, defaultOrg);
    if (!orgRes.ok) return reply.code(400).send({ ok: false, error: orgRes.error });

    const params = request.params as { findingId?: string };
    const findingId = parsePositiveIntParam(params.findingId);
    if (findingId === null) {
      return reply.code(400).send({ ok: false, error: 'Invalid findingId.' });
    }

    const finding = store.getFindingById(orgRes.org, findingId);
    if (!finding) {
      return reply.code(404).send({ ok: false, error: 'Finding not found for org.' });
    }
    const release = store.getReleaseSnapshotById(orgRes.org, finding.releaseId);
    if (!release) {
      return reply.code(404).send({ ok: false, error: 'Associated release snapshot not found.' });
    }

    const policy = store.getOrgPolicyOrDefault(orgRes.org);
    const now = new Date();
    const draft = buildEnisaEarlyWarningDraft({ policy, release, finding, now });
    const query = (request.query ?? {}) as Record<string, unknown>;
    const format = typeof query.format === 'string' ? query.format.toLowerCase() : 'json';

    if (format === 'markdown' || format === 'md') {
      const md = renderEnisaDraftMarkdown(draft);
      return reply
        .code(200)
        .header('Content-Type', 'text/markdown; charset=utf-8')
        .header(
          'Content-Disposition',
          buildSafeContentDisposition(`${orgRes.org}-finding-${findingId}`, now.toISOString(), 'md')
        )
        .header('Cache-Control', 'no-store')
        .send(md);
    }

    return reply
      .code(200)
      .header('Cache-Control', 'no-store')
      .send({ ok: true, draft });
  });

  // Pure read-only CSV export with Formula Injection guard + sanitized Content-Disposition
  app.get('/api/export/csv', async (request, reply) => {
    if (!requireAuth(request, reply)) return;
    const orgRes = resolveOrgQuery(request, defaultOrg);
    if (!orgRes.ok) return reply.code(400).send({ ok: false, error: orgRes.error });

    const now = new Date();
    const findings = store.listFindings(orgRes.org, 1000);
    const csv = exportComplianceFindingsCsv(findings, now);

    return reply
      .code(200)
      .header('Content-Type', 'text/csv; charset=utf-8')
      .header('Content-Disposition', buildSafeContentDisposition(orgRes.org, now.toISOString(), 'csv'))
      .header('Cache-Control', 'no-store')
      .send(csv);
  });

  app.get('/api/audit/verify', async (request, reply) => {
    if (!requireAuth(request, reply)) return;
    const verification = store.verifyAuditChain();
    return reply.code(200).send({ ok: true, ...verification });
  });
}

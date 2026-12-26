import { createHash } from 'node:crypto';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ComplianceStore } from '../../core/store.js';
import { dispatchCraAlertWebhook, type SendAlertOptions } from '../../github/alerts.js';
import { verifyGitHubWebhookSignature } from '../../github/hmac.js';
import {
  assertSafeGitHubSegment,
  assertSafeReleaseTag,
  GitHubValidationError,
  parseRepoFullName
} from '../../github/validation.js';
import {
  resolvePolarSubscriptionUpdate,
  verifyPolarWebhookSignature
} from '../../security/billing.js';

interface RawBodyRequest extends FastifyRequest {
  rawBody?: Buffer;
}

export interface WebhookRoutesDeps {
  readonly store: ComplianceStore;
  readonly githubWebhookSecret: string;
  readonly polarWebhookSecret: string;
  readonly alertOptions?: SendAlertOptions;
}

function headerToString(value: string | string[] | undefined): string {
  if (Array.isArray(value)) return value[0] ?? '';
  return value ?? '';
}

function buildBaselineCycloneDxSbom(repoFullName: string, releaseTag: string, nowIso: string): Record<string, unknown> {
  return {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    version: 1,
    metadata: {
      timestamp: nowIso,
      component: {
        type: 'application',
        name: repoFullName,
        version: releaseTag
      }
    },
    components: []
  };
}

export function registerWebhookRoutes(app: FastifyInstance, deps: WebhookRoutesDeps): void {
  const { store, githubWebhookSecret, polarWebhookSecret, alertOptions } = deps;

  app.post('/webhooks/github', async (request: RawBodyRequest, reply) => {
    const verification = verifyGitHubWebhookSignature(
      request.rawBody,
      request.headers['x-hub-signature-256'],
      githubWebhookSecret
    );

    if (!verification.valid) {
      return reply.code(401).send({
        ok: false,
        error: verification.reason ?? 'Invalid GitHub webhook signature.'
      });
    }

    const event = headerToString(request.headers['x-github-event']).trim().toLowerCase();
    const deliveryId = headerToString(request.headers['x-github-delivery']).trim();
    if (!event) {
      return reply.code(400).send({ ok: false, error: 'Missing X-GitHub-Event header.' });
    }

    // Always deduplicate signed GitHub webhooks, falling back to SHA-256(event + rawBody) if X-GitHub-Delivery is omitted
    const effectiveDeliveryId =
      deliveryId ||
      `sha256:${createHash('sha256')
        .update(event)
        .update(':')
        .update(request.rawBody ?? Buffer.alloc(0))
        .digest('hex')}`;

    const isNew = store.recordWebhookDeliveryIfNew('github', effectiveDeliveryId, event);
    if (!isNew) {
      return reply
        .code(200)
        .send({ ok: true, duplicate: true, event, deliveryId: effectiveDeliveryId });
    }

    const body = (request.body ?? {}) as Record<string, unknown>;

    if (event === 'ping') {
      const orgRaw =
        (body.organization as Record<string, unknown> | undefined)?.login ??
        (body.sender as Record<string, unknown> | undefined)?.login ??
        'github-app';
      let org = 'github-app';
      if (typeof orgRaw === 'string') {
        try {
          org = assertSafeGitHubSegment(orgRaw, 'owner');
        } catch {
          org = 'github-app';
        }
      }
      store.appendAuditLog(org, 'GITHUB_PING', null, {
        zen: typeof body.zen === 'string' ? body.zen.slice(0, 120) : 'ok'
      });
      return reply.code(200).send({ ok: true, event: 'ping', pong: true });
    }

    if (event === 'installation') {
      const action = typeof body.action === 'string' ? body.action : 'unknown';
      const inst = (body.installation ?? {}) as Record<string, unknown>;
      const account = (inst.account ?? {}) as Record<string, unknown>;
      const accountLogin = typeof account.login === 'string' ? account.login : '';
      if (!accountLogin) {
        return reply.code(400).send({ ok: false, error: 'Missing installation.account.login.' });
      }
      let org: string;
      try {
        org = assertSafeGitHubSegment(accountLogin, 'owner');
      } catch (err) {
        return reply.code(400).send({
          ok: false,
          error: err instanceof GitHubValidationError ? err.message : 'Invalid installation account.'
        });
      }
      store.appendAuditLog(org, 'GITHUB_INSTALLATION', null, {
        action,
        installationId: typeof inst.id === 'number' ? inst.id : null
      });
      return reply.code(200).send({ ok: true, event: 'installation', action, org });
    }

    if (event === 'release' || event === 'push') {
      const repoObj = (body.repository ?? {}) as Record<string, unknown>;
      const repoFullNameRaw = typeof repoObj.full_name === 'string' ? repoObj.full_name : '';
      if (!repoFullNameRaw) {
        return reply.code(400).send({ ok: false, error: 'Missing repository.full_name.' });
      }

      let parsedRepo: { owner: string; repo: string; fullName: string };
      try {
        parsedRepo = parseRepoFullName(repoFullNameRaw);
      } catch (err) {
        return reply.code(400).send({
          ok: false,
          error: err instanceof GitHubValidationError ? err.message : 'Invalid repository name.'
        });
      }

      const org = parsedRepo.owner;
      const hasAuthoritativePrivateFlag = typeof repoObj.private === 'boolean';
      const isPrivateRepo = repoObj.private === true;

      const quota = store.checkAndRegisterRepoQuota({
        org,
        repoFullName: parsedRepo.fullName,
        isPrivateRepo,
        allowDowngradePrivateFlag: hasAuthoritativePrivateFlag
      });
      if (!quota.allowed) {
        return reply.code(200).send({
          ok: true,
          event,
          planLimitExceeded: true,
          upgradeRequired: true,
          maxPrivateRepos: quota.maxPrivateRepos,
          trackedPrivateRepos: quota.trackedPrivateRepos
        });
      }

      const nowIso = new Date().toISOString();

      if (event === 'release') {
        const action = typeof body.action === 'string' ? body.action : 'published';
        const relObj = (body.release ?? {}) as Record<string, unknown>;
        const rawTag = typeof relObj.tag_name === 'string' ? relObj.tag_name : '';
        if (!rawTag) {
          return reply.code(400).send({ ok: false, error: 'Missing release.tag_name.' });
        }

        let releaseTag: string;
        try {
          releaseTag = assertSafeReleaseTag(rawTag);
        } catch (err) {
          return reply.code(400).send({
            ok: false,
            error: err instanceof GitHubValidationError ? err.message : 'Invalid release tag.'
          });
        }

        const commitSha =
          typeof relObj.target_commitish === 'string' && relObj.target_commitish.trim()
            ? relObj.target_commitish.trim().slice(0, 64)
            : 'unknown';
        const sbomPayload =
          body.craguard_sbom ?? buildBaselineCycloneDxSbom(parsedRepo.fullName, releaseTag, nowIso);

        const publishedAt =
          typeof relObj.published_at === 'string' && Number.isFinite(Date.parse(relObj.published_at))
            ? new Date(relObj.published_at).toISOString()
            : nowIso;

        let ingested;
        try {
          ingested = store.ingestReleaseSnapshot({
            org,
            repoFullName: parsedRepo.fullName,
            releaseTag,
            commitSha,
            isPrivateRepo,
            allowDowngradePrivateFlag: hasAuthoritativePrivateFlag,
            sbom: sbomPayload,
            releasedAt: publishedAt
          });
        } catch (err) {
          return reply.code(400).send({
            ok: false,
            error: err instanceof Error ? err.message : 'Invalid CycloneDX SBOM in release payload.'
          });
        }

        const policy = store.getOrgPolicyOrDefault(org);
        const alertResults = [];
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
              alertResults.push({ findingId: f.id, ...res });
            }
          }
        }

        return reply.code(200).send({
          ok: true,
          event: 'release',
          action,
          org,
          repo: parsedRepo.fullName,
          releaseId: ingested.release.id,
          releaseTag,
          componentCount: ingested.release.componentCount,
          newFindingsCount: ingested.newFindings.length,
          enisa24hRequired: ingested.newFindings.some((f) => f.activelyExploited),
          alertsDispatched: alertResults
        });
      }

      // event === 'push'
      const ref = typeof body.ref === 'string' ? body.ref : 'refs/heads/main';
      const commitSha =
        typeof body.after === 'string' && body.after.trim() ? body.after.trim().slice(0, 64) : 'unknown';

      if (ref.startsWith('refs/tags/') || body.craguard_sbom) {
        const rawTag = ref.startsWith('refs/tags/')
          ? ref.slice('refs/tags/'.length)
          : `sha-${commitSha.slice(0, 12)}`;
        let releaseTag: string;
        try {
          releaseTag = assertSafeReleaseTag(rawTag);
        } catch (err) {
          return reply.code(400).send({
            ok: false,
            error: err instanceof GitHubValidationError ? err.message : 'Invalid tag ref.'
          });
        }
        const sbomPayload =
          body.craguard_sbom ?? buildBaselineCycloneDxSbom(parsedRepo.fullName, releaseTag, nowIso);
        try {
          const ingested = store.ingestReleaseSnapshot({
            org,
            repoFullName: parsedRepo.fullName,
            releaseTag,
            commitSha,
            isPrivateRepo,
            allowDowngradePrivateFlag: hasAuthoritativePrivateFlag,
            sbom: sbomPayload
          });
          const policy = store.getOrgPolicyOrDefault(org);
          const alertResults = [];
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
                alertResults.push({ findingId: f.id, ...res });
              }
            }
          }
          return reply.code(200).send({
            ok: true,
            event: 'push',
            org,
            repo: parsedRepo.fullName,
            releaseId: ingested.release.id,
            releaseTag,
            newFindingsCount: ingested.newFindings.length,
            enisa24hRequired: ingested.newFindings.some((f) => f.activelyExploited),
            alertsDispatched: alertResults
          });
        } catch (err) {
          return reply.code(400).send({
            ok: false,
            error: err instanceof Error ? err.message : 'Invalid CycloneDX SBOM in push payload.'
          });
        }
      }

      store.appendAuditLog(org, 'GITHUB_PUSH_OBSERVED', parsedRepo.fullName, { ref, commitSha });
      return reply.code(200).send({
        ok: true,
        event: 'push',
        org,
        repo: parsedRepo.fullName,
        ref,
        commitSha
      });
    }

    return reply.code(200).send({ ok: true, ignored: true, event });
  });

  app.post('/webhooks/polar', async (request: RawBodyRequest, reply) => {
    const rawBody = request.rawBody ?? Buffer.from('', 'utf8');
    const webhookId = headerToString(request.headers['webhook-id']).trim();
    const webhookTimestamp = headerToString(request.headers['webhook-timestamp']).trim();
    const webhookSignature = headerToString(request.headers['webhook-signature']).trim();
    const legacySignature = headerToString(request.headers['x-polar-signature-256']).trim();

    const sigCheck = verifyPolarWebhookSignature({
      rawBody,
      secret: polarWebhookSecret,
      webhookId: webhookId || undefined,
      webhookTimestamp: webhookTimestamp || undefined,
      webhookSignature: webhookSignature || undefined,
      legacySignature: legacySignature || undefined
    });

    if (!sigCheck.valid) {
      return reply.code(401).send({
        ok: false,
        error: sigCheck.reason ?? 'Invalid Polar webhook signature.'
      });
    }

    const body = (request.body ?? {}) as Record<string, unknown>;
    const eventType = typeof body.type === 'string' ? body.type : '';
    if (!eventType) {
      return reply.code(400).send({ ok: false, error: 'Missing Polar webhook event "type".' });
    }

    const data = (body.data ?? {}) as Record<string, unknown>;
    const metadata = (data.metadata ?? {}) as Record<string, unknown>;
    const rawOrg =
      typeof metadata.github_org === 'string'
        ? metadata.github_org
        : typeof metadata.org === 'string'
          ? metadata.org
          : '';

    if (!rawOrg) {
      return reply.code(400).send({
        ok: false,
        error: 'Polar webhook payload missing data.metadata.github_org.'
      });
    }

    let org: string;
    try {
      org = assertSafeGitHubSegment(rawOrg, 'owner');
    } catch (err) {
      return reply.code(400).send({
        ok: false,
        error: err instanceof GitHubValidationError ? err.message : 'Invalid metadata.github_org.'
      });
    }

    const effectivePolarDeliveryId =
      webhookId || `sha256:${createHash('sha256').update(rawBody).digest('hex')}`;
    const isNew = store.recordWebhookDeliveryIfNew('polar', effectivePolarDeliveryId, eventType);
    if (!isNew) {
      return reply.code(200).send({ ok: true, duplicate: true, eventType, org });
    }

    const product = (data.product ?? {}) as Record<string, unknown>;
    const productName =
      typeof product.name === 'string'
        ? product.name
        : typeof data.product_name === 'string'
          ? data.product_name
          : null;
    const rawStatus = typeof data.status === 'string' ? data.status : null;

    const resolution = resolvePolarSubscriptionUpdate({
      eventType,
      rawStatus,
      productName
    });

    if (!resolution.shouldApply) {
      return reply.code(200).send({
        ok: true,
        applied: false,
        org,
        eventType,
        reason: resolution.reason
      });
    }

    const updatedPolicy = store.updateOrgBillingEntitlement({
      org,
      plan: resolution.entitlement.plan,
      maxPrivateRepos: resolution.entitlement.maxPrivateRepos,
      billingStatus: resolution.billingStatus,
      polarSubscriptionId: typeof data.id === 'string' ? data.id : null,
      polarCustomerId: typeof data.customer_id === 'string' ? data.customer_id : null,
      reason: resolution.reason
    });

    return reply.code(200).send({
      ok: true,
      applied: true,
      org,
      plan: updatedPolicy.plan,
      maxPrivateRepos: updatedPolicy.maxPrivateRepos,
      billingStatus: updatedPolicy.billingStatus,
      reason: resolution.reason
    });
  });
}

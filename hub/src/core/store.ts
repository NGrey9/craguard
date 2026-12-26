import { createHash } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  buildOpenVexDocument,
  BUILTIN_ADVISORIES,
  extractComponentsFromCycloneDx,
  matchComponentsAgainstAdvisories
} from './scanner.js';
import { computeCraSlaClock } from './sla.js';
import type {
  AdvisoryRecord,
  AlertProvider,
  AuditLogEntry,
  BillingStatus,
  EditableOrgPolicyInput,
  EcosystemType,
  OrgPolicy,
  PlanTier,
  ReleaseSnapshotRecord,
  VexJustification,
  VexStatus,
  VulnerabilityFindingRecord
} from './types.js';

const GENESIS_HASH = '0'.repeat(64);

export class ComplianceStore {
  private readonly db: DatabaseSync;

  constructor(databasePath = ':memory:') {
    if (databasePath !== ':memory:') {
      mkdirSync(dirname(databasePath), { recursive: true });
    }
    this.db = new DatabaseSync(databasePath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;
    `);
    this.initSchema();
    this.seedBuiltinAdvisories();
  }

  public close(): void {
    this.db.close();
  }

  private withImmediateTransaction<T>(fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure
      }
      throw err;
    }
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS org_policies (
        org TEXT PRIMARY KEY,
        plan TEXT NOT NULL DEFAULT 'free',
        max_private_repos INTEGER NOT NULL DEFAULT 1,
        billing_status TEXT NOT NULL DEFAULT 'active',
        polar_subscription_id TEXT,
        polar_customer_id TEXT,
        manufacturer_name TEXT NOT NULL DEFAULT 'Unconfigured Manufacturer',
        csirt_member_state TEXT NOT NULL DEFAULT 'DE',
        security_contact_email TEXT,
        alert_webhook_url TEXT,
        alert_provider TEXT NOT NULL DEFAULT 'json',
        enisa_24h_auto_alert INTEGER NOT NULL DEFAULT 1,
        notify_non_kev INTEGER NOT NULL DEFAULT 0,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS tracked_repos (
        org TEXT NOT NULL,
        repo_full_name TEXT NOT NULL,
        is_private INTEGER NOT NULL DEFAULT 0,
        first_seen_at TEXT NOT NULL,
        last_event_at TEXT NOT NULL,
        PRIMARY KEY (org, repo_full_name)
      );

      CREATE TABLE IF NOT EXISTS release_snapshots (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        org TEXT NOT NULL,
        repo_full_name TEXT NOT NULL,
        release_tag TEXT NOT NULL,
        commit_sha TEXT NOT NULL,
        is_private INTEGER NOT NULL DEFAULT 0,
        sbom_serial_number TEXT NOT NULL,
        sbom_spec_version TEXT NOT NULL,
        component_count INTEGER NOT NULL,
        sbom_sha256 TEXT NOT NULL,
        sbom_json TEXT NOT NULL,
        openvex_json TEXT NOT NULL,
        released_at TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE (repo_full_name, release_tag)
      );

      CREATE TABLE IF NOT EXISTS advisories (
        id TEXT PRIMARY KEY,
        cve TEXT,
        ecosystem TEXT NOT NULL,
        package_name TEXT NOT NULL,
        introduced TEXT,
        fixed TEXT,
        severity TEXT NOT NULL,
        actively_exploited INTEGER NOT NULL DEFAULT 0,
        cisa_kev INTEGER NOT NULL DEFAULT 0,
        summary TEXT NOT NULL,
        published_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS vulnerability_findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        org TEXT NOT NULL,
        repo_full_name TEXT NOT NULL,
        release_id INTEGER NOT NULL,
        release_tag TEXT NOT NULL,
        advisory_id TEXT NOT NULL,
        cve TEXT,
        purl TEXT NOT NULL,
        package_name TEXT NOT NULL,
        installed_version TEXT NOT NULL,
        fixed_version TEXT,
        severity TEXT NOT NULL,
        actively_exploited INTEGER NOT NULL DEFAULT 0,
        cisa_kev INTEGER NOT NULL DEFAULT 0,
        summary TEXT NOT NULL,
        vex_status TEXT NOT NULL DEFAULT 'affected',
        vex_justification TEXT,
        vex_notes TEXT,
        detected_at TEXT NOT NULL,
        early_warning_24h_deadline TEXT NOT NULL,
        vulnerability_notification_72h_deadline TEXT NOT NULL,
        final_report_14d_deadline TEXT NOT NULL,
        enisa_draft_prepared_at TEXT,
        human_submission_acknowledged_at TEXT,
        updated_at TEXT NOT NULL,
        UNIQUE (release_id, advisory_id, purl),
        FOREIGN KEY (release_id) REFERENCES release_snapshots(id) ON DELETE CASCADE
      );

      CREATE TABLE IF NOT EXISTS webhook_deliveries (
        source TEXT NOT NULL,
        delivery_id TEXT NOT NULL,
        event_type TEXT NOT NULL,
        received_at TEXT NOT NULL,
        PRIMARY KEY (source, delivery_id)
      );

      CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        org TEXT NOT NULL,
        event_type TEXT NOT NULL,
        repo_full_name TEXT,
        detail_json TEXT NOT NULL,
        prev_hash TEXT NOT NULL,
        entry_hash TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_releases_org ON release_snapshots(org, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_findings_org ON vulnerability_findings(org, actively_exploited DESC, detected_at DESC);
      CREATE INDEX IF NOT EXISTS idx_audit_org ON audit_logs(org, id DESC);
    `);
  }

  private seedBuiltinAdvisories(): void {
    this.withImmediateTransaction(() => {
      const stmt = this.db.prepare(`
        INSERT OR IGNORE INTO advisories (
          id, cve, ecosystem, package_name, introduced, fixed,
          severity, actively_exploited, cisa_kev, summary, published_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
      `);
      for (const adv of BUILTIN_ADVISORIES) {
        stmt.run(
          adv.id,
          adv.cve,
          adv.ecosystem,
          adv.packageName,
          adv.introduced,
          adv.fixed,
          adv.severity,
          adv.activelyExploited ? 1 : 0,
          adv.cisaKev ? 1 : 0,
          adv.summary,
          adv.publishedAt
        );
      }
    });
  }

  private buildDefaultPolicy(org: string): OrgPolicy {
    return {
      org,
      plan: 'free',
      maxPrivateRepos: 1,
      billingStatus: 'active',
      polarSubscriptionId: null,
      polarCustomerId: null,
      manufacturerName: org,
      csirtMemberState: 'DE',
      securityContactEmail: null,
      alertWebhookUrl: null,
      alertProvider: 'json',
      enisa24hAutoAlert: true,
      notifyNonKev: false,
      updatedAt: new Date(0).toISOString()
    };
  }

  private mapPolicyRow(row: Record<string, unknown>): OrgPolicy {
    return {
      org: String(row.org),
      plan: String(row.plan) as PlanTier,
      maxPrivateRepos: Number(row.max_private_repos),
      billingStatus: String(row.billing_status) as BillingStatus,
      polarSubscriptionId: row.polar_subscription_id ? String(row.polar_subscription_id) : null,
      polarCustomerId: row.polar_customer_id ? String(row.polar_customer_id) : null,
      manufacturerName: String(row.manufacturer_name),
      csirtMemberState: String(row.csirt_member_state),
      securityContactEmail: row.security_contact_email ? String(row.security_contact_email) : null,
      alertWebhookUrl: row.alert_webhook_url ? String(row.alert_webhook_url) : null,
      alertProvider: String(row.alert_provider) as AlertProvider,
      enisa24hAutoAlert: Number(row.enisa_24h_auto_alert) === 1,
      notifyNonKev: Number(row.notify_non_kev) === 1,
      updatedAt: String(row.updated_at)
    };
  }

  /**
   * Pure read-only lookup for GET routes — NEVER creates rows in org_policies (0 DB pollution!).
   */
  public getOrgPolicyOrDefault(org: string): OrgPolicy {
    const row = this.db
      .prepare('SELECT * FROM org_policies WHERE org = ?')
      .get(org) as Record<string, unknown> | undefined;
    return row ? this.mapPolicyRow(row) : this.buildDefaultPolicy(org);
  }

  public hasOrgPolicyRow(org: string): boolean {
    const row = this.db
      .prepare('SELECT 1 AS found FROM org_policies WHERE org = ?')
      .get(org) as { found?: number } | undefined;
    return row?.found === 1;
  }

  private ensureOrgPolicyInTx(org: string, nowIso: string): OrgPolicy {
    const existing = this.db
      .prepare('SELECT * FROM org_policies WHERE org = ?')
      .get(org) as Record<string, unknown> | undefined;
    if (existing) {
      return this.mapPolicyRow(existing);
    }
    this.db
      .prepare(`
        INSERT INTO org_policies (org, manufacturer_name, updated_at)
        VALUES (?, ?, ?)
      `)
      .run(org, org, nowIso);
    const created = this.db
      .prepare('SELECT * FROM org_policies WHERE org = ?')
      .get(org) as Record<string, unknown>;
    return this.mapPolicyRow(created);
  }

  /**
   * Updates only whitelisted non-billing compliance policy fields inside BEGIN IMMEDIATE.
   */
  public updateOrgPolicy(org: string, patch: EditableOrgPolicyInput): OrgPolicy {
    const nowIso = new Date().toISOString();
    return this.withImmediateTransaction(() => {
      const current = this.ensureOrgPolicyInTx(org, nowIso);
      const next = {
        manufacturerName: patch.manufacturerName ?? current.manufacturerName,
        csirtMemberState: patch.csirtMemberState ?? current.csirtMemberState,
        securityContactEmail:
          patch.securityContactEmail !== undefined
            ? patch.securityContactEmail
            : current.securityContactEmail,
        alertWebhookUrl:
          patch.alertWebhookUrl !== undefined ? patch.alertWebhookUrl : current.alertWebhookUrl,
        alertProvider: patch.alertProvider ?? current.alertProvider,
        enisa24hAutoAlert: patch.enisa24hAutoAlert ?? current.enisa24hAutoAlert,
        notifyNonKev: patch.notifyNonKev ?? current.notifyNonKev
      };

      this.db
        .prepare(`
          UPDATE org_policies SET
            manufacturer_name = ?,
            csirt_member_state = ?,
            security_contact_email = ?,
            alert_webhook_url = ?,
            alert_provider = ?,
            enisa_24h_auto_alert = ?,
            notify_non_kev = ?,
            updated_at = ?
          WHERE org = ?
        `)
        .run(
          next.manufacturerName,
          next.csirtMemberState,
          next.securityContactEmail,
          next.alertWebhookUrl,
          next.alertProvider,
          next.enisa24hAutoAlert ? 1 : 0,
          next.notifyNonKev ? 1 : 0,
          nowIso,
          org
        );

      this.appendAuditLogInTx(org, 'POLICY_UPDATED', null, { fields: Object.keys(patch) }, nowIso);
      const updated = this.db
        .prepare('SELECT * FROM org_policies WHERE org = ?')
        .get(org) as Record<string, unknown>;
      return this.mapPolicyRow(updated);
    });
  }

  /**
   * Updates plan/billing entitlements ONLY from verified Polar.sh webhooks.
   */
  public updateOrgBillingEntitlement(params: {
    org: string;
    plan: PlanTier;
    maxPrivateRepos: number;
    billingStatus: BillingStatus;
    polarSubscriptionId?: string | null;
    polarCustomerId?: string | null;
    reason: string;
  }): OrgPolicy {
    const nowIso = new Date().toISOString();
    return this.withImmediateTransaction(() => {
      const current = this.ensureOrgPolicyInTx(params.org, nowIso);
      this.db
        .prepare(`
          UPDATE org_policies SET
            plan = ?,
            max_private_repos = ?,
            billing_status = ?,
            polar_subscription_id = ?,
            polar_customer_id = ?,
            updated_at = ?
          WHERE org = ?
        `)
        .run(
          params.plan,
          params.maxPrivateRepos,
          params.billingStatus,
          params.polarSubscriptionId ?? current.polarSubscriptionId,
          params.polarCustomerId ?? current.polarCustomerId,
          nowIso,
          params.org
        );

      this.appendAuditLogInTx(
        params.org,
        'BILLING_UPDATED',
        null,
        {
          plan: params.plan,
          maxPrivateRepos: params.maxPrivateRepos,
          billingStatus: params.billingStatus,
          reason: params.reason
        },
        nowIso
      );

      const updated = this.db
        .prepare('SELECT * FROM org_policies WHERE org = ?')
        .get(params.org) as Record<string, unknown>;
      return this.mapPolicyRow(updated);
    });
  }

  public recordWebhookDeliveryIfNew(
    source: 'github' | 'polar',
    deliveryId: string,
    eventType: string
  ): boolean {
    const nowIso = new Date().toISOString();
    return this.withImmediateTransaction(() => {
      const res = this.db
        .prepare(`
          INSERT OR IGNORE INTO webhook_deliveries (source, delivery_id, event_type, received_at)
          VALUES (?, ?, ?, ?)
        `)
        .run(source, deliveryId, eventType, nowIso);
      return Number(res.changes) > 0;
    });
  }

  public countPrivateReposTracked(org: string): number {
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM tracked_repos WHERE org = ? AND is_private = 1')
      .get(org) as { cnt?: number };
    return Number(row?.cnt ?? 0);
  }

  /**
   * Enforces Free/Pro/Scale private repo limits atomically inside BEGIN IMMEDIATE.
   * Public repos are ALWAYS unlimited across all tiers.
   * By default (`allowDowngradePrivateFlag = false`), API ingests CANNOT downgrade
   * an already-private repo (`1`) back to public (`0`) to evade the private-repo paywall.
   * Only HMAC-verified GitHub webhooks with authoritative `repository.private` pass `true`.
   */
  public checkAndRegisterRepoQuota(params: {
    org: string;
    repoFullName: string;
    isPrivateRepo: boolean;
    allowDowngradePrivateFlag?: boolean;
  }): { allowed: boolean; maxPrivateRepos: number; trackedPrivateRepos: number } {
    const nowIso = new Date().toISOString();
    return this.withImmediateTransaction(() => {
      const policy = this.getOrgPolicyOrDefault(params.org);
      const existing = this.db
        .prepare('SELECT is_private FROM tracked_repos WHERE org = ? AND repo_full_name = ?')
        .get(params.org, params.repoFullName) as { is_private?: number } | undefined;

      const currentPrivateCount = this.countPrivateReposTracked(params.org);

      if (params.isPrivateRepo) {
        const alreadyCountedPrivate = existing?.is_private === 1;
        if (!alreadyCountedPrivate && currentPrivateCount >= policy.maxPrivateRepos) {
          this.appendAuditLogInTx(
            params.org,
            'PLAN_LIMIT_EXCEEDED',
            params.repoFullName,
            {
              plan: policy.plan,
              maxPrivateRepos: policy.maxPrivateRepos,
              trackedPrivateRepos: currentPrivateCount
            },
            nowIso
          );
          return {
            allowed: false,
            maxPrivateRepos: policy.maxPrivateRepos,
            trackedPrivateRepos: currentPrivateCount
          };
        }
      }

      if (existing) {
        if (params.allowDowngradePrivateFlag === true) {
          this.db
            .prepare(`
              UPDATE tracked_repos
              SET is_private = ?, last_event_at = ?
              WHERE org = ? AND repo_full_name = ?
            `)
            .run(params.isPrivateRepo ? 1 : 0, nowIso, params.org, params.repoFullName);
        } else {
          this.db
            .prepare(`
              UPDATE tracked_repos
              SET is_private = MAX(is_private, ?), last_event_at = ?
              WHERE org = ? AND repo_full_name = ?
            `)
            .run(params.isPrivateRepo ? 1 : 0, nowIso, params.org, params.repoFullName);
        }
      } else {
        this.db
          .prepare(`
            INSERT INTO tracked_repos (org, repo_full_name, is_private, first_seen_at, last_event_at)
            VALUES (?, ?, ?, ?, ?)
          `)
          .run(
            params.org,
            params.repoFullName,
            params.isPrivateRepo ? 1 : 0,
            nowIso,
            nowIso
          );
      }

      return {
        allowed: true,
        maxPrivateRepos: policy.maxPrivateRepos,
        trackedPrivateRepos: this.countPrivateReposTracked(params.org)
      };
    });
  }

  public upsertAdvisory(adv: AdvisoryRecord): void {
    this.withImmediateTransaction(() => {
      this.db
        .prepare(`
          INSERT INTO advisories (
            id, cve, ecosystem, package_name, introduced, fixed,
            severity, actively_exploited, cisa_kev, summary, published_at
          ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(id) DO UPDATE SET
            cve = excluded.cve,
            ecosystem = excluded.ecosystem,
            package_name = excluded.package_name,
            introduced = excluded.introduced,
            fixed = excluded.fixed,
            severity = excluded.severity,
            actively_exploited = excluded.actively_exploited,
            cisa_kev = excluded.cisa_kev,
            summary = excluded.summary,
            published_at = excluded.published_at
        `)
        .run(
          adv.id,
          adv.cve,
          adv.ecosystem,
          adv.packageName,
          adv.introduced,
          adv.fixed,
          adv.severity,
          adv.activelyExploited ? 1 : 0,
          adv.cisaKev ? 1 : 0,
          adv.summary,
          adv.publishedAt
        );
    });
  }

  public listAdvisories(): AdvisoryRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM advisories ORDER BY actively_exploited DESC, id ASC')
      .all() as Record<string, unknown>[];
    return rows.map((r) => ({
      id: String(r.id),
      cve: r.cve ? String(r.cve) : null,
      ecosystem: String(r.ecosystem) as EcosystemType,
      packageName: String(r.package_name),
      introduced: r.introduced ? String(r.introduced) : null,
      fixed: r.fixed ? String(r.fixed) : null,
      severity: String(r.severity) as AdvisoryRecord['severity'],
      activelyExploited: Number(r.actively_exploited) === 1,
      cisaKev: Number(r.cisa_kev) === 1,
      summary: String(r.summary),
      publishedAt: String(r.published_at)
    }));
  }

  private mapReleaseRow(row: Record<string, unknown>): ReleaseSnapshotRecord {
    return {
      id: Number(row.id),
      org: String(row.org),
      repoFullName: String(row.repo_full_name),
      releaseTag: String(row.release_tag),
      commitSha: String(row.commit_sha),
      isPrivateRepo: Number(row.is_private) === 1,
      sbomSerialNumber: String(row.sbom_serial_number),
      sbomSpecVersion: String(row.sbom_spec_version),
      componentCount: Number(row.component_count),
      sbomSha256: String(row.sbom_sha256),
      sbomJson: String(row.sbom_json),
      openvexJson: String(row.openvex_json),
      releasedAt: String(row.released_at),
      createdAt: String(row.created_at)
    };
  }

  private mapFindingRow(row: Record<string, unknown>): VulnerabilityFindingRecord {
    return {
      id: Number(row.id),
      org: String(row.org),
      repoFullName: String(row.repo_full_name),
      releaseId: Number(row.release_id),
      releaseTag: String(row.release_tag),
      advisoryId: String(row.advisory_id),
      cve: row.cve ? String(row.cve) : null,
      purl: String(row.purl),
      packageName: String(row.package_name),
      installedVersion: String(row.installed_version),
      fixedVersion: row.fixed_version ? String(row.fixed_version) : null,
      severity: String(row.severity),
      activelyExploited: Number(row.actively_exploited) === 1,
      cisaKev: Number(row.cisa_kev) === 1,
      summary: String(row.summary),
      vexStatus: String(row.vex_status) as VexStatus,
      vexJustification: row.vex_justification
        ? (String(row.vex_justification) as VexJustification)
        : null,
      vexNotes: row.vex_notes ? String(row.vex_notes) : null,
      detectedAt: String(row.detected_at),
      earlyWarning24hDeadline: String(row.early_warning_24h_deadline),
      vulnerabilityNotification72hDeadline: String(row.vulnerability_notification_72h_deadline),
      finalReport14dDeadline: String(row.final_report_14d_deadline),
      enisaDraftPreparedAt: row.enisa_draft_prepared_at
        ? String(row.enisa_draft_prepared_at)
        : null,
      humanSubmissionAcknowledgedAt: row.human_submission_acknowledged_at
        ? String(row.human_submission_acknowledged_at)
        : null,
      updatedAt: String(row.updated_at)
    };
  }

  /**
   * Stores a CycloneDX 1.6 SBOM snapshot for a release, immediately scans it against current
   * OSV/CISA-KEV advisories, computes CRA Article 14 SLA clocks, and persists OpenVEX v0.2.0 JSON.
   */
  public ingestReleaseSnapshot(params: {
    org: string;
    repoFullName: string;
    releaseTag: string;
    commitSha: string;
    isPrivateRepo: boolean;
    allowDowngradePrivateFlag?: boolean;
    sbom: unknown;
    releasedAt?: string;
    detectedAt?: string;
  }): {
    release: ReleaseSnapshotRecord;
    newFindings: VulnerabilityFindingRecord[];
    allFindings: VulnerabilityFindingRecord[];
  } {
    const nowIso = new Date().toISOString();
    const detectedAt = params.detectedAt ?? nowIso;
    const releasedAt = params.releasedAt ?? nowIso;

    const extracted = extractComponentsFromCycloneDx(params.sbom);
    const sbomJson = JSON.stringify(extracted.normalizedSbom);
    const sbomSha256 = createHash('sha256').update(sbomJson).digest('hex');
    const advisories = this.listAdvisories();
    const hits = matchComponentsAgainstAdvisories(extracted.components, advisories);

    return this.withImmediateTransaction(() => {
      const existing = this.db
        .prepare('SELECT id FROM release_snapshots WHERE repo_full_name = ? AND release_tag = ?')
        .get(params.repoFullName, params.releaseTag) as { id?: number } | undefined;

      const emptyVexPlaceholder = JSON.stringify(
        buildOpenVexDocument({
          org: params.org,
          repoFullName: params.repoFullName,
          releaseTag: params.releaseTag,
          statements: [],
          timestamp: nowIso
        })
      );

      let releaseId: number;
      if (existing?.id !== undefined) {
        releaseId = Number(existing.id);
        if (params.allowDowngradePrivateFlag === true) {
          this.db
            .prepare(`
              UPDATE release_snapshots SET
                commit_sha = ?,
                is_private = ?,
                sbom_serial_number = ?,
                sbom_spec_version = ?,
                component_count = ?,
                sbom_sha256 = ?,
                sbom_json = ?,
                released_at = ?
              WHERE id = ?
            `)
            .run(
              params.commitSha,
              params.isPrivateRepo ? 1 : 0,
              extracted.serialNumber,
              extracted.specVersion,
              extracted.components.length,
              sbomSha256,
              sbomJson,
              releasedAt,
              releaseId
            );
        } else {
          this.db
            .prepare(`
              UPDATE release_snapshots SET
                commit_sha = ?,
                is_private = MAX(is_private, ?),
                sbom_serial_number = ?,
                sbom_spec_version = ?,
                component_count = ?,
                sbom_sha256 = ?,
                sbom_json = ?,
                released_at = ?
              WHERE id = ?
            `)
            .run(
              params.commitSha,
              params.isPrivateRepo ? 1 : 0,
              extracted.serialNumber,
              extracted.specVersion,
              extracted.components.length,
              sbomSha256,
              sbomJson,
              releasedAt,
              releaseId
            );
        }
      } else {
        const ins = this.db
          .prepare(`
            INSERT INTO release_snapshots (
              org, repo_full_name, release_tag, commit_sha, is_private,
              sbom_serial_number, sbom_spec_version, component_count,
              sbom_sha256, sbom_json, openvex_json, released_at, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `)
          .run(
            params.org,
            params.repoFullName,
            params.releaseTag,
            params.commitSha,
            params.isPrivateRepo ? 1 : 0,
            extracted.serialNumber,
            extracted.specVersion,
            extracted.components.length,
            sbomSha256,
            sbomJson,
            emptyVexPlaceholder,
            releasedAt,
            nowIso
          );
        releaseId = Number(ins.lastInsertRowid);
      }

      const newFindings: VulnerabilityFindingRecord[] = [];
      for (const hit of hits) {
        const sla = computeCraSlaClock({
          detectedAt,
          activelyExploited: hit.advisory.activelyExploited
        });
        const insFind = this.db
          .prepare(`
            INSERT OR IGNORE INTO vulnerability_findings (
              org, repo_full_name, release_id, release_tag, advisory_id, cve,
              purl, package_name, installed_version, fixed_version, severity,
              actively_exploited, cisa_kev, summary, vex_status,
              detected_at, early_warning_24h_deadline,
              vulnerability_notification_72h_deadline, final_report_14d_deadline,
              updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'affected', ?, ?, ?, ?, ?)
          `)
          .run(
            params.org,
            params.repoFullName,
            releaseId,
            params.releaseTag,
            hit.advisory.id,
            hit.advisory.cve,
            hit.component.purl,
            hit.component.name,
            hit.component.version,
            hit.advisory.fixed,
            hit.advisory.severity,
            hit.advisory.activelyExploited ? 1 : 0,
            hit.advisory.cisaKev ? 1 : 0,
            hit.advisory.summary,
            sla.detectedAt,
            sla.earlyWarning24hDeadline,
            sla.vulnerabilityNotification72hDeadline,
            sla.finalReport14dDeadline,
            nowIso
          );

        if (Number(insFind.changes) > 0) {
          const row = this.db
            .prepare('SELECT * FROM vulnerability_findings WHERE id = ?')
            .get(Number(insFind.lastInsertRowid)) as Record<string, unknown>;
          newFindings.push(this.mapFindingRow(row));
        }
      }

      // Rebuild OpenVEX v0.2.0 directly from authoritative vulnerability_findings rows
      // so human VEX triage (not_affected/fixed/under_investigation) is NEVER overwritten on re-ingest!
      this.rebuildReleaseOpenVexInTx(
        releaseId,
        params.org,
        params.repoFullName,
        params.releaseTag,
        nowIso
      );

      this.appendAuditLogInTx(
        params.org,
        'RELEASE_SBOM_INGESTED',
        params.repoFullName,
        {
          releaseTag: params.releaseTag,
          sbomSerialNumber: extracted.serialNumber,
          componentCount: extracted.components.length,
          newFindingsCount: newFindings.length,
          activelyExploitedCount: newFindings.filter((f) => f.activelyExploited).length
        },
        nowIso
      );

      const relRow = this.db
        .prepare('SELECT * FROM release_snapshots WHERE id = ?')
        .get(releaseId) as Record<string, unknown>;
      const allFindingRows = this.db
        .prepare('SELECT * FROM vulnerability_findings WHERE release_id = ? ORDER BY id ASC')
        .all(releaseId) as Record<string, unknown>[];

      return {
        release: this.mapReleaseRow(relRow),
        newFindings,
        allFindings: allFindingRows.map((r) => this.mapFindingRow(r))
      };
    });
  }

  /**
   * Continuous Post-Release Monitoring: re-scans ALL stored release SBOM snapshots for an org
   * against the latest OSV/CISA-KEV advisory catalog and starts 24h ENISA SLA clocks for newly
   * discovered vulnerabilities in already-shipped historical releases!
   */
  public scanHistoricalReleasesForOrg(
    org: string,
    detectedAt?: string
  ): {
    releasesScanned: number;
    newlyDetectedFindings: VulnerabilityFindingRecord[];
  } {
    const nowIso = new Date().toISOString();
    const det = detectedAt ?? nowIso;
    const advisories = this.listAdvisories();
    const releases = this.listReleaseSnapshots(org, 500);
    const newlyDetected: VulnerabilityFindingRecord[] = [];

    this.withImmediateTransaction(() => {
      for (const rel of releases) {
        let parsedSbom: unknown;
        try {
          parsedSbom = JSON.parse(rel.sbomJson);
        } catch {
          continue;
        }
        const extracted = extractComponentsFromCycloneDx(parsedSbom);
        const hits = matchComponentsAgainstAdvisories(extracted.components, advisories);

        for (const hit of hits) {
          const sla = computeCraSlaClock({
            detectedAt: det,
            activelyExploited: hit.advisory.activelyExploited
          });
          const ins = this.db
            .prepare(`
              INSERT OR IGNORE INTO vulnerability_findings (
                org, repo_full_name, release_id, release_tag, advisory_id, cve,
                purl, package_name, installed_version, fixed_version, severity,
                actively_exploited, cisa_kev, summary, vex_status,
                detected_at, early_warning_24h_deadline,
                vulnerability_notification_72h_deadline, final_report_14d_deadline,
                updated_at
              ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'affected', ?, ?, ?, ?, ?)
            `)
            .run(
              org,
              rel.repoFullName,
              rel.id,
              rel.releaseTag,
              hit.advisory.id,
              hit.advisory.cve,
              hit.component.purl,
              hit.component.name,
              hit.component.version,
              hit.advisory.fixed,
              hit.advisory.severity,
              hit.advisory.activelyExploited ? 1 : 0,
              hit.advisory.cisaKev ? 1 : 0,
              hit.advisory.summary,
              sla.detectedAt,
              sla.earlyWarning24hDeadline,
              sla.vulnerabilityNotification72hDeadline,
              sla.finalReport14dDeadline,
              nowIso
            );

          if (Number(ins.changes) > 0) {
            const row = this.db
              .prepare('SELECT * FROM vulnerability_findings WHERE id = ?')
              .get(Number(ins.lastInsertRowid)) as Record<string, unknown>;
            newlyDetected.push(this.mapFindingRow(row));
          }
        }

        // Refresh release OpenVEX document from current findings
        this.rebuildReleaseOpenVexInTx(rel.id, org, rel.repoFullName, rel.releaseTag, nowIso);
      }

      this.appendAuditLogInTx(
        org,
        'POST_RELEASE_MONITOR_SCAN',
        null,
        {
          releasesScanned: releases.length,
          newlyDetectedCount: newlyDetected.length,
          activelyExploitedCount: newlyDetected.filter((f) => f.activelyExploited).length
        },
        nowIso
      );
    });

    return {
      releasesScanned: releases.length,
      newlyDetectedFindings: newlyDetected
    };
  }

  private rebuildReleaseOpenVexInTx(
    releaseId: number,
    org: string,
    repoFullName: string,
    releaseTag: string,
    nowIso: string
  ): void {
    const rows = this.db
      .prepare('SELECT * FROM vulnerability_findings WHERE release_id = ? ORDER BY id ASC')
      .all(releaseId) as Record<string, unknown>[];
    const findings = rows.map((r) => this.mapFindingRow(r));
    const vexDoc = buildOpenVexDocument({
      org,
      repoFullName,
      releaseTag,
      statements: findings.map((f) => ({
        vulnerabilityId: f.cve ?? f.advisoryId,
        summary: f.summary,
        purl: f.purl,
        status: f.vexStatus,
        justification: f.vexJustification,
        notes: f.vexNotes,
        fixedVersion: f.fixedVersion,
        activelyExploited: f.activelyExploited,
        timestamp: f.updatedAt
      })),
      timestamp: nowIso
    });
    this.db
      .prepare('UPDATE release_snapshots SET openvex_json = ? WHERE id = ?')
      .run(JSON.stringify(vexDoc), releaseId);
  }

  public updateFindingVex(params: {
    org: string;
    findingId: number;
    status: VexStatus;
    justification?: VexJustification | null;
    notes?: string | null;
  }): VulnerabilityFindingRecord | null {
    const nowIso = new Date().toISOString();
    return this.withImmediateTransaction(() => {
      const existing = this.db
        .prepare('SELECT * FROM vulnerability_findings WHERE id = ? AND org = ?')
        .get(params.findingId, params.org) as Record<string, unknown> | undefined;
      if (!existing) return null;

      const finding = this.mapFindingRow(existing);
      const just =
        params.status === 'not_affected'
          ? (params.justification ?? 'vulnerable_code_not_present')
          : null;

      this.db
        .prepare(`
          UPDATE vulnerability_findings
          SET vex_status = ?, vex_justification = ?, vex_notes = ?, updated_at = ?
          WHERE id = ? AND org = ?
        `)
        .run(params.status, just, params.notes ?? null, nowIso, params.findingId, params.org);

      this.rebuildReleaseOpenVexInTx(
        finding.releaseId,
        finding.org,
        finding.repoFullName,
        finding.releaseTag,
        nowIso
      );

      this.appendAuditLogInTx(
        params.org,
        'OPENVEX_UPDATED',
        finding.repoFullName,
        {
          findingId: params.findingId,
          advisoryId: finding.advisoryId,
          status: params.status,
          justification: just
        },
        nowIso
      );

      const updated = this.db
        .prepare('SELECT * FROM vulnerability_findings WHERE id = ?')
        .get(params.findingId) as Record<string, unknown>;
      return this.mapFindingRow(updated);
    });
  }

  public markEnisaDraftPrepared(org: string, findingId: number): void {
    const nowIso = new Date().toISOString();
    this.withImmediateTransaction(() => {
      this.db
        .prepare(`
          UPDATE vulnerability_findings
          SET enisa_draft_prepared_at = COALESCE(enisa_draft_prepared_at, ?), updated_at = ?
          WHERE id = ? AND org = ?
        `)
        .run(nowIso, nowIso, findingId, org);
    });
  }

  public listReleaseSnapshots(org: string, limit = 50): ReleaseSnapshotRecord[] {
    const rows = this.db
      .prepare('SELECT * FROM release_snapshots WHERE org = ? ORDER BY created_at DESC, id DESC LIMIT ?')
      .all(org, limit) as Record<string, unknown>[];
    return rows.map((r) => this.mapReleaseRow(r));
  }

  public getReleaseSnapshotById(org: string, id: number): ReleaseSnapshotRecord | null {
    const row = this.db
      .prepare('SELECT * FROM release_snapshots WHERE org = ? AND id = ?')
      .get(org, id) as Record<string, unknown> | undefined;
    return row ? this.mapReleaseRow(row) : null;
  }

  public listFindings(org: string, limit = 100): VulnerabilityFindingRecord[] {
    const rows = this.db
      .prepare(
        'SELECT * FROM vulnerability_findings WHERE org = ? ORDER BY actively_exploited DESC, detected_at DESC, id DESC LIMIT ?'
      )
      .all(org, limit) as Record<string, unknown>[];
    return rows.map((r) => this.mapFindingRow(r));
  }

  public getFindingById(org: string, findingId: number): VulnerabilityFindingRecord | null {
    const row = this.db
      .prepare('SELECT * FROM vulnerability_findings WHERE org = ? AND id = ?')
      .get(org, findingId) as Record<string, unknown> | undefined;
    return row ? this.mapFindingRow(row) : null;
  }

  public appendAuditLog(
    org: string,
    eventType: string,
    repoFullName: string | null,
    detail: Record<string, unknown>
  ): void {
    const nowIso = new Date().toISOString();
    this.withImmediateTransaction(() => {
      this.appendAuditLogInTx(org, eventType, repoFullName, detail, nowIso);
    });
  }

  private appendAuditLogInTx(
    org: string,
    eventType: string,
    repoFullName: string | null,
    detail: Record<string, unknown>,
    timestamp: string
  ): void {
    const prevRow = this.db
      .prepare('SELECT entry_hash FROM audit_logs ORDER BY id DESC LIMIT 1')
      .get() as { entry_hash?: string } | undefined;
    const prevHash = prevRow?.entry_hash ?? GENESIS_HASH;
    const detailJson = JSON.stringify(detail);
    const material = `${prevHash}|${timestamp}|${org}|${eventType}|${repoFullName ?? ''}|${detailJson}`;
    const entryHash = createHash('sha256').update(material).digest('hex');

    this.db
      .prepare(`
        INSERT INTO audit_logs (timestamp, org, event_type, repo_full_name, detail_json, prev_hash, entry_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?)
      `)
      .run(timestamp, org, eventType, repoFullName, detailJson, prevHash, entryHash);
  }

  public listAuditLogs(org: string, limit = 50): AuditLogEntry[] {
    const rows = this.db
      .prepare('SELECT * FROM audit_logs WHERE org = ? ORDER BY id DESC LIMIT ?')
      .all(org, limit) as Record<string, unknown>[];
    return rows.map((r) => ({
      id: Number(r.id),
      timestamp: String(r.timestamp),
      org: String(r.org),
      eventType: String(r.event_type),
      repoFullName: r.repo_full_name ? String(r.repo_full_name) : null,
      detailJson: String(r.detail_json),
      prevHash: String(r.prev_hash),
      entryHash: String(r.entry_hash)
    }));
  }

  public verifyAuditChain(): { valid: boolean; totalEntries: number; brokenAtId?: number } {
    const rows = this.db
      .prepare('SELECT * FROM audit_logs ORDER BY id ASC')
      .all() as Record<string, unknown>[];
    let expectedPrev = GENESIS_HASH;
    for (const r of rows) {
      const id = Number(r.id);
      const prevHash = String(r.prev_hash);
      if (prevHash !== expectedPrev) {
        return { valid: false, totalEntries: rows.length, brokenAtId: id };
      }
      const material = `${prevHash}|${String(r.timestamp)}|${String(r.org)}|${String(r.event_type)}|${r.repo_full_name ? String(r.repo_full_name) : ''}|${String(r.detail_json)}`;
      const computed = createHash('sha256').update(material).digest('hex');
      if (computed !== String(r.entry_hash)) {
        return { valid: false, totalEntries: rows.length, brokenAtId: id };
      }
      expectedPrev = computed;
    }
    return { valid: true, totalEntries: rows.length };
  }
}

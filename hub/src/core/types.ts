export type PlanTier = 'free' | 'pro' | 'scale';
export type BillingStatus = 'active' | 'trialing' | 'past_due' | 'canceled';
export type AlertProvider = 'slack' | 'discord' | 'json';
export type EcosystemType = 'npm' | 'cargo' | 'pypi';
export type VexStatus = 'affected' | 'not_affected' | 'fixed' | 'under_investigation';
export type VexJustification =
  | 'component_not_present'
  | 'vulnerable_code_not_present'
  | 'vulnerable_code_not_in_execute_path'
  | 'vulnerable_code_cannot_be_controlled_by_adversary'
  | 'inline_mitigations_already_exist';

export type CraUrgency =
  | 'BREACHED_24H'
  | 'CRITICAL_UNDER_6H'
  | 'ACTIVE_24H_WINDOW'
  | 'ADVISORY_NON_KEV'
  | 'MITIGATED';

export interface SbomHash {
  readonly alg: string;
  readonly content: string;
}

export interface SbomComponent {
  readonly type?: string;
  readonly name: string;
  readonly version: string;
  readonly purl: string;
  readonly ecosystem: EcosystemType;
  readonly hashes: readonly SbomHash[];
  readonly license?: string;
}

export interface CycloneDx16Sbom {
  readonly $schema?: string;
  readonly bomFormat: 'CycloneDX';
  readonly specVersion: '1.6';
  readonly serialNumber: string;
  readonly version: number;
  readonly metadata?: {
    readonly timestamp?: string;
    readonly component?: {
      readonly type?: string;
      readonly name?: string;
      readonly version?: string;
    };
  };
  readonly components: readonly {
    readonly type?: string;
    readonly 'bom-ref'?: string;
    readonly name: string;
    readonly version: string;
    readonly purl: string;
    readonly hashes?: readonly SbomHash[];
  }[];
}

export interface AdvisoryRecord {
  readonly id: string;
  readonly cve: string | null;
  readonly ecosystem: EcosystemType;
  readonly packageName: string;
  readonly introduced: string | null;
  readonly fixed: string | null;
  readonly severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  readonly activelyExploited: boolean;
  readonly cisaKev: boolean;
  readonly summary: string;
  readonly publishedAt: string;
}

export interface CraSlaClock {
  readonly detectedAt: string;
  readonly earlyWarning24hDeadline: string;
  readonly vulnerabilityNotification72hDeadline: string;
  readonly finalReport14dDeadline: string;
  readonly earlyWarningRemainingSeconds: number;
  readonly vulnerabilityNotificationRemainingSeconds: number;
  readonly finalReportRemainingSeconds: number;
  readonly enisa24hRequired: boolean;
  readonly urgency: CraUrgency;
}

export interface OrgPolicy {
  readonly org: string;
  readonly plan: PlanTier;
  readonly maxPrivateRepos: number;
  readonly billingStatus: BillingStatus;
  readonly polarSubscriptionId: string | null;
  readonly polarCustomerId: string | null;
  readonly manufacturerName: string;
  readonly csirtMemberState: string;
  readonly securityContactEmail: string | null;
  readonly alertWebhookUrl: string | null;
  readonly alertProvider: AlertProvider;
  readonly enisa24hAutoAlert: boolean;
  readonly notifyNonKev: boolean;
  readonly updatedAt: string;
}

export interface EditableOrgPolicyInput {
  manufacturerName?: string;
  csirtMemberState?: string;
  securityContactEmail?: string | null;
  alertWebhookUrl?: string | null;
  alertProvider?: AlertProvider;
  enisa24hAutoAlert?: boolean;
  notifyNonKev?: boolean;
}

export interface ReleaseSnapshotRecord {
  readonly id: number;
  readonly org: string;
  readonly repoFullName: string;
  readonly releaseTag: string;
  readonly commitSha: string;
  readonly isPrivateRepo: boolean;
  readonly sbomSerialNumber: string;
  readonly sbomSpecVersion: string;
  readonly componentCount: number;
  readonly sbomSha256: string;
  readonly sbomJson: string;
  readonly openvexJson: string;
  readonly releasedAt: string;
  readonly createdAt: string;
}

export interface VulnerabilityFindingRecord {
  readonly id: number;
  readonly org: string;
  readonly repoFullName: string;
  readonly releaseId: number;
  readonly releaseTag: string;
  readonly advisoryId: string;
  readonly cve: string | null;
  readonly purl: string;
  readonly packageName: string;
  readonly installedVersion: string;
  readonly fixedVersion: string | null;
  readonly severity: string;
  readonly activelyExploited: boolean;
  readonly cisaKev: boolean;
  readonly summary: string;
  readonly vexStatus: VexStatus;
  readonly vexJustification: VexJustification | null;
  readonly vexNotes: string | null;
  readonly detectedAt: string;
  readonly earlyWarning24hDeadline: string;
  readonly vulnerabilityNotification72hDeadline: string;
  readonly finalReport14dDeadline: string;
  readonly enisaDraftPreparedAt: string | null;
  readonly humanSubmissionAcknowledgedAt: string | null;
  readonly updatedAt: string;
}

export interface AuditLogEntry {
  readonly id: number;
  readonly timestamp: string;
  readonly org: string;
  readonly eventType: string;
  readonly repoFullName: string | null;
  readonly detailJson: string;
  readonly prevHash: string;
  readonly entryHash: string;
}

export interface EnisaEarlyWarningDraft {
  readonly legalDisclaimer: string;
  readonly humanSubmissionRequired: true;
  readonly statutoryBasis: string;
  readonly documentType: 'ENISA_CSIRT_EARLY_WARNING_DRAFT';
  readonly generatedAt: string;
  readonly findingId: number;
  readonly organization: {
    readonly githubOrg: string;
    readonly manufacturerName: string;
    readonly csirtMemberState: string;
    readonly securityContactEmail: string | null;
  };
  readonly affectedProduct: {
    readonly repository: string;
    readonly releaseTag: string;
    readonly sbomSerialNumber: string;
    readonly componentPurl: string;
    readonly packageName: string;
    readonly installedVersion: string;
    readonly fixedVersion: string | null;
  };
  readonly vulnerability: {
    readonly advisoryId: string;
    readonly cve: string | null;
    readonly severity: string;
    readonly activelyExploited: boolean;
    readonly cisaKev: boolean;
    readonly summary: string;
    readonly openVexStatus: VexStatus;
    readonly openVexJustification: VexJustification | null;
  };
  readonly craArticle14Sla: CraSlaClock;
  readonly mandatorySubmissionChecklist: readonly string[];
}

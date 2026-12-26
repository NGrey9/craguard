import type {
  CraSlaClock,
  CraUrgency,
  EnisaEarlyWarningDraft,
  OrgPolicy,
  ReleaseSnapshotRecord,
  VulnerabilityFindingRecord
} from './types.js';

export const HOURS_24_MS = 24 * 60 * 60 * 1000;
export const HOURS_72_MS = 72 * 60 * 60 * 1000;
export const DAYS_14_MS = 14 * 24 * 60 * 60 * 1000;

export const ENISA_LEGAL_DISCLAIMER =
  'LEGAL DISCLAIMER: CRAGuard Hub is an automated technical evidence & compliance preparation tool ONLY. ' +
  'It does NOT submit notifications to ENISA or national CSIRTs and does NOT constitute legal advice. ' +
  'A designated human security/compliance officer MUST review, verify accuracy, and manually submit the ' +
  'official report via the ENISA Single Reporting Platform (SRP) / designated national CSIRT portal within ' +
  'the statutory EU Cyber Resilience Act (Regulation (EU) 2024/2847) Article 14 deadlines.';

/**
 * Computes EU CRA Article 14 SLA deadlines and remaining seconds:
 * - 24h: Early Warning to ENISA / CSIRT (Article 14(2)(a))
 * - 72h: Vulnerability Notification (Article 14(2)(b))
 * - 14d: Final Report after corrective/mitigating measure available (Article 14(2)(c))
 */
export function computeCraSlaClock(params: {
  detectedAt: string;
  activelyExploited: boolean;
  vexStatus?: string;
  now?: Date;
}): CraSlaClock {
  const detectedMs = Date.parse(params.detectedAt);
  const baseMs = Number.isFinite(detectedMs) ? detectedMs : Date.now();
  const nowMs = (params.now ?? new Date()).getTime();

  const ewMs = baseMs + HOURS_24_MS;
  const vnMs = baseMs + HOURS_72_MS;
  const frMs = baseMs + DAYS_14_MS;

  const ewRemSec = Math.floor((ewMs - nowMs) / 1000);
  const vnRemSec = Math.floor((vnMs - nowMs) / 1000);
  const frRemSec = Math.floor((frMs - nowMs) / 1000);

  const isMitigated = params.vexStatus === 'not_affected' || params.vexStatus === 'fixed';
  const enisa24hRequired = params.activelyExploited && !isMitigated;

  let urgency: CraUrgency;
  if (isMitigated) {
    urgency = 'MITIGATED';
  } else if (!params.activelyExploited) {
    urgency = 'ADVISORY_NON_KEV';
  } else if (ewRemSec <= 0) {
    urgency = 'BREACHED_24H';
  } else if (ewRemSec <= 6 * 3600) {
    urgency = 'CRITICAL_UNDER_6H';
  } else {
    urgency = 'ACTIVE_24H_WINDOW';
  }

  return {
    detectedAt: new Date(baseMs).toISOString(),
    earlyWarning24hDeadline: new Date(ewMs).toISOString(),
    vulnerabilityNotification72hDeadline: new Date(vnMs).toISOString(),
    finalReport14dDeadline: new Date(frMs).toISOString(),
    earlyWarningRemainingSeconds: ewRemSec,
    vulnerabilityNotificationRemainingSeconds: vnRemSec,
    finalReportRemainingSeconds: frRemSec,
    enisa24hRequired,
    urgency
  };
}

export function formatRemainingDuration(seconds: number): string {
  const overdue = seconds < 0;
  const abs = Math.abs(seconds);
  const days = Math.floor(abs / 86400);
  const hours = Math.floor((abs % 86400) / 3600);
  const mins = Math.floor((abs % 3600) / 60);
  const core = days > 0 ? `${days}d ${hours}h ${mins}m` : `${hours}h ${mins}m`;
  return overdue ? `OVERDUE by ${core}` : `${core} remaining`;
}

/**
 * Generates an ENISA CSIRT Early Warning Draft JSON object for a detected vulnerability finding.
 */
export function buildEnisaEarlyWarningDraft(params: {
  policy: OrgPolicy;
  release: ReleaseSnapshotRecord;
  finding: VulnerabilityFindingRecord;
  now?: Date;
}): EnisaEarlyWarningDraft {
  const now = params.now ?? new Date();
  const sla = computeCraSlaClock({
    detectedAt: params.finding.detectedAt,
    activelyExploited: params.finding.activelyExploited,
    vexStatus: params.finding.vexStatus,
    now
  });

  return {
    legalDisclaimer: ENISA_LEGAL_DISCLAIMER,
    humanSubmissionRequired: true,
    statutoryBasis:
      'Regulation (EU) 2024/2847 (Cyber Resilience Act) — Article 14(1)–(2) (effective 11 September 2026)',
    documentType: 'ENISA_CSIRT_EARLY_WARNING_DRAFT',
    generatedAt: now.toISOString(),
    findingId: params.finding.id,
    organization: {
      githubOrg: params.policy.org,
      manufacturerName: params.policy.manufacturerName,
      csirtMemberState: params.policy.csirtMemberState,
      securityContactEmail: params.policy.securityContactEmail
    },
    affectedProduct: {
      repository: params.release.repoFullName,
      releaseTag: params.release.releaseTag,
      sbomSerialNumber: params.release.sbomSerialNumber,
      componentPurl: params.finding.purl,
      packageName: params.finding.packageName,
      installedVersion: params.finding.installedVersion,
      fixedVersion: params.finding.fixedVersion
    },
    vulnerability: {
      advisoryId: params.finding.advisoryId,
      cve: params.finding.cve,
      severity: params.finding.severity,
      activelyExploited: params.finding.activelyExploited,
      cisaKev: params.finding.cisaKev,
      summary: params.finding.summary,
      openVexStatus: params.finding.vexStatus,
      openVexJustification: params.finding.vexJustification
    },
    craArticle14Sla: sla,
    mandatorySubmissionChecklist: [
      'Confirm whether the vulnerability is actively exploited in the EU market for this product release.',
      'Indicate EU Member States where the affected product with digital elements has been made available.',
      'Verify contact details of the designated manufacturer security officer and coordinator CSIRT.',
      'Submit Stage 1 Early Warning via ENISA Single Reporting Platform (SRP) before the 24h deadline.',
      'Prepare Stage 2 Vulnerability Notification (72h) including initial severity, exploitation indicators, and corrective measures.',
      'Prepare Stage 3 Final Report (14d after corrective/mitigating measure is available) and publish updated OpenVEX document.'
    ]
  };
}

/**
 * Renders the ENISA CSIRT Early Warning Draft as clean Markdown ready for human compliance review.
 */
export function renderEnisaDraftMarkdown(draft: EnisaEarlyWarningDraft): string {
  const vulnLabel = draft.vulnerability.cve
    ? `${draft.vulnerability.cve} (${draft.vulnerability.advisoryId})`
    : draft.vulnerability.advisoryId;

  return [
    '# ENISA / CSIRT Early Warning Draft — EU CRA Article 14',
    '',
    `> **WARNING — HUMAN SUBMISSION REQUIRED:** ${draft.legalDisclaimer}`,
    '',
    '## 1. Statutory Deadlines (Article 14 SLA Clock)',
    `- **Statutory Basis:** ${draft.statutoryBasis}`,
    `- **Finding ID:** \`#${draft.findingId}\``,
    `- **Generated At (UTC):** \`${draft.generatedAt}\``,
    `- **Detected At (UTC):** \`${draft.craArticle14Sla.detectedAt}\``,
    `- **Stage 1 — 24h Early Warning Deadline:** \`${draft.craArticle14Sla.earlyWarning24hDeadline}\` (${formatRemainingDuration(draft.craArticle14Sla.earlyWarningRemainingSeconds)})`,
    `- **Stage 2 — 72h Vulnerability Notification Deadline:** \`${draft.craArticle14Sla.vulnerabilityNotification72hDeadline}\` (${formatRemainingDuration(draft.craArticle14Sla.vulnerabilityNotificationRemainingSeconds)})`,
    `- **Stage 3 — 14d Final Report Deadline:** \`${draft.craArticle14Sla.finalReport14dDeadline}\` (${formatRemainingDuration(draft.craArticle14Sla.finalReportRemainingSeconds)})`,
    `- **Urgency Classification:** \`${draft.craArticle14Sla.urgency}\``,
    '',
    '## 2. Manufacturer & Reporting Contact',
    `- **Manufacturer Name:** ${draft.organization.manufacturerName}`,
    `- **GitHub Organization:** \`${draft.organization.githubOrg}\``,
    `- **Designated CSIRT Member State:** \`${draft.organization.csirtMemberState}\``,
    `- **Security Contact Email:** ${draft.organization.securityContactEmail ?? 'Not configured — MUST populate before submission'}`,
    '',
    '## 3. Affected Product With Digital Elements',
    `- **Repository:** \`${draft.affectedProduct.repository}\``,
    `- **Release Tag:** \`${draft.affectedProduct.releaseTag}\``,
    `- **CycloneDX 1.6 SBOM Serial:** \`${draft.affectedProduct.sbomSerialNumber}\``,
    `- **Component PURL:** \`${draft.affectedProduct.componentPurl}\``,
    `- **Installed Version:** \`${draft.affectedProduct.installedVersion}\``,
    `- **Fixed Version:** \`${draft.affectedProduct.fixedVersion ?? 'Pending vendor fix'}\``,
    '',
    '## 4. Vulnerability & OpenVEX Assessment',
    `- **Identifier:** \`${vulnLabel}\``,
    `- **Severity:** \`${draft.vulnerability.severity}\``,
    `- **Actively Exploited:** \`${draft.vulnerability.activelyExploited ? 'YES' : 'NO'}\` (CISA KEV: \`${draft.vulnerability.cisaKev ? 'YES' : 'NO'}\`)`,
    `- **OpenVEX Status:** \`${draft.vulnerability.openVexStatus}\`${draft.vulnerability.openVexJustification ? ` (Justification: \`${draft.vulnerability.openVexJustification}\`)` : ''}`,
    `- **Summary:** ${draft.vulnerability.summary}`,
    '',
    '## 5. Human Officer Pre-Submission Checklist',
    ...draft.mandatorySubmissionChecklist.map((item) => `- [ ] ${item}`),
    ''
  ].join('\n');
}

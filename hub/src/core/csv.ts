import { computeCraSlaClock } from './sla.js';
import type { VulnerabilityFindingRecord } from './types.js';

/**
 * Leading characters that spreadsheet engines (Excel, LibreOffice Calc, Google Sheets)
 * can interpret as formulas / DDE commands — including when preceded by ASCII whitespace.
 */
const FORMULA_TRIGGER_RE = /^[\s]*[=+\-@\t\r\n]/;

/**
 * Neutralizes CSV Formula Injection (DDE / spreadsheet formula execution) and applies RFC 4180 quoting.
 */
export function sanitizeCsvCell(
  value: string | number | bigint | boolean | null | undefined
): string {
  if (value === null || value === undefined) {
    return '';
  }

  let text = String(value);

  // Neutralize leading control chars or spreadsheet formula prefixes (=, +, -, @, tab, CR, LF)
  if (text.length > 0 && (FORMULA_TRIGGER_RE.test(text) || /^[\t\r\n]/.test(text))) {
    text = `'${text}`;
  }

  // Replace raw CR/LF inside cells with spaces to prevent record-splitting injection
  text = text.replace(/\r\n|\r|\n/g, ' ');

  // Quote if contains comma, double-quote, leading/trailing whitespace, or neutralization apostrophe
  if (
    text.includes(',') ||
    text.includes('"') ||
    text.startsWith("'") ||
    /^\s|\s$/.test(text)
  ) {
    return `"${text.replace(/"/g, '""')}"`;
  }

  return text;
}

/**
 * Sanitizes a filename fragment for HTTP Content-Disposition headers to prevent
 * header injection (CRLF), path traversal, and parameter smuggling.
 */
export function sanitizeFilenameSegment(raw: string, fallback = 'export'): string {
  const cleaned = raw
    .replace(/[\r\n\t\0]/g, '')
    .replace(/[^A-Za-z0-9._-]/g, '_')
    .replace(/\.{2,}/g, '_')
    .replace(/^[._-]+|[._-]+$/g, '')
    .slice(0, 64);
  return cleaned.length > 0 ? cleaned : fallback;
}

/**
 * Builds a strict RFC 6266 Content-Disposition attachment header.
 */
export function buildSafeContentDisposition(
  org: string,
  dateIso: string,
  ext: 'csv' | 'md' | 'json' = 'csv'
): string {
  const safeOrg = sanitizeFilenameSegment(org, 'org');
  const safeDate = sanitizeFilenameSegment(dateIso.slice(0, 10), 'cra-report');
  const filename = `craguard-${safeOrg}-${safeDate}.${ext}`;
  return `attachment; filename="${filename}"`;
}

export const CRA_COMPLIANCE_CSV_HEADERS = [
  'finding_id',
  'org',
  'repo',
  'release_tag',
  'advisory_id',
  'cve',
  'purl',
  'package_name',
  'installed_version',
  'fixed_version',
  'severity',
  'actively_exploited',
  'cisa_kev',
  'vex_status',
  'vex_justification',
  'cra_urgency',
  'enisa_24h_required',
  'detected_at',
  'early_warning_24h_deadline',
  'vulnerability_notification_72h_deadline',
  'final_report_14d_deadline',
  'summary'
] as const;

/**
 * Generates an RFC 4180 EU CRA Article 14 Compliance Findings CSV with formula-injection protection.
 */
export function exportComplianceFindingsCsv(
  findings: readonly VulnerabilityFindingRecord[],
  now = new Date()
): string {
  const lines: string[] = [CRA_COMPLIANCE_CSV_HEADERS.join(',')];

  for (const f of findings) {
    const sla = computeCraSlaClock({
      detectedAt: f.detectedAt,
      activelyExploited: f.activelyExploited,
      vexStatus: f.vexStatus,
      now
    });

    const row = [
      f.id,
      f.org,
      f.repoFullName,
      f.releaseTag,
      f.advisoryId,
      f.cve ?? '',
      f.purl,
      f.packageName,
      f.installedVersion,
      f.fixedVersion ?? '',
      f.severity,
      f.activelyExploited ? 'true' : 'false',
      f.cisaKev ? 'true' : 'false',
      f.vexStatus,
      f.vexJustification ?? '',
      sla.urgency,
      sla.enisa24hRequired ? 'true' : 'false',
      f.detectedAt,
      f.earlyWarning24hDeadline,
      f.vulnerabilityNotification72hDeadline,
      f.finalReport14dDeadline,
      f.summary
    ].map(sanitizeCsvCell);

    lines.push(row.join(','));
  }

  return `${lines.join('\r\n')}\r\n`;
}

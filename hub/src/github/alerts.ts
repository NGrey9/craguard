import type { AlertProvider, VulnerabilityFindingRecord } from '../core/types.js';
import {
  safeFetchWithSsrfGuard,
  SsrfBlockedError,
  type SsrfValidationOptions
} from '../security/ssrf.js';

export interface SendAlertOptions extends SsrfValidationOptions {
  readonly timeoutMs?: number;
  readonly fetchImpl?: typeof fetch;
}

export interface AlertDispatchResult {
  readonly sent: boolean;
  readonly statusCode?: number;
  readonly blockedBySsrf?: boolean;
  readonly error?: string;
}

export async function dispatchCraAlertWebhook(params: {
  webhookUrl: string;
  provider: AlertProvider;
  org: string;
  finding: VulnerabilityFindingRecord;
  options?: SendAlertOptions;
}): Promise<AlertDispatchResult> {
  const vulnLabel = params.finding.cve ?? params.finding.advisoryId;
  const headline = params.finding.activelyExploited
    ? `[CRAGuard 24h ENISA SLA] Actively exploited ${vulnLabel} detected in ${params.finding.repoFullName}@${params.finding.releaseTag}`
    : `[CRAGuard CRA Advisory] ${vulnLabel} detected in ${params.finding.repoFullName}@${params.finding.releaseTag}`;

  const details =
    `Package: ${params.finding.purl} | Severity: ${params.finding.severity} | ` +
    `24h Early Warning Deadline: ${params.finding.earlyWarning24hDeadline} | ` +
    `72h Notification: ${params.finding.vulnerabilityNotification72hDeadline} | ` +
    `14d Final Report: ${params.finding.finalReport14dDeadline}. ` +
    `Human officer must verify and submit via ENISA SRP.`;

  let bodyObj: Record<string, unknown>;
  if (params.provider === 'slack') {
    bodyObj = { text: `*${headline}*\n${details}` };
  } else if (params.provider === 'discord') {
    bodyObj = { content: `**${headline}**\n${details}` };
  } else {
    bodyObj = {
      event: 'cra_article14_alert',
      org: params.org,
      findingId: params.finding.id,
      repo: params.finding.repoFullName,
      releaseTag: params.finding.releaseTag,
      advisoryId: params.finding.advisoryId,
      cve: params.finding.cve,
      purl: params.finding.purl,
      activelyExploited: params.finding.activelyExploited,
      cisaKev: params.finding.cisaKev,
      earlyWarning24hDeadline: params.finding.earlyWarning24hDeadline,
      vulnerabilityNotification72hDeadline: params.finding.vulnerabilityNotification72hDeadline,
      finalReport14dDeadline: params.finding.finalReport14dDeadline,
      headline,
      legalNotice: 'Human compliance officer required for official ENISA/CSIRT submission.'
    };
  }

  try {
    const response = await safeFetchWithSsrfGuard(params.webhookUrl, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'CRAGuard-Hub/1.0'
      },
      body: JSON.stringify(bodyObj),
      timeoutMs: params.options?.timeoutMs ?? 5000,
      allowHttpForTests: params.options?.allowHttpForTests,
      allowLoopbackHostsForTests: params.options?.allowLoopbackHostsForTests,
      dnsResolver: params.options?.dnsResolver,
      fetchImpl: params.options?.fetchImpl,
      allowValidatedRedirects: false
    });
    return { sent: response.ok, statusCode: response.status };
  } catch (err) {
    if (err instanceof SsrfBlockedError) {
      return { sent: false, blockedBySsrf: true, error: err.message };
    }
    return {
      sent: false,
      error: err instanceof Error ? err.message : 'Alert webhook delivery failed.'
    };
  }
}

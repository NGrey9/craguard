import type { FastifyInstance } from 'fastify';
import {
  computeCraSlaClock,
  ENISA_LEGAL_DISCLAIMER,
  formatRemainingDuration
} from '../../core/sla.js';
import type { ComplianceStore } from '../../core/store.js';
import {
  assertSafeGitHubSegment,
  GitHubValidationError
} from '../../github/validation.js';
import { authorizeApiRequest } from '../../security/auth.js';
import { PLAN_ENTITLEMENTS } from '../../security/billing.js';
import { escapeHtml, redactWebhookUrl, STRICT_DASHBOARD_CSP } from '../../security/html.js';

export interface UiRoutesDeps {
  readonly store: ComplianceStore;
  readonly apiKey: string;
  readonly defaultOrg: string;
}

const DASHBOARD_CSS = `:root {
  --bg: #0b1120;
  --panel: #111827;
  --panel-border: #1f2937;
  --text: #f3f4f6;
  --muted: #9ca3af;
  --accent: #38bdf8;
  --ok: #22c55e;
  --warn: #f59e0b;
  --danger: #ef4444;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.5;
}
header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 1rem;
  padding: 1.25rem 2rem;
  border-bottom: 1px solid var(--panel-border);
  background: #0f172a;
}
.brand { font-weight: 700; font-size: 1.25rem; letter-spacing: -0.02em; }
.brand span { color: var(--accent); }
.badge {
  display: inline-block;
  padding: 0.2rem 0.6rem;
  border-radius: 999px;
  font-size: 0.78rem;
  font-weight: 600;
  font-family: var(--mono);
  background: #1e293b;
  color: var(--accent);
}
.badge-danger { background: rgba(239,68,68,0.2); color: #fca5a5; }
.badge-warn { background: rgba(245,158,11,0.2); color: #fcd34d; }
.badge-ok { background: rgba(34,197,94,0.2); color: #86efac; }
main { max-width: 1240px; margin: 0 auto; padding: 1.5rem 2rem 3rem; }
.notice {
  background: rgba(245, 158, 11, 0.12);
  border: 1px solid rgba(245, 158, 11, 0.45);
  color: #fde68a;
  padding: 0.85rem 1rem;
  border-radius: 0.6rem;
  font-size: 0.84rem;
  margin-bottom: 1.25rem;
}
.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
  gap: 1rem;
  margin-bottom: 1.5rem;
}
.card {
  background: var(--panel);
  border: 1px solid var(--panel-border);
  border-radius: 0.75rem;
  padding: 1.1rem 1.25rem;
}
.card h2 { margin: 0 0 0.75rem; font-size: 1rem; color: var(--text); }
.metric-label { font-size: 0.78rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
.metric-value { font-size: 1.65rem; font-weight: 700; font-family: var(--mono); margin-top: 0.25rem; }
.metric-sub { font-size: 0.82rem; color: var(--muted); margin-top: 0.2rem; }
.toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 0.75rem;
  align-items: flex-end;
  margin-bottom: 1.25rem;
}
input, select, button {
  background: #0f172a;
  color: var(--text);
  border: 1px solid #334155;
  border-radius: 0.45rem;
  padding: 0.45rem 0.75rem;
  font-size: 0.86rem;
}
button {
  cursor: pointer;
  background: #0284c7;
  border-color: #0284c7;
  font-weight: 600;
}
button.secondary { background: #1e293b; border-color: #334155; }
table { width: 100%; border-collapse: collapse; font-size: 0.85rem; }
th, td {
  text-align: left;
  padding: 0.6rem 0.7rem;
  border-bottom: 1px solid var(--panel-border);
  vertical-align: top;
}
th { color: var(--muted); font-weight: 600; font-size: 0.76rem; text-transform: uppercase; }
code { font-family: var(--mono); font-size: 0.81rem; }
.table-wrap { overflow-x: auto; }
.section { margin-bottom: 1.5rem; }
.form-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: 0.85rem;
  margin-bottom: 0.9rem;
}
label { display: flex; flex-direction: column; gap: 0.3rem; font-size: 0.82rem; color: var(--muted); }
#status-banner {
  padding: 0.65rem 1rem;
  border-radius: 0.5rem;
  margin-bottom: 1rem;
  display: none;
  font-size: 0.88rem;
}
#status-banner.show { display: block; }
#status-banner.ok { background: rgba(34,197,94,0.15); border: 1px solid #22c55e; color: #bbf7d0; }
#status-banner.err { background: rgba(239,68,68,0.15); border: 1px solid #ef4444; color: #fecaca; }
pre {
  background: #0f172a;
  border: 1px solid #1e293b;
  padding: 0.85rem;
  border-radius: 0.5rem;
  overflow-x: auto;
  font-size: 0.8rem;
}
`;

const DASHBOARD_JS = `'use strict';
(function () {
  var root = document.getElementById('cg-app');
  if (!root) return;
  var org = root.getAttribute('data-org') || 'default-org';
  var banner = document.getElementById('status-banner');
  var apiKeyInput = document.getElementById('cg-api-key');

  function showStatus(message, isError) {
    if (!banner) return;
    banner.textContent = message;
    banner.className = isError ? 'show err' : 'show ok';
  }

  function buildHeaders(withJson) {
    var headers = {};
    if (withJson) headers['Content-Type'] = 'application/json';
    var key = apiKeyInput ? apiKeyInput.value.trim() : '';
    if (key) headers['Authorization'] = 'Bearer ' + key;
    return headers;
  }

  var authForm = document.getElementById('cg-auth-form');
  if (authForm) {
    authForm.addEventListener('submit', function (event) {
      event.preventDefault();
      var key = apiKeyInput ? apiKeyInput.value.trim() : '';
      if (!key) {
        showStatus('Please enter a valid CRAGuard Admin API key.', true);
        return;
      }
      fetch('/api/dashboard?org=' + encodeURIComponent(org), {
        method: 'GET',
        headers: { Authorization: 'Bearer ' + key }
      })
        .then(function (res) { return res.json().then(function (data) { return { status: res.status, data: data }; }); })
        .then(function (result) {
          if (!result.data.ok) {
            showStatus('Authentication failed (' + result.status + '): ' + (result.data.error || 'Unauthorized'), true);
            return;
          }
          showStatus('Authenticated for org ' + result.data.org + '. Active 24h ENISA alerts: ' + result.data.summary.activeEnisa24hCount, false);
          var container = document.getElementById('cg-live-summary');
          if (container) {
            while (container.firstChild) container.removeChild(container.firstChild);
            var pre = document.createElement('pre');
            pre.textContent = JSON.stringify(
              {
                org: result.data.org,
                plan: result.data.policy.planLabel,
                summary: result.data.summary
              },
              null,
              2
            );
            container.appendChild(pre);
          }
        })
        .catch(function (err) {
          showStatus('Network error: ' + String(err), true);
        });
    });
  }

  var policyForm = document.getElementById('cg-policy-form');
  if (policyForm) {
    policyForm.addEventListener('submit', function (event) {
      event.preventDefault();
      var contactVal = document.getElementById('cg-contact-email').value.trim();
      var payload = {
        manufacturerName: document.getElementById('cg-manufacturer').value.trim(),
        csirtMemberState: document.getElementById('cg-member-state').value.trim(),
        securityContactEmail: contactVal.length > 0 ? contactVal : null,
        alertProvider: document.getElementById('cg-alert-provider').value,
        enisa24hAutoAlert: document.getElementById('cg-auto-alert').value === 'true'
      };
      fetch('/api/org/policy?org=' + encodeURIComponent(org), {
        method: 'PUT',
        headers: buildHeaders(true),
        body: JSON.stringify(payload)
      })
        .then(function (res) { return res.json().then(function (data) { return { status: res.status, data: data }; }); })
        .then(function (result) {
          if (!result.data.ok) {
            showStatus('Policy update failed (' + result.status + '): ' + (result.data.error || 'Error'), true);
            return;
          }
          showStatus('Saved CRA compliance settings for ' + org + '.', false);
        })
        .catch(function (err) {
          showStatus('Network error: ' + String(err), true);
        });
    });
  }

  var scanBtn = document.getElementById('cg-run-scan');
  if (scanBtn) {
    scanBtn.addEventListener('click', function () {
      fetch('/api/monitor/scan?org=' + encodeURIComponent(org), {
        method: 'POST',
        headers: buildHeaders(true),
        body: JSON.stringify({})
      })
        .then(function (res) { return res.json().then(function (data) { return { status: res.status, data: data }; }); })
        .then(function (result) {
          if (!result.data.ok) {
            showStatus('Scan failed (' + result.status + '): ' + (result.data.error || 'Error'), true);
            return;
          }
          showStatus(
            'Scanned ' + result.data.releasesScanned + ' historical release(s). Newly detected: ' + result.data.newlyDetectedCount,
            false
          );
        })
        .catch(function (err) { showStatus('Scan error: ' + String(err), true); });
    });
  }

  var exportBtn = document.getElementById('cg-export-csv');
  if (exportBtn) {
    exportBtn.addEventListener('click', function () {
      fetch('/api/export/csv?org=' + encodeURIComponent(org), {
        method: 'GET',
        headers: buildHeaders(false)
      })
        .then(function (res) {
          if (!res.ok) throw new Error('HTTP ' + res.status);
          return res.blob();
        })
        .then(function (blob) {
          var url = URL.createObjectURL(blob);
          var link = document.createElement('a');
          link.href = url;
          link.download = 'craguard-' + org + '.csv';
          document.body.appendChild(link);
          link.click();
          link.remove();
          URL.revokeObjectURL(url);
          showStatus('Exported CRA Article 14 compliance register CSV.', false);
        })
        .catch(function (err) { showStatus('CSV export failed: ' + String(err), true); });
    });
  }

  var draftButtons = document.querySelectorAll('.cg-btn-draft');
  draftButtons.forEach(function (btn) {
    btn.addEventListener('click', function () {
      var findingId = btn.getAttribute('data-finding-id') || '';
      fetch('/api/enisa/draft/' + encodeURIComponent(findingId) + '?org=' + encodeURIComponent(org) + '&format=markdown', {
        method: 'GET',
        headers: buildHeaders(false)
      })
        .then(function (res) {
          if (!res.ok) throw new Error('HTTP ' + res.status);
          return res.text();
        })
        .then(function (markdown) {
          var box = document.getElementById('cg-draft-preview');
          if (box) {
            while (box.firstChild) box.removeChild(box.firstChild);
            var pre = document.createElement('pre');
            pre.textContent = markdown;
            box.appendChild(pre);
          }
          showStatus('Loaded ENISA CSIRT Early Warning Draft for finding #' + findingId + '.', false);
        })
        .catch(function (err) { showStatus('Draft load failed: ' + String(err), true); });
    });
  });
})();
`;

export function registerUiRoutes(app: FastifyInstance, deps: UiRoutesDeps): void {
  const { store, apiKey, defaultOrg } = deps;

  app.get('/assets/dashboard.css', async (_request, reply) => {
    return reply
      .code(200)
      .header('Content-Type', 'text/css; charset=utf-8')
      .header('Cache-Control', 'public, max-age=300')
      .send(DASHBOARD_CSS);
  });

  app.get('/assets/dashboard.js', async (_request, reply) => {
    return reply
      .code(200)
      .header('Content-Type', 'application/javascript; charset=utf-8')
      .header('Cache-Control', 'public, max-age=300')
      .send(DASHBOARD_JS);
  });

  app.get('/', async (request, reply) => {
    const query = (request.query ?? {}) as Record<string, unknown>;
    let org = defaultOrg;
    if (query.org !== undefined && query.org !== null && String(query.org).trim() !== '') {
      if (typeof query.org !== 'string') {
        return reply.code(400).send({ ok: false, error: 'Invalid org query parameter.' });
      }
      try {
        org = assertSafeGitHubSegment(query.org.trim(), 'owner');
      } catch (err) {
        return reply.code(400).send({
          ok: false,
          error: err instanceof GitHubValidationError ? err.message : 'Invalid org slug.'
        });
      }
    }

    // Fail-closed auth gate when CRAGUARD_API_KEY is configured:
    // Return 401 + auth-locked shell, leak ZERO org data, touch ZERO SQLite tables!
    if (!authorizeApiRequest(request, apiKey)) {
      const lockedHtml = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>CRAGuard Hub — Authentication Required</title>
  <link rel="stylesheet" href="/assets/dashboard.css">
</head>
<body>
  <div id="cg-app" data-org="${escapeHtml(org)}">
    <header>
      <div class="brand">CRA<span>Guard</span> Hub <span class="badge">Auth Required</span></div>
    </header>
    <main>
      <div id="status-banner" role="status" aria-live="polite"></div>
      <section class="card section">
        <h2>Admin API Key Required</h2>
        <p>Supply <code>Authorization: Bearer &lt;key&gt;</code> or <code>X-CRAGuard-Api-Key</code> to view EU CRA Article 14 release SBOMs, OpenVEX statements, and 24h ENISA countdown timers.</p>
        <form id="cg-auth-form">
          <div class="form-grid">
            <label>Admin API Key
              <input id="cg-api-key" type="password" placeholder="cg_live_..." autocomplete="off" required>
            </label>
          </div>
          <button type="submit">Authenticate &amp; Load Compliance Hub</button>
        </form>
        <div id="cg-live-summary"></div>
      </section>
    </main>
  </div>
  <script src="/assets/dashboard.js" defer></script>
</body>
</html>`;

      return reply
        .code(401)
        .header('Content-Type', 'text/html; charset=utf-8')
        .header('Content-Security-Policy', STRICT_DASHBOARD_CSP)
        .header('X-Content-Type-Options', 'nosniff')
        .header('X-Frame-Options', 'DENY')
        .header('Referrer-Policy', 'no-referrer')
        .header('Permissions-Policy', 'geolocation=(), microphone=(), camera=()')
        .header('Cache-Control', 'no-store')
        .send(lockedHtml);
    }

    const now = new Date();
    // Pure read-only lookup: GET / NEVER writes rows into org_policies!
    const policy = store.getOrgPolicyOrDefault(org);
    const releases = store.listReleaseSnapshots(org, 30);
    const findings = store.listFindings(org, 50);
    const auditLogs = store.listAuditLogs(org, 20);
    const privateRepos = store.countPrivateReposTracked(org);

    const enrichedFindings = findings.map((f) => ({
      finding: f,
      sla: computeCraSlaClock({
        detectedAt: f.detectedAt,
        activelyExploited: f.activelyExploited,
        vexStatus: f.vexStatus,
        now
      })
    }));

    const active24hCount = enrichedFindings.filter((item) => item.sla.enisa24hRequired).length;

    const findingRowsHtml =
      enrichedFindings.length === 0
        ? '<tr><td colspan="7">No active CRA vulnerability findings. All monitored releases are clean.</td></tr>'
        : enrichedFindings
            .map(({ finding, sla }) => {
              const badgeClass =
                sla.urgency === 'BREACHED_24H' || sla.urgency === 'CRITICAL_UNDER_6H'
                  ? 'badge-danger'
                  : sla.urgency === 'ACTIVE_24H_WINDOW'
                    ? 'badge-warn'
                    : 'badge-ok';
              const vulnLabel = finding.cve
                ? `${finding.cve} (${finding.advisoryId})`
                : finding.advisoryId;
              return `<tr>
                <td><code>${escapeHtml(finding.repoFullName)}@${escapeHtml(finding.releaseTag)}</code></td>
                <td><code>${escapeHtml(vulnLabel)}</code></td>
                <td><code>${escapeHtml(finding.purl)}</code></td>
                <td><span class="badge ${badgeClass}">${escapeHtml(sla.urgency)}</span></td>
                <td><code>${escapeHtml(formatRemainingDuration(sla.earlyWarningRemainingSeconds))}</code></td>
                <td><span class="badge">${escapeHtml(finding.vexStatus)}</span></td>
                <td>
                  <button type="button" class="secondary cg-btn-draft" data-finding-id="${escapeHtml(finding.id)}">ENISA Draft</button>
                </td>
              </tr>`;
            })
            .join('\n');

    const releaseRowsHtml =
      releases.length === 0
        ? '<tr><td colspan="6">No release SBOM snapshots ingested yet. Trigger a GitHub Release webhook or run the CRAGuard Action.</td></tr>'
        : releases
            .map(
              (r) => `<tr>
                <td><code>${escapeHtml(r.repoFullName)}</code></td>
                <td><code>${escapeHtml(r.releaseTag)}</code></td>
                <td><code>${escapeHtml(r.sbomSpecVersion)}</code></td>
                <td>${escapeHtml(r.componentCount)}</td>
                <td><code>${escapeHtml(r.sbomSerialNumber)}</code></td>
                <td><code>${escapeHtml(r.releasedAt)}</code></td>
              </tr>`
            )
            .join('\n');

    const auditRowsHtml =
      auditLogs.length === 0
        ? '<tr><td colspan="4">No audit entries yet.</td></tr>'
        : auditLogs
            .map(
              (a) => `<tr>
                <td><code>${escapeHtml(a.timestamp)}</code></td>
                <td><code>${escapeHtml(a.eventType)}</code></td>
                <td><code>${escapeHtml(a.repoFullName ?? '-')}</code></td>
                <td><code>${escapeHtml(a.entryHash.slice(0, 16))}...</code></td>
              </tr>`
            )
            .join('\n');

    const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>CRAGuard Hub — EU CRA Article 14 Compliance &amp; 24h ENISA SLA Monitor</title>
  <link rel="stylesheet" href="/assets/dashboard.css">
</head>
<body>
  <div id="cg-app" data-org="${escapeHtml(org)}">
    <header>
      <div class="brand">CRA<span>Guard</span> Hub <span class="badge">EU CRA Article 14</span></div>
      <div>
        <span class="badge">Org: ${escapeHtml(org)}</span>
        <span class="badge">${escapeHtml(PLAN_ENTITLEMENTS[policy.plan].label)}</span>
        <span class="badge">CSIRT: ${escapeHtml(policy.csirtMemberState)}</span>
      </div>
    </header>
    <main>
      <div class="notice">${escapeHtml(ENISA_LEGAL_DISCLAIMER)}</div>
      <div id="status-banner" role="status" aria-live="polite"></div>

      <div class="toolbar">
        <label>
          Admin API Key (for live actions)
          <input id="cg-api-key" type="password" placeholder="Optional if auth disabled" autocomplete="off">
        </label>
        <button id="cg-run-scan" type="button">Re-Scan Historical Releases</button>
        <button id="cg-export-csv" type="button" class="secondary">Export CRA Compliance CSV</button>
      </div>

      <section class="grid">
        <div class="card">
          <div class="metric-label">Active 24h ENISA Alerts</div>
          <div class="metric-value">${escapeHtml(active24hCount)}</div>
          <div class="metric-sub">Article 14 actively exploited KEV findings</div>
        </div>
        <div class="card">
          <div class="metric-label">Monitored Release SBOMs</div>
          <div class="metric-value">${escapeHtml(releases.length)}</div>
          <div class="metric-sub">CycloneDX 1.6 + OpenVEX v0.2.0</div>
        </div>
        <div class="card">
          <div class="metric-label">Private Repos Tracked</div>
          <div class="metric-value">${escapeHtml(privateRepos)} / ${escapeHtml(policy.maxPrivateRepos)}</div>
          <div class="metric-sub">Public repositories are unlimited</div>
        </div>
        <div class="card">
          <div class="metric-label">Alert Webhook</div>
          <div class="metric-value">${escapeHtml(policy.alertProvider.toUpperCase())}</div>
          <div class="metric-sub">${escapeHtml(redactWebhookUrl(policy.alertWebhookUrl))}</div>
        </div>
      </section>

      <section class="card section">
        <h2>EU CRA Article 14 Findings &amp; 24h ENISA Countdown</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Release</th>
                <th>Vulnerability</th>
                <th>Component PURL</th>
                <th>Urgency</th>
                <th>24h ENISA Clock</th>
                <th>OpenVEX</th>
                <th>Draft</th>
              </tr>
            </thead>
            <tbody>${findingRowsHtml}</tbody>
          </table>
        </div>
        <div id="cg-draft-preview"></div>
      </section>

      <section class="card section">
        <h2>Manufacturer Compliance Policy</h2>
        <form id="cg-policy-form">
          <div class="form-grid">
            <label>Manufacturer Legal Name
              <input id="cg-manufacturer" type="text" value="${escapeHtml(policy.manufacturerName)}">
            </label>
            <label>CSIRT Member State (EU ISO-2)
              <input id="cg-member-state" type="text" maxlength="2" value="${escapeHtml(policy.csirtMemberState)}">
            </label>
            <label>Security Officer Email
              <input id="cg-contact-email" type="email" value="${escapeHtml(policy.securityContactEmail ?? '')}">
            </label>
            <label>Alert Provider
              <select id="cg-alert-provider">
                <option value="json"${policy.alertProvider === 'json' ? ' selected' : ''}>JSON Webhook</option>
                <option value="slack"${policy.alertProvider === 'slack' ? ' selected' : ''}>Slack</option>
                <option value="discord"${policy.alertProvider === 'discord' ? ' selected' : ''}>Discord</option>
              </select>
            </label>
            <label>Auto-Alert on 24h ENISA KEV
              <select id="cg-auto-alert">
                <option value="true"${policy.enisa24hAutoAlert ? ' selected' : ''}>Enabled</option>
                <option value="false"${!policy.enisa24hAutoAlert ? ' selected' : ''}>Disabled</option>
              </select>
            </label>
          </div>
          <button type="submit">Save Compliance Policy</button>
        </form>
      </section>

      <section class="card section">
        <h2>Stored Post-Release SBOM Snapshots</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Repository</th>
                <th>Release Tag</th>
                <th>Spec</th>
                <th>Components</th>
                <th>SBOM Serial</th>
                <th>Released At</th>
              </tr>
            </thead>
            <tbody>${releaseRowsHtml}</tbody>
          </table>
        </div>
      </section>

      <section class="card section">
        <h2>Tamper-Evident Audit Chain (SHA-256)</h2>
        <div class="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Timestamp</th>
                <th>Event</th>
                <th>Repository</th>
                <th>Entry Hash</th>
              </tr>
            </thead>
            <tbody>${auditRowsHtml}</tbody>
          </table>
        </div>
      </section>
    </main>
  </div>
  <script src="/assets/dashboard.js" defer></script>
</body>
</html>`;

    return reply
      .code(200)
      .header('Content-Type', 'text/html; charset=utf-8')
      .header('Content-Security-Policy', STRICT_DASHBOARD_CSP)
      .header('X-Content-Type-Options', 'nosniff')
      .header('X-Frame-Options', 'DENY')
      .header('Referrer-Policy', 'no-referrer')
      .header('Permissions-Policy', 'geolocation=(), microphone=(), camera=()')
      .send(html);
  });
}

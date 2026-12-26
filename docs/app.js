/* ==========================================================================
   CRAGuard v1.1.0 — EU CRA Art. 14 SBOM Readiness & ENISA 24h Studio
   100% client-side offline engine · Zero uploads · Zero raw HTML DOM sinks
   Dual-mode: browser DOM UI + Node.js unit-test exports
   ========================================================================== */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  if (root && typeof root === 'object') {
    root.CRAGuardWorkbench = api;
  }
  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') {
      document.addEventListener('DOMContentLoaded', function () {
        api.initSite(document);
      });
    } else {
      api.initSite(document);
    }
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const WORKBENCH_VERSION = '1.1.0';
  const HOURS_24_MS = 24 * 60 * 60 * 1000;
  const HOURS_72_MS = 72 * 60 * 60 * 1000;
  const DAYS_14_MS = 14 * 24 * 60 * 60 * 1000;

  const ENISA_LEGAL_DISCLAIMER =
    'LEGAL DISCLAIMER: CRAGuard Studio is an automated technical SBOM analysis and EU CRA Article 14 draft ' +
    'preparation tool ONLY. It does NOT submit notifications to ENISA or national CSIRTs and does NOT constitute ' +
    'legal advice. A designated human security or compliance officer MUST verify accuracy and manually submit ' +
    'official reports via the ENISA Single Reporting Platform (SRP) / national CSIRT portal within statutory ' +
    'Regulation (EU) 2024/2847 Article 14 deadlines.';

  // Deterministic offline advisory catalog (mirrors cli/src/advisories.rs & hub/src/core/scanner.ts)
  const BUILTIN_ADVISORIES = [
    {
      id: 'GHSA-35jh-r3h4-6jhm',
      cve: 'CVE-2021-23337',
      ecosystems: ['npm', 'generic'],
      packageName: 'lodash',
      introduced: '0.0.0',
      fixed: '4.17.21',
      severity: 'CRITICAL',
      activelyExploited: true,
      cisaKev: true,
      summary: 'Command injection via template in lodash (<4.17.21) — actively exploited in production workloads.'
    },
    {
      id: 'RUSTSEC-2024-0336',
      cve: 'CVE-2024-32650',
      ecosystems: ['cargo', 'generic'],
      packageName: 'rustls',
      introduced: '0.23.0',
      fixed: '0.23.5',
      severity: 'CRITICAL',
      activelyExploited: true,
      cisaKev: true,
      summary: 'Infinite-loop DoS on crafted TLS ClientHello in rustls (<0.23.5) — actively exploited CISA KEV.'
    },
    {
      id: 'PYSEC-2024-48',
      cve: 'CVE-2024-34064',
      ecosystems: ['pypi', 'generic'],
      packageName: 'jinja2',
      introduced: '0.0.0',
      fixed: '3.1.4',
      severity: 'HIGH',
      activelyExploited: true,
      cisaKev: true,
      summary: 'HTML attribute injection / XSS in Jinja2 xmlattr filter (<3.1.4) — actively exploited CISA KEV.'
    },
    {
      id: 'GHSA-jfh8-c2jp-5v3q',
      cve: 'CVE-2021-44228',
      ecosystems: ['maven', 'generic'],
      packageName: 'log4j-core',
      introduced: '2.0.0',
      fixed: '2.17.1',
      severity: 'CRITICAL',
      activelyExploited: true,
      cisaKev: true,
      summary: 'Remote code execution via JNDI lookup in Apache Log4j2 (<2.17.1) — actively exploited CISA KEV.'
    },
    {
      id: 'CVE-2024-3094',
      cve: 'CVE-2024-3094',
      ecosystems: ['deb', 'rpm', 'apk', 'generic'],
      packageName: 'xz-utils',
      introduced: '5.6.0',
      fixed: '5.6.2',
      severity: 'CRITICAL',
      activelyExploited: true,
      cisaKev: true,
      summary: 'Supply-chain backdoor in xz-utils 5.6.0–5.6.1 targeting OpenSSH authentication.'
    },
    {
      id: 'CVE-2024-4741',
      cve: 'CVE-2024-4741',
      ecosystems: ['deb', 'rpm', 'apk', 'conan', 'generic'],
      packageName: 'openssl',
      introduced: '1.1.1',
      fixed: '3.0.14',
      severity: 'HIGH',
      activelyExploited: false,
      cisaKev: false,
      summary: 'Use-after-free in SSL_free_buffers and unsupported legacy OpenSSL branch (<3.0.14).'
    },
    {
      id: 'GHSA-c2qf-rxjj-qqgw',
      cve: 'CVE-2022-25883',
      ecosystems: ['npm', 'generic'],
      packageName: 'semver',
      introduced: '0.0.0',
      fixed: '7.5.2',
      severity: 'HIGH',
      activelyExploited: false,
      cisaKev: false,
      summary: 'Regular Expression Denial of Service (ReDoS) in semver (<7.5.2).'
    },
    {
      id: 'GHSA-9wx4-h78v-vm56',
      cve: 'CVE-2024-35195',
      ecosystems: ['pypi', 'generic'],
      packageName: 'requests',
      introduced: '0.0.0',
      fixed: '2.32.0',
      severity: 'MEDIUM',
      activelyExploited: false,
      cisaKev: false,
      summary: 'Requests Session ignores TLS verification after first verify=False call (<2.32.0).'
    }
  ];

  // End-of-Life (EOL) component detectors (CRA Annex I Part I(2)(a) & Art. 13(8))
  const EOL_RULES = [
    { name: 'openssl', maxVersion: '3.0.0', reason: 'OpenSSL 1.1.1 reached community End-of-Life in September 2023 (upgrade to OpenSSL 3.0+ LTS).' },
    { name: 'log4j', maxVersion: '2.0.0', reason: 'Apache Log4j 1.x reached End-of-Life in August 2015 with unpatched RCE defects.' },
    { name: 'jquery', maxVersion: '3.5.0', reason: 'Legacy jQuery 1.x/2.x/pre-3.5 carries unmaintained DOM XSS flaws and reached EOL.' },
    { name: 'node', maxVersion: '20.0.0', reason: 'Node.js <= 18.x has reached End-of-Life and no longer receives upstream security fixes.' },
    { name: 'python', maxVersion: '3.10.0', reason: 'Python <= 3.9 has reached End-of-Life and no longer receives security patches.' },
    { name: 'angular', maxVersion: '2.0.0', reason: 'AngularJS 1.x reached End-of-Life in December 2021.' }
  ];

  // Preset 1: Compliant Release SBOM (CycloneDX 1.6 -> 100/100 CRA Ready)
  const PRESET_COMPLIANT_SBOM = JSON.stringify({
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: 'urn:uuid:7c9e6679-7425-40de-944b-e07fc1f90ae7',
    version: 1,
    metadata: {
      timestamp: '2026-12-26T08:00:00Z',
      tools: {
        components: [
          { type: 'application', name: 'craguard-cli', version: '1.0.0' }
        ]
      },
      supplier: {
        name: 'Nordlicht Industrial IoT GmbH',
        url: ['https://ngrey9.github.io/craguard/']
      },
      component: {
        type: 'application',
        name: 'eu-industrial-gateway',
        version: '3.4.2',
        purl: 'pkg:generic/nordlicht/eu-industrial-gateway@3.4.2',
        supplier: { name: 'Nordlicht Industrial IoT GmbH' }
      }
    },
    components: [
      {
        type: 'library',
        'bom-ref': 'pkg:npm/fastify@5.7.4',
        name: 'fastify',
        version: '5.7.4',
        purl: 'pkg:npm/fastify@5.7.4',
        supplier: { name: 'OpenJS Foundation / Fastify' },
        licenses: [{ license: { id: 'MIT' } }],
        hashes: [{ alg: 'SHA-256', content: '9b4f21c38d7e5a601234567890abcdef1234567890abcdef1234567890abcdef' }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:cargo/rustls@0.23.19',
        name: 'rustls',
        version: '0.23.19',
        purl: 'pkg:cargo/rustls@0.23.19',
        supplier: { name: 'Rustls Project Maintainers' },
        licenses: [{ license: { id: 'Apache-2.0' } }],
        hashes: [{ alg: 'SHA-256', content: '3a7e8f12c9b04d65e123456789abcdef123456789abcdef123456789abcdef01' }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:cargo/serde@1.0.215',
        name: 'serde',
        version: '1.0.215',
        purl: 'pkg:cargo/serde@1.0.215',
        supplier: { name: 'Serde Maintainers' },
        licenses: [{ license: { id: 'MIT' } }],
        hashes: [{ alg: 'SHA-256', content: '4f8d2a19c7b65e041234567890abcdef1234567890abcdef1234567890abcd12' }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:cargo/tokio@1.42.0',
        name: 'tokio',
        version: '1.42.0',
        purl: 'pkg:cargo/tokio@1.42.0',
        supplier: { name: 'Tokio Contributors' },
        licenses: [{ license: { id: 'MIT' } }],
        hashes: [{ alg: 'SHA-256', content: '7c2e9b41f0a83d561234567890abcdef1234567890abcdef1234567890abcd34' }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:generic/openssl@3.3.2',
        name: 'openssl',
        version: '3.3.2',
        purl: 'pkg:generic/openssl@3.3.2',
        supplier: { name: 'OpenSSL Software Foundation' },
        licenses: [{ license: { id: 'Apache-2.0' } }],
        hashes: [{ alg: 'SHA-256', content: '6d1a8c34b2e97f051234567890abcdef1234567890abcdef1234567890abcd56' }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:pypi/requests@2.32.3',
        name: 'requests',
        version: '2.32.3',
        purl: 'pkg:pypi/requests@2.32.3',
        supplier: { name: 'Python Software Foundation / Requests' },
        licenses: [{ license: { id: 'Apache-2.0' } }],
        hashes: [{ alg: 'SHA-256', content: '5e9c1b73d4a26f801234567890abcdef1234567890abcdef1234567890abcd78' }]
      }
    ]
  }, null, 2);

  // Preset 2: Actively Exploited Critical CVE Incident (Triggers 24h / 72h / 14d ENISA Clock)
  const PRESET_KEV_INCIDENT_SBOM = JSON.stringify({
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: 'urn:uuid:3d813cbb-47fb-40ba-91f2-1d6f89c54e21',
    version: 1,
    metadata: {
      timestamp: '2026-10-14T11:30:00Z',
      supplier: {
        name: 'EuroPay Gateway AG'
      },
      component: {
        type: 'application',
        name: 'eu-payment-edge-api',
        version: '2.8.1',
        purl: 'pkg:generic/europay/eu-payment-edge-api@2.8.1',
        supplier: { name: 'EuroPay Gateway AG' }
      }
    },
    components: [
      {
        type: 'library',
        'bom-ref': 'pkg:npm/lodash@4.17.20',
        name: 'lodash',
        version: '4.17.20',
        purl: 'pkg:npm/lodash@4.17.20',
        supplier: { name: 'OpenJS Foundation' },
        licenses: [{ license: { id: 'MIT' } }],
        hashes: [{ alg: 'SHA-256', content: 'aa12bb34cc56dd78ee90ff1234567890abcdef1234567890abcdef1234567890' }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:cargo/rustls@0.23.4',
        name: 'rustls',
        version: '0.23.4',
        purl: 'pkg:cargo/rustls@0.23.4',
        supplier: { name: 'Rustls Project Maintainers' },
        licenses: [{ license: { id: 'Apache-2.0' } }],
        hashes: [{ alg: 'SHA-256', content: 'bb23cc45dd67ee89ff01aa2345678901abcdef1234567890abcdef1234567891' }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:pypi/jinja2@3.1.3',
        name: 'jinja2',
        version: '3.1.3',
        purl: 'pkg:pypi/jinja2@3.1.3',
        supplier: { name: 'Pallets Projects' },
        licenses: [{ license: { id: 'BSD-3-Clause' } }],
        hashes: [{ alg: 'SHA-256', content: 'cc34dd56ee78ff90aa12bb3456789012abcdef1234567890abcdef1234567892' }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:npm/semver@7.5.1',
        name: 'semver',
        version: '7.5.1',
        purl: 'pkg:npm/semver@7.5.1',
        supplier: { name: 'npm Inc.' },
        licenses: [{ license: { id: 'ISC' } }],
        hashes: [{ alg: 'SHA-256', content: 'dd45ee67ff89aa01bb23cc4567890123abcdef1234567890abcdef1234567893' }]
      },
      {
        type: 'library',
        'bom-ref': 'pkg:npm/fastify@5.7.4',
        name: 'fastify',
        version: '5.7.4',
        purl: 'pkg:npm/fastify@5.7.4',
        supplier: { name: 'OpenJS Foundation / Fastify' },
        licenses: [{ license: { id: 'MIT' } }],
        hashes: [{ alg: 'SHA-256', content: 'ee56ff78aa90bb12cc34dd5678901234abcdef1234567890abcdef1234567894' }]
      }
    ]
  }, null, 2);

  // Preset 3: Non-Compliant Legacy Build (SPDX 2.3 missing purl, supplier, license, hashes + EOL)
  const PRESET_LEGACY_NONCOMPLIANT_SBOM = JSON.stringify({
    spdxVersion: 'SPDX-2.3',
    dataLicense: 'CC0-1.0',
    SPDXID: 'SPDXRef-DOCUMENT',
    name: 'legacy-scada-controller-1.4.0',
    documentNamespace: 'https://legacy-scada.invalid/spdx/legacy-scada-controller-1.4.0',
    creationInfo: {
      created: '2024-03-11T09:15:00Z',
      creators: ['Tool: custom-legacy-exporter-0.9']
    },
    packages: [
      {
        SPDXID: 'SPDXRef-Pkg-openssl',
        name: 'openssl',
        versionInfo: '1.1.1k',
        downloadLocation: 'NOASSERTION',
        licenseConcluded: 'NOASSERTION'
      },
      {
        SPDXID: 'SPDXRef-Pkg-log4j',
        name: 'log4j',
        versionInfo: '1.2.17',
        downloadLocation: 'NOASSERTION',
        licenseConcluded: 'NOASSERTION'
      },
      {
        SPDXID: 'SPDXRef-Pkg-jquery',
        name: 'jquery',
        versionInfo: '1.12.4',
        downloadLocation: 'NOASSERTION',
        licenseConcluded: 'NOASSERTION'
      },
      {
        SPDXID: 'SPDXRef-Pkg-node',
        name: 'node',
        versionInfo: '14.21.3',
        downloadLocation: 'NOASSERTION',
        licenseConcluded: 'NOASSERTION'
      },
      {
        SPDXID: 'SPDXRef-Pkg-requests',
        name: 'requests',
        versionInfo: '2.31.0',
        downloadLocation: 'NOASSERTION',
        licenseConcluded: 'NOASSERTION'
      }
    ]
  }, null, 2);

  function normalizeName(name) {
    return String(name ?? '').trim().toLowerCase().replace(/[-_.]+/g, '-').replace(/^-+|-+$/g, '');
  }

  function parseEcosystemFromPurl(purl) {
    const p = String(purl || '').trim();
    if (!p.startsWith('pkg:')) return 'generic';
    const slashIdx = p.indexOf('/');
    if (slashIdx <= 4) return 'generic';
    return p.slice(4, slashIdx).toLowerCase();
  }

  function compareVersions(a, b) {
    function split(v) {
      const clean = String(v ?? '').trim().replace(/^v/i, '').split('+')[0] || '';
      const dashIdx = clean.indexOf('-');
      const core = dashIdx >= 0 ? clean.slice(0, dashIdx) : clean;
      const pre = dashIdx >= 0 ? clean.slice(dashIdx + 1) : null;
      const nums = core.split('.').map(function (seg) {
        const m = /^(\d+)/.exec(seg);
        return m && m[1] ? Number.parseInt(m[1], 10) : 0;
      });
      return { nums, pre };
    }
    const va = split(a);
    const vb = split(b);
    const len = Math.max(va.nums.length, vb.nums.length);
    for (let i = 0; i < len; i++) {
      const x = va.nums[i] || 0;
      const y = vb.nums[i] || 0;
      if (x !== y) return x < y ? -1 : 1;
    }
    if (va.pre === null && vb.pre === null) return 0;
    if (va.pre !== null && vb.pre === null) return -1;
    if (va.pre === null && vb.pre !== null) return 1;
    return va.pre < vb.pre ? -1 : va.pre > vb.pre ? 1 : 0;
  }

  function isVersionAffected(installed, introduced, fixed) {
    if (!String(installed || '').trim()) return false;
    if (introduced && introduced !== '0' && compareVersions(installed, introduced) < 0) return false;
    if (fixed && compareVersions(installed, fixed) >= 0) return false;
    return true;
  }

  function computeCraSlaClock(detectedAtIso, activelyExploited, nowDate) {
    const detectedMs = Date.parse(detectedAtIso);
    const baseMs = Number.isFinite(detectedMs) ? detectedMs : Date.now();
    const nowMs = (nowDate instanceof Date ? nowDate : new Date()).getTime();

    const ewMs = baseMs + HOURS_24_MS;
    const vnMs = baseMs + HOURS_72_MS;
    const frMs = baseMs + DAYS_14_MS;

    const ewRemSec = Math.floor((ewMs - nowMs) / 1000);
    const vnRemSec = Math.floor((vnMs - nowMs) / 1000);
    const frRemSec = Math.floor((frMs - nowMs) / 1000);

    let urgency = 'STANDBY_CLEAN';
    if (!activelyExploited) {
      urgency = 'STANDBY_CLEAN';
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
      enisa24hRequired: Boolean(activelyExploited),
      urgency
    };
  }

  function formatCountdown(seconds) {
    const overdue = seconds < 0;
    const abs = Math.abs(Math.trunc(seconds));
    const days = Math.floor(abs / 86400);
    const hours = Math.floor((abs % 86400) / 3600);
    const mins = Math.floor((abs % 3600) / 60);
    const secs = abs % 60;
    const hh = String(hours).padStart(2, '0');
    const mm = String(mins).padStart(2, '0');
    const ss = String(secs).padStart(2, '0');
    const body = days > 0 ? days + 'd ' + hh + 'h ' + mm + 'm' : hh + 'h ' + mm + 'm ' + ss + 's';
    return overdue ? 'OVERDUE +' + body : body + ' left';
  }

  function hasValidLicenseCycloneDx(comp) {
    if (!Array.isArray(comp.licenses) || comp.licenses.length === 0) return false;
    for (let i = 0; i < comp.licenses.length; i++) {
      const entry = comp.licenses[i];
      if (!entry || typeof entry !== 'object') continue;
      if (typeof entry.expression === 'string' && entry.expression.trim()) return true;
      if (entry.license && typeof entry.license === 'object') {
        const id = String(entry.license.id || entry.license.name || '').trim();
        if (id && id.toUpperCase() !== 'NOASSERTION' && id.toUpperCase() !== 'NONE') return true;
      }
    }
    return false;
  }

  function hasValidHashCycloneDx(comp) {
    if (!Array.isArray(comp.hashes) || comp.hashes.length === 0) return false;
    for (let i = 0; i < comp.hashes.length; i++) {
      const h = comp.hashes[i];
      if (h && typeof h.alg === 'string' && typeof h.content === 'string' && h.content.trim().length >= 32) {
        return true;
      }
    }
    return false;
  }

  function parseSbomDocument(rawJson) {
    const trimmed = String(rawJson ?? '').trim();
    if (!trimmed) {
      return { error: 'SBOM input is empty. Choose a preset or paste CycloneDX 1.5/1.6 or SPDX 2.3 JSON.' };
    }
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      return { error: 'Invalid JSON syntax: ' + (err && err.message ? err.message : 'parse error') };
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      return { error: 'SBOM root payload must be a JSON object.' };
    }

    // CycloneDX 1.5 / 1.6
    if (parsed.bomFormat === 'CycloneDX') {
      const specVersion = String(parsed.specVersion || '');
      const meta = parsed.metadata && typeof parsed.metadata === 'object' ? parsed.metadata : {};
      const metaComp = meta.component && typeof meta.component === 'object' ? meta.component : {};
      const topSupplier = (meta.supplier && meta.supplier.name) || (metaComp.supplier && metaComp.supplier.name) || '';
      const rawComponents = Array.isArray(parsed.components) ? parsed.components : [];

      const components = rawComponents
        .filter(function (c) { return c && typeof c === 'object' && !Array.isArray(c); })
        .map(function (c) {
          const purl = typeof c.purl === 'string' ? c.purl.trim() : '';
          const supplierName = (c.supplier && typeof c.supplier.name === 'string' && c.supplier.name.trim())
            ? c.supplier.name.trim()
            : (typeof c.publisher === 'string' && c.publisher.trim() ? c.publisher.trim() : '');
          return {
            name: typeof c.name === 'string' ? c.name.trim() : '',
            version: typeof c.version === 'string' ? c.version.trim() : '',
            purl,
            ecosystem: parseEcosystemFromPurl(purl),
            supplier: supplierName,
            hasLicense: hasValidLicenseCycloneDx(c),
            hasHash: hasValidHashCycloneDx(c)
          };
        });

      return {
        format: 'CycloneDX',
        specVersion: specVersion || 'unknown',
        supportedSpec: specVersion === '1.6' || specVersion === '1.5',
        serialNumber: typeof parsed.serialNumber === 'string' ? parsed.serialNumber.trim() : '',
        timestamp: typeof meta.timestamp === 'string' ? meta.timestamp.trim() : '',
        productName: typeof metaComp.name === 'string' && metaComp.name.trim() ? metaComp.name.trim() : 'unnamed-product',
        productVersion: typeof metaComp.version === 'string' && metaComp.version.trim() ? metaComp.version.trim() : 'unversioned',
        productSupplier: String(topSupplier || '').trim(),
        components
      };
    }

    // SPDX 2.3
    if (typeof parsed.spdxVersion === 'string' && parsed.spdxVersion.toUpperCase().startsWith('SPDX-')) {
      const specVersion = parsed.spdxVersion.trim();
      const creation = parsed.creationInfo && typeof parsed.creationInfo === 'object' ? parsed.creationInfo : {};
      const creators = Array.isArray(creation.creators) ? creation.creators : [];
      const orgCreator = creators.find(function (c) { return typeof c === 'string' && c.startsWith('Organization:'); }) || '';
      const rawPkgs = Array.isArray(parsed.packages) ? parsed.packages : [];

      const components = rawPkgs
        .filter(function (p) { return p && typeof p === 'object' && !Array.isArray(p); })
        .map(function (p) {
          let purl = '';
          if (Array.isArray(p.externalRefs)) {
            for (let i = 0; i < p.externalRefs.length; i++) {
              const ref = p.externalRefs[i];
              if (ref && ref.referenceType === 'purl' && typeof ref.referenceLocator === 'string') {
                purl = ref.referenceLocator.trim();
                break;
              }
            }
          }
          const rawSup = typeof p.supplier === 'string' ? p.supplier.trim() : '';
          const supplier = rawSup && rawSup.toUpperCase() !== 'NOASSERTION' && rawSup.toUpperCase() !== 'NONE'
            ? rawSup.replace(/^(Organization|Person):\s*/i, '')
            : '';
          const rawLic = String(p.licenseConcluded || p.licenseDeclared || '').trim();
          const hasLicense = Boolean(rawLic) && rawLic.toUpperCase() !== 'NOASSERTION' && rawLic.toUpperCase() !== 'NONE';
          const hasHash = Array.isArray(p.checksums) && p.checksums.some(function (cs) {
            return cs && typeof cs.algorithm === 'string' && typeof cs.checksumValue === 'string' && cs.checksumValue.trim().length >= 32;
          });
          return {
            name: typeof p.name === 'string' ? p.name.trim() : '',
            version: typeof p.versionInfo === 'string' ? p.versionInfo.trim() : '',
            purl,
            ecosystem: parseEcosystemFromPurl(purl),
            supplier,
            hasLicense,
            hasHash
          };
        });

      return {
        format: 'SPDX',
        specVersion,
        supportedSpec: specVersion === 'SPDX-2.3' || specVersion === 'SPDX-2.2',
        serialNumber: typeof parsed.documentNamespace === 'string' ? parsed.documentNamespace.trim() : '',
        timestamp: typeof creation.created === 'string' ? creation.created.trim() : '',
        productName: typeof parsed.name === 'string' && parsed.name.trim() ? parsed.name.trim() : 'unnamed-spdx-product',
        productVersion: 'spdx-build',
        productSupplier: orgCreator ? orgCreator.replace(/^Organization:\s*/i, '').trim() : '',
        components
      };
    }

    return {
      error: 'Unrecognized SBOM schema. Provide CycloneDX 1.5/1.6 JSON ("bomFormat": "CycloneDX") or SPDX 2.3 JSON ("spdxVersion": "SPDX-2.3").'
    };
  }

  function analyzeSbomForCra(rawJson, options) {
    const opts = options && typeof options === 'object' ? options : {};
    const nowDate = opts.now instanceof Date ? opts.now : new Date();
    const detectedAtIso = opts.detectedAt || new Date(nowDate.getTime() - (3 * 3600 + 15 * 60) * 1000).toISOString();

    const parsed = parseSbomDocument(rawJson);
    if (parsed.error) {
      return {
        ok: false,
        parseError: parsed.error,
        score: 0,
        grade: 'INVALID_SBOM',
        format: 'UNKNOWN',
        specVersion: '',
        productName: '',
        productVersion: '',
        productSupplier: '',
        serialNumber: '',
        timestamp: '',
        stats: {
          componentCount: 0,
          purlCoveragePct: 0,
          supplierCoveragePct: 0,
          licenseCoveragePct: 0,
          hashCoveragePct: 0,
          kevCount: 0,
          cveCount: 0,
          eolCount: 0
        },
        findings: [
          {
            severity: 'CRITICAL',
            category: 'SCHEMA',
            craClause: 'CRA Annex I Part II(1)',
            component: 'sbom.json',
            title: 'Unparseable or Unsupported SBOM Document',
            detail: parsed.error,
            remediation: 'Generate a spec-compliant CycloneDX 1.6 JSON SBOM via `craguard sbom` or upload valid SPDX 2.3 JSON.'
          }
        ],
        vulnerabilityHits: [],
        sla: computeCraSlaClock(detectedAtIso, false, nowDate)
      };
    }

    const findings = [];
    const vulnerabilityHits = [];
    let score = 100;

    function addFinding(severity, category, craClause, component, title, detail, remediation, penalty) {
      findings.push({ severity, category, craClause, component, title, detail, remediation });
      score -= penalty;
    }

    // 1. Spec & Document Metadata checks
    if (!parsed.supportedSpec) {
      addFinding(
        'HIGH',
        'SCHEMA',
        'CRA Annex I Part II(1)',
        parsed.format + ' ' + parsed.specVersion,
        'Outdated or Unsupported SBOM Spec Version',
        'Detected ' + parsed.format + ' ' + parsed.specVersion + '. EU CRA expects modern machine-readable CycloneDX 1.5/1.6 or SPDX 2.3.',
        'Upgrade SBOM generation to CycloneDX 1.6 (`craguard sbom`) or SPDX 2.3.',
        12
      );
    }

    if (!parsed.serialNumber) {
      addFinding(
        'MEDIUM',
        'METADATA',
        'CRA Annex VII / Technical File',
        parsed.productName,
        'Missing SBOM Unique Identifier (serialNumber / documentNamespace)',
        'Every released SBOM snapshot requires a deterministic URN/UUID or SPDX documentNamespace for audit traceability.',
        'Emit a deterministic `urn:uuid` serialNumber for every release tag.',
        6
      );
    }

    if (!parsed.timestamp) {
      addFinding(
        'MEDIUM',
        'METADATA',
        'CRA Art. 13(23)',
        parsed.productName,
        'Missing SBOM Generation Timestamp',
        'Creation timestamp is absent; auditors cannot correlate SBOM snapshots to release dates.',
        'Populate ISO-8601 UTC `metadata.timestamp` during CI release build.',
        5
      );
    }

    if (!parsed.productSupplier) {
      addFinding(
        'HIGH',
        'PROVENANCE',
        'CRA Art. 13(15) & Annex VII',
        parsed.productName,
        'Missing Top-Level Manufacturer / Supplier Metadata',
        'Top-level `metadata.supplier` (or SPDX `Organization:` creator) is missing.',
        'Declare the legal EU manufacturer entity and security contact in SBOM metadata.',
        10
      );
    }

    const total = parsed.components.length;
    if (total === 0) {
      addFinding(
        'CRITICAL',
        'INVENTORY',
        'CRA Annex I Part II(1)',
        parsed.productName,
        'Empty Component Inventory (0 Components)',
        'SBOM contains zero software dependencies and cannot satisfy CRA top-level dependency disclosure.',
        'Run `craguard sbom` against your lockfiles (`package-lock.json`, `Cargo.lock`, `requirements.txt`, `pyproject.toml`).',
        45
      );
    }

    let withPurl = 0;
    let withSupplier = 0;
    let withLicense = 0;
    let withHash = 0;
    let eolCount = 0;

    for (let i = 0; i < total; i++) {
      const c = parsed.components[i];
      const compLabel = (c.name || 'unknown') + (c.version ? '@' + c.version : '');
      if (c.purl && /^pkg:[a-z0-9.+-]+\/.+/i.test(c.purl)) withPurl += 1;
      if (c.supplier) withSupplier += 1;
      if (c.hasLicense) withLicense += 1;
      if (c.hasHash) withHash += 1;

      // Advisory matching (OSV / CISA KEV)
      const normComp = normalizeName(c.name);
      for (let j = 0; j < BUILTIN_ADVISORIES.length; j++) {
        const adv = BUILTIN_ADVISORIES[j];
        if (normalizeName(adv.packageName) !== normComp) continue;
        const ecoMatch = adv.ecosystems.includes(c.ecosystem) || c.ecosystem === 'generic';
        if (!ecoMatch) continue;
        if (isVersionAffected(c.version, adv.introduced, adv.fixed)) {
          vulnerabilityHits.push({
            advisoryId: adv.id,
            cve: adv.cve,
            severity: adv.severity,
            activelyExploited: adv.activelyExploited,
            cisaKev: adv.cisaKev,
            packageName: c.name,
            installedVersion: c.version,
            fixedVersion: adv.fixed,
            purl: c.purl || 'pkg:generic/' + c.name + '@' + c.version,
            summary: adv.summary
          });
          addFinding(
            adv.activelyExploited ? 'CRITICAL' : adv.severity,
            adv.activelyExploited ? 'KEV_ART14' : 'VULNERABILITY',
            adv.activelyExploited ? 'CRA Art. 14(1)–(2) (24h ENISA)' : 'CRA Annex I Part I(2)(a)',
            compLabel,
            (adv.activelyExploited ? '[24h ENISA KEV] ' : '') + adv.cve + ' (' + adv.id + ')',
            adv.summary,
            adv.activelyExploited
              ? 'IMMEDIATE: Trigger 24h ENISA Early Warning review, issue OpenVEX statement, and upgrade ' + c.name + ' to >= ' + adv.fixed + '.'
              : 'Upgrade ' + c.name + ' to >= ' + adv.fixed + ' and record OpenVEX triage status.',
            adv.activelyExploited ? 22 : 8
          );
        }
      }

      // EOL detection
      for (let e = 0; e < EOL_RULES.length; e++) {
        const rule = EOL_RULES[e];
        if (normComp === rule.name && c.version && compareVersions(c.version, rule.maxVersion) < 0) {
          eolCount += 1;
          addFinding(
            'HIGH',
            'EOL',
            'CRA Art. 13(8) & Annex I Part I(2)',
            compLabel,
            'End-of-Life (EOL) Unsupported Component',
            rule.reason,
            'Migrate ' + c.name + ' off unsupported branch before CE conformity assessment or provide documented compensating controls.',
            10
          );
        }
      }
    }

    const purlPct = total > 0 ? Math.round((withPurl / total) * 100) : 0;
    const supplierPct = total > 0 ? Math.round((withSupplier / total) * 100) : 0;
    const licensePct = total > 0 ? Math.round((withLicense / total) * 100) : 0;
    const hashPct = total > 0 ? Math.round((withHash / total) * 100) : 0;

    if (total > 0 && purlPct < 100) {
      const missingPurl = total - withPurl;
      addFinding(
        'HIGH',
        'PROVENANCE',
        'CRA Annex I Part II(1) / NTIA Min.',
        missingPurl + '/' + total + ' components',
        'Missing Canonical Package URLs (purl)',
        missingPurl + ' of ' + total + ' components lack canonical `purl` identifiers, breaking automated post-release OSV/CISA-KEV vulnerability matching.',
        'Generate canonical `pkg:<ecosystem>/<name>@<version>` PURLs on every SBOM component.',
        Math.min(18, Math.ceil((100 - purlPct) * 0.18))
      );
    }

    if (total > 0 && supplierPct < 100) {
      const missingSup = total - withSupplier;
      addFinding(
        'MEDIUM',
        'PROVENANCE',
        'CRA Art. 13(15) & NTIA Min.',
        missingSup + '/' + total + ' components',
        'Incomplete Component Supplier Attribution',
        missingSup + ' of ' + total + ' components lack `supplier` metadata required for upstream supply-chain due diligence.',
        'Populate component supplier/maintainer metadata in CycloneDX `supplier.name` or SPDX `supplier`.',
        Math.min(12, Math.ceil((100 - supplierPct) * 0.12))
      );
    }

    if (total > 0 && hashPct < 100) {
      const missingHash = total - withHash;
      addFinding(
        'MEDIUM',
        'INTEGRITY',
        'CRA Annex I Part I(2)(c)',
        missingHash + '/' + total + ' components',
        'Missing Cryptographic Component Hashes (SHA-256/512)',
        missingHash + ' of ' + total + ' components lack SHA-256/512 artifact digests for tamper-evident supply-chain verification.',
        'Capture lockfile integrity digests (`SHA-256` / `SHA-512`) during CI build with `craguard sbom`.',
        Math.min(12, Math.ceil((100 - hashPct) * 0.12))
      );
    }

    if (total > 0 && licensePct < 100) {
      const missingLic = total - withLicense;
      addFinding(
        'MEDIUM',
        'LICENSING',
        'CRA Annex VII / OSS Compliance',
        missingLic + '/' + total + ' components',
        'Missing SPDX License Declarations',
        missingLic + ' of ' + total + ' components declare NOASSERTION or omit license metadata.',
        'Resolve and declare SPDX license IDs for every shipped dependency.',
        Math.min(10, Math.ceil((100 - licensePct) * 0.10))
      );
    }

    const kevHits = vulnerabilityHits.filter(function (v) { return v.activelyExploited; });
    score = Math.max(0, Math.min(100, Math.round(score)));
    if (kevHits.length > 0 && score > 48) {
      score = 48;
    }

    let grade = 'CRA_READY';
    if (kevHits.length > 0) {
      grade = 'ENISA_24H_ACTION_REQUIRED';
    } else if (score < 60) {
      grade = 'NON_COMPLIANT_CE_BLOCKED';
    } else if (score < 90) {
      grade = 'GAPS_DETECTED';
    }

    const sla = computeCraSlaClock(detectedAtIso, kevHits.length > 0, nowDate);

    // Sort findings by severity
    const sevOrder = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };
    findings.sort(function (a, b) {
      return (sevOrder[a.severity] ?? 9) - (sevOrder[b.severity] ?? 9);
    });

    return {
      ok: true,
      parseError: '',
      score,
      grade,
      format: parsed.format,
      specVersion: parsed.specVersion,
      productName: parsed.productName,
      productVersion: parsed.productVersion,
      productSupplier: parsed.productSupplier,
      serialNumber: parsed.serialNumber,
      timestamp: parsed.timestamp,
      stats: {
        componentCount: total,
        purlCoveragePct: purlPct,
        supplierCoveragePct: supplierPct,
        licenseCoveragePct: licensePct,
        hashCoveragePct: hashPct,
        kevCount: kevHits.length,
        cveCount: vulnerabilityHits.length,
        eolCount
      },
      findings,
      vulnerabilityHits,
      sla
    };
  }

  function buildEnisaEarlyWarningDraft(analysis, metaInput) {
    const meta = metaInput && typeof metaInput === 'object' ? metaInput : {};
    const manufacturer = String(meta.manufacturerName || analysis.productSupplier || 'Unassigned Legal Manufacturer').trim();
    const csirtState = String(meta.csirtMemberState || 'DE (BSI)').trim();
    const contactEmail = String(meta.securityContactEmail || 'psirt@manufacturer.invalid').trim();
    const generatedAt = meta.generatedAt || new Date().toISOString();

    const kevHits = (analysis.vulnerabilityHits || []).filter(function (v) { return v.activelyExploited; });
    const primaryHits = kevHits.length > 0 ? kevHits : (analysis.vulnerabilityHits || []);

    return {
      legalDisclaimer: ENISA_LEGAL_DISCLAIMER,
      humanSubmissionRequired: true,
      workbenchVersion: WORKBENCH_VERSION,
      statutoryBasis: 'Regulation (EU) 2024/2847 (EU Cyber Resilience Act) — Article 14(1)–(2) (effective 11 September 2026)',
      documentType: kevHits.length > 0 ? 'ENISA_CSIRT_ART14_24H_EARLY_WARNING_DRAFT' : 'EU_CRA_SBOM_READINESS_ASSESSMENT',
      generatedAt,
      craReadinessScore: analysis.score,
      complianceStatus: analysis.grade,
      organization: {
        manufacturerName: manufacturer,
        designatedCsirt: csirtState,
        securityContactEmail: contactEmail
      },
      affectedProduct: {
        productName: analysis.productName || 'unknown',
        productVersion: analysis.productVersion || 'unknown',
        sbomFormat: analysis.format + ' ' + analysis.specVersion,
        sbomSerialNumber: analysis.serialNumber || 'missing',
        totalComponents: analysis.stats ? analysis.stats.componentCount : 0
      },
      craArticle14Sla: analysis.sla,
      activelyExploitedVulnerabilities: primaryHits.map(function (h) {
        return {
          cve: h.cve,
          advisoryId: h.advisoryId,
          severity: h.severity,
          activelyExploited: h.activelyExploited,
          cisaKev: h.cisaKev,
          componentPurl: h.purl,
          packageName: h.packageName,
          installedVersion: h.installedVersion,
          fixedVersion: h.fixedVersion,
          openVexSuggestedStatus: h.activelyExploited ? 'affected' : 'under_investigation',
          summary: h.summary
        };
      }),
      sbomGapsSummary: (analysis.findings || []).map(function (f) {
        return {
          severity: f.severity,
          craClause: f.craClause,
          component: f.component,
          title: f.title,
          remediation: f.remediation
        };
      }),
      mandatoryHumanOfficerChecklist: [
        'Confirm whether each listed CVE is actively exploited in the EU market for this product release.',
        'Identify all EU Member States where the affected product with digital elements has been placed on the market.',
        'Verify designated security officer identity and national coordinator CSIRT routing (' + csirtState + ').',
        'Submit Stage 1 Early Warning via the ENISA Single Reporting Platform (SRP) within 24 hours of awareness.',
        'Prepare Stage 2 Vulnerability Notification (72h) with initial severity, exploitation indicators, and corrective measures.',
        'Prepare Stage 3 Final Report (14d after corrective/mitigating measure is available) and publish updated OpenVEX v0.2.0.'
      ],
      advisory: {
        service: 'EU CRA Readiness Audit Sprint — VeriStack Studio',
        url: 'https://ngrey9.github.io/veristack-studio/#services',
        repository: 'https://github.com/NGrey9/craguard'
      }
    };
  }

  function renderEnisaDraftMarkdown(draft) {
    const sla = draft.craArticle14Sla;
    const vulns = draft.activelyExploitedVulnerabilities || [];
    const vulnSection = vulns.length === 0
      ? '- No actively exploited KEV vulnerabilities matched in this SBOM snapshot (ENISA 24h clock in STANDBY).'
      : vulns.map(function (v) {
        return '- **`' + v.cve + '` (' + v.advisoryId + ')** | Severity: `' + v.severity + '` | Actively Exploited: `' +
          (v.activelyExploited ? 'YES (CISA KEV)' : 'NO') + '` | Component: `' + v.componentPurl +
          '` (upgrade to `>= ' + v.fixedVersion + '`) — ' + v.summary;
      }).join('\n');

    const gapsSection = (draft.sbomGapsSummary || []).length === 0
      ? '- Zero CRA metadata or vulnerability gaps detected.'
      : draft.sbomGapsSummary.map(function (g) {
        return '- **[' + g.severity + '] `' + g.craClause + '`** (`' + g.component + '`): ' + g.title + ' — *Fix:* ' + g.remediation;
      }).join('\n');

    return [
      '# ENISA / CSIRT Article 14 Early-Warning Draft — EU Cyber Resilience Act',
      '',
      '> **HUMAN SUBMISSION REQUIRED:** ' + draft.legalDisclaimer,
      '',
      '## 1. CRA Readiness & Statutory SLA Deadlines',
      '- **Document Type:** `' + draft.documentType + '`',
      '- **CRA Readiness Score:** `' + draft.craReadinessScore + '/100` (`' + draft.complianceStatus + '`)',
      '- **Statutory Basis:** ' + draft.statutoryBasis,
      '- **Generated At (UTC):** `' + draft.generatedAt + '`',
      '- **Awareness / Detection Time (UTC):** `' + sla.detectedAt + '`',
      '- **ENISA 24h Filing Required:** `' + (sla.enisa24hRequired ? 'YES — ACTIVE 24H CLOCK' : 'NO — STANDBY') + '` (`' + sla.urgency + '`)',
      '- **Stage 1 — 24h Early Warning Deadline:** `' + sla.earlyWarning24hDeadline + '` (' + formatCountdown(sla.earlyWarningRemainingSeconds) + ')',
      '- **Stage 2 — 72h Vulnerability Notification Deadline:** `' + sla.vulnerabilityNotification72hDeadline + '` (' + formatCountdown(sla.vulnerabilityNotificationRemainingSeconds) + ')',
      '- **Stage 3 — 14d Final Report Deadline:** `' + sla.finalReport14dDeadline + '` (' + formatCountdown(sla.finalReportRemainingSeconds) + ')',
      '',
      '## 2. Legal Manufacturer & Coordinator CSIRT',
      '- **Manufacturer:** ' + draft.organization.manufacturerName,
      '- **Designated CSIRT / Member State:** `' + draft.organization.designatedCsirt + '`',
      '- **Security Contact Email:** `' + draft.organization.securityContactEmail + '`',
      '',
      '## 3. Affected Product With Digital Elements',
      '- **Product & Version:** `' + draft.affectedProduct.productName + '` (`' + draft.affectedProduct.productVersion + '`)',
      '- **SBOM Standard:** `' + draft.affectedProduct.sbomFormat + '` (' + draft.affectedProduct.totalComponents + ' components)',
      '- **SBOM Serial / Namespace:** `' + draft.affectedProduct.sbomSerialNumber + '`',
      '',
      '## 4. Matched Vulnerabilities & OpenVEX Triage',
      vulnSection,
      '',
      '## 5. EU CRA Technical Compliance Gaps',
      gapsSection,
      '',
      '## 6. Mandatory Human Compliance Officer Checklist',
      ...draft.mandatoryHumanOfficerChecklist.map(function (item) { return '- [ ] ' + item; }),
      '',
      '---',
      '*Prepared offline via CRAGuard v' + WORKBENCH_VERSION + ' (https://github.com/NGrey9/craguard) · Need a turnkey EU CRA Readiness Audit Sprint? https://ngrey9.github.io/veristack-studio/#services*',
      ''
    ].join('\n');
  }

  function sanitizeFilenameToken(raw) {
    const cleaned = String(raw || 'sbom').replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '');
    return cleaned.slice(0, 48) || 'sbom';
  }

  function triggerSafeDownload(doc, filename, content, mimeType) {
    if (typeof Blob === 'undefined' || typeof URL === 'undefined' || !URL.createObjectURL) {
      return false;
    }
    const blob = new Blob([content], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const link = doc.createElement('a');
    link.href = url;
    link.download = filename;
    doc.body.appendChild(link);
    link.click();
    doc.body.removeChild(link);
    if (typeof setTimeout === 'function') {
      setTimeout(function () {
        URL.revokeObjectURL(url);
      }, 1500);
    }
    return true;
  }

  function createEl(doc, tag, className, text) {
    const node = doc.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function renderTelemetryCard(doc, label, value, detail, toneClass) {
    const card = createEl(doc, 'div', 'wb-metric-card ' + (toneClass || ''));
    card.append(
      createEl(doc, 'div', 'wb-metric-label', label),
      createEl(doc, 'div', 'wb-metric-value tabular', value),
      createEl(doc, 'div', 'wb-metric-detail', detail)
    );
    return card;
  }

  function initNavAndCopy(doc) {
    const toggle = doc.getElementById('nav-toggle');
    const nav = doc.getElementById('primary-nav');
    if (toggle && nav) {
      toggle.addEventListener('click', function () {
        const expanded = toggle.getAttribute('aria-expanded') === 'true';
        toggle.setAttribute('aria-expanded', expanded ? 'false' : 'true');
        nav.classList.toggle('is-open', !expanded);
      });
      nav.addEventListener('click', function (ev) {
        if (ev.target && ev.target.tagName === 'A' && nav.classList.contains('is-open')) {
          nav.classList.remove('is-open');
          toggle.setAttribute('aria-expanded', 'false');
        }
      });
    }

    const copyButtons = doc.querySelectorAll('.copy-btn');
    for (let i = 0; i < copyButtons.length; i++) {
      (function (button) {
        button.addEventListener('click', function () {
          const targetId = button.getAttribute('data-copy-target');
          if (!targetId) return;
          const target = doc.getElementById(targetId);
          if (!target) return;
          const text = target.textContent || '';
          if (typeof navigator === 'undefined' || !navigator.clipboard || !navigator.clipboard.writeText) {
            button.textContent = 'Select & Copy';
            return;
          }
          navigator.clipboard.writeText(text.trim()).then(function () {
            const original = button.getAttribute('data-label') || 'Copy';
            button.textContent = 'Copied';
            setTimeout(function () {
              button.textContent = original;
            }, 1800);
          }).catch(function () {
            button.textContent = 'Copy Failed';
          });
        });
      })(copyButtons[i]);
    }
  }

  function initWorkbench(doc) {
    const textarea = doc.getElementById('sbom-input');
    const btnCompliant = doc.getElementById('btn-preset-compliant');
    const btnKev = doc.getElementById('btn-preset-kev-incident');
    const btnLegacy = doc.getElementById('btn-preset-legacy-noncompliant');
    const btnAnalyze = doc.getElementById('btn-analyze-sbom');
    const btnClear = doc.getElementById('btn-clear-sbom');
    const fileInput = doc.getElementById('sbom-file-input');
    const byteLabel = doc.getElementById('sbom-byte-count');
    const formatBadge = doc.getElementById('sbom-format-badge');

    const verdictEl = doc.getElementById('cra-verdict');
    const scoreGridEl = doc.getElementById('cra-score-grid');
    const clockPanelEl = doc.getElementById('enisa-clock-panel');
    const findingsBodyEl = doc.getElementById('cra-findings-body');

    const inputManufacturer = doc.getElementById('enisa-manufacturer');
    const inputCsirt = doc.getElementById('enisa-csirt');
    const inputEmail = doc.getElementById('enisa-email');
    const btnOffset3h = doc.getElementById('btn-offset-3h');
    const btnOffset20h = doc.getElementById('btn-offset-20h');
    const btnOffset26h = doc.getElementById('btn-offset-26h');

    const btnDraftMd = doc.getElementById('btn-draft-md');
    const btnDraftJson = doc.getElementById('btn-draft-json');
    const draftOutputEl = doc.getElementById('enisa-draft-output');
    const btnCopyDraft = doc.getElementById('btn-copy-enisa-draft');
    const btnDownloadMd = doc.getElementById('btn-download-enisa-md');
    const btnDownloadJson = doc.getElementById('btn-download-enisa-json');
    const feedbackEl = doc.getElementById('cra-export-feedback');

    if (!textarea || !btnCompliant || !btnKev || !btnLegacy || !btnAnalyze) return;

    let currentAnalysis = null;
    let currentDraftMode = 'markdown';
    let detectionOffsetHours = 3.25;
    let detectedAnchorMs = Date.now() - Math.round(detectionOffsetHours * 3600 * 1000);
    let clockIntervalId = null;

    const presetButtons = [btnCompliant, btnKev, btnLegacy];
    function setActivePreset(activeBtn) {
      for (let i = 0; i < presetButtons.length; i++) {
        const match = presetButtons[i] === activeBtn;
        presetButtons[i].classList.toggle('is-active', match);
        presetButtons[i].setAttribute('aria-pressed', match ? 'true' : 'false');
      }
    }

    const offsetButtons = [
      [btnOffset3h, 3.25],
      [btnOffset20h, 20.0],
      [btnOffset26h, 26.0]
    ];
    function setActiveOffset(hours) {
      detectionOffsetHours = hours;
      detectedAnchorMs = Date.now() - Math.round(hours * 3600 * 1000);
      for (let i = 0; i < offsetButtons.length; i++) {
        const b = offsetButtons[i][0];
        if (!b) continue;
        const active = offsetButtons[i][1] === hours;
        b.classList.toggle('is-active', active);
        b.setAttribute('aria-pressed', active ? 'true' : 'false');
      }
    }

    function setFeedback(text) {
      if (feedbackEl) feedbackEl.textContent = text;
    }

    function updateByteCount() {
      if (!byteLabel) return;
      const bytes = new TextEncoder().encode(textarea.value).length;
      byteLabel.textContent = bytes.toLocaleString('en-US') + ' bytes · Local browser memory only (0 network requests)';
    }

    function getDraftMeta() {
      return {
        manufacturerName: inputManufacturer && inputManufacturer.value.trim()
          ? inputManufacturer.value.trim()
          : (currentAnalysis && currentAnalysis.productSupplier ? currentAnalysis.productSupplier : 'Legal Manufacturer Entity'),
        csirtMemberState: inputCsirt ? inputCsirt.value : 'DE (BSI)',
        securityContactEmail: inputEmail && inputEmail.value.trim() ? inputEmail.value.trim() : 'psirt@manufacturer.invalid'
      };
    }

    function renderClockStrip(analysis) {
      if (!clockPanelEl) return;
      const sla = computeCraSlaClock(new Date(detectedAnchorMs).toISOString(), analysis.stats.kevCount > 0, new Date());
      analysis.sla = sla;

      const isActive = sla.enisa24hRequired;
      clockPanelEl.className = 'enisa-clock-panel ' + (
        !isActive
          ? 'clock-standby'
          : sla.urgency === 'BREACHED_24H' || sla.urgency === 'CRITICAL_UNDER_6H'
            ? 'clock-critical'
            : 'clock-active'
      );

      const header = createEl(doc, 'div', 'enisa-clock-head');
      const pillClass = !isActive ? 'pill pill-teal' : (sla.urgency === 'BREACHED_24H' ? 'pill pill-rose' : 'pill pill-amber');
      const pillText = !isActive
        ? 'STANDBY · NO ACTIVELY EXPLOITED KEV'
        : sla.urgency === 'BREACHED_24H'
          ? 'OVERDUE — 24H ENISA WINDOW BREACHED'
          : sla.urgency === 'CRITICAL_UNDER_6H'
            ? 'CRITICAL (<6H) — 24H ENISA CLOCK ACTIVE'
            : 'ACTIVE — 24H ENISA EARLY WARNING TRIGGERED';
      header.append(
        createEl(doc, 'span', 'mono clock-eyebrow', 'EU CRA ARTICLE 14 STATUTORY COUNTDOWN'),
        createEl(doc, 'span', pillClass, pillText)
      );

      const grid = createEl(doc, 'div', 'enisa-clock-grid');

      function clockBox(stage, windowLabel, deadlineIso, remSec, activeTone) {
        const box = createEl(doc, 'div', 'clock-box ' + (isActive ? activeTone : 'clock-box-idle'));
        box.append(
          createEl(doc, 'div', 'clock-stage', stage),
          createEl(doc, 'div', 'clock-timer tabular', isActive ? formatCountdown(remSec) : windowLabel + ' (Standby)'),
          createEl(doc, 'div', 'clock-deadline mono', isActive ? 'Due: ' + deadlineIso.replace('T', ' ').slice(0, 19) + ' UTC' : 'Triggers on CISA KEV / active exploit')
        );
        return box;
      }

      grid.append(
        clockBox('Stage 1 · Art. 14(2)(a) Early Warning', '24h Window', sla.earlyWarning24hDeadline, sla.earlyWarningRemainingSeconds, 'clock-box-rose'),
        clockBox('Stage 2 · Art. 14(2)(b) Notification', '72h Window', sla.vulnerabilityNotification72hDeadline, sla.vulnerabilityNotificationRemainingSeconds, 'clock-box-amber'),
        clockBox('Stage 3 · Art. 14(2)(c) Final Report', '14d Window', sla.finalReport14dDeadline, sla.finalReportRemainingSeconds, 'clock-box-teal')
      );

      clockPanelEl.replaceChildren(header, grid);
    }

    function renderDraftPreview() {
      if (!draftOutputEl || !currentAnalysis) return;
      const draftObj = buildEnisaEarlyWarningDraft(currentAnalysis, getDraftMeta());
      if (currentDraftMode === 'json') {
        draftOutputEl.textContent = JSON.stringify(draftObj, null, 2);
      } else {
        draftOutputEl.textContent = renderEnisaDraftMarkdown(draftObj);
      }
    }

    function renderAnalysis(analysis) {
      if (formatBadge) {
        formatBadge.textContent = analysis.ok
          ? analysis.format + ' ' + analysis.specVersion
          : 'Invalid / Unrecognized JSON';
      }

      if (verdictEl) {
        const tone = analysis.grade === 'CRA_READY'
          ? 'verdict-pass'
          : analysis.grade === 'GAPS_DETECTED'
            ? 'verdict-warn'
            : 'verdict-fail';
        verdictEl.className = 'cra-verdict ' + tone;

        const badgeClass = analysis.grade === 'CRA_READY'
          ? 'pill pill-teal'
          : analysis.grade === 'GAPS_DETECTED'
            ? 'pill pill-amber'
            : 'pill pill-rose';

        const gradeText = analysis.grade === 'CRA_READY'
          ? 'CRA READY · PASS'
          : analysis.grade === 'ENISA_24H_ACTION_REQUIRED'
            ? '24H ENISA ALERT REQUIRED'
            : analysis.grade === 'NON_COMPLIANT_CE_BLOCKED'
              ? 'NON-COMPLIANT · CE BLOCKED'
              : analysis.grade === 'GAPS_DETECTED'
                ? 'METADATA GAPS DETECTED'
                : 'PARSE ERROR';

        const headline = analysis.ok
          ? analysis.productName + ' (' + analysis.productVersion + ') — CRA Readiness Score ' + analysis.score + '/100'
          : analysis.parseError;

        const left = createEl(doc, 'div', 'verdict-left');
        left.append(
          createEl(doc, 'span', badgeClass, gradeText),
          createEl(doc, 'span', 'verdict-headline', headline)
        );
        const right = createEl(doc, 'div', 'verdict-score tabular');
        right.append(
          createEl(doc, 'span', 'score-pill ' + badgeClass, 'Score: ' + analysis.score + ' / 100'),
          createEl(doc, 'span', '', 'KEV: ' + analysis.stats.kevCount),
          createEl(doc, 'span', '', 'Findings: ' + analysis.findings.length)
        );
        verdictEl.replaceChildren(left, right);
      }

      if (scoreGridEl) {
        const st = analysis.stats;
        scoreGridEl.replaceChildren(
          renderTelemetryCard(
            doc,
            'CRA Readiness Score',
            analysis.score + ' / 100',
            analysis.grade.replace(/_/g, ' '),
            analysis.score >= 90 ? 'tone-good' : analysis.score >= 60 ? 'tone-warn' : 'tone-bad'
          ),
          renderTelemetryCard(
            doc,
            'SBOM Format & Inventory',
            analysis.ok ? analysis.format + ' ' + analysis.specVersion : 'Invalid',
            st.componentCount + ' component(s) · ' + (analysis.productName || '—')
          ),
          renderTelemetryCard(
            doc,
            'PURL Coverage (NTIA)',
            st.purlCoveragePct + '%',
            'Required for automated OSV / KEV matching',
            st.purlCoveragePct === 100 ? 'tone-good' : 'tone-bad'
          ),
          renderTelemetryCard(
            doc,
            'Supplier Provenance',
            st.supplierCoveragePct + '%',
            'Manufacturer: ' + (analysis.productSupplier || 'Missing'),
            st.supplierCoveragePct === 100 && analysis.productSupplier ? 'tone-good' : 'tone-warn'
          ),
          renderTelemetryCard(
            doc,
            'Hashes & SPDX Licenses',
            st.hashCoveragePct + '% / ' + st.licenseCoveragePct + '%',
            'SHA-256 integrity digests & SPDX licenses',
            st.hashCoveragePct === 100 && st.licenseCoveragePct === 100 ? 'tone-good' : 'tone-warn'
          ),
          renderTelemetryCard(
            doc,
            'Exploited KEV / CVEs / EOL',
            st.kevCount + ' KEV · ' + st.cveCount + ' CVE · ' + st.eolCount + ' EOL',
            st.kevCount > 0 ? '24h ENISA Early Warning triggered' : (st.eolCount > 0 ? 'EOL components block CRA compliance' : 'Zero known exploited flaws'),
            st.kevCount > 0 || st.eolCount > 0 ? 'tone-bad' : 'tone-good'
          )
        );
      }

      renderClockStrip(analysis);

      if (findingsBodyEl) {
        if (analysis.findings.length === 0) {
          const tr = createEl(doc, 'tr');
          const tdSev = createEl(doc, 'td');
          tdSev.append(createEl(doc, 'span', 'pill pill-teal', 'PASS'));
          tr.append(
            tdSev,
            createEl(doc, 'td', 'cell-code', 'CRA Art. 13 & 14'),
            createEl(doc, 'td', 'cell-code', analysis.productName + '@' + analysis.productVersion),
            createEl(doc, 'td', '', 'All evaluated EU CRA Annex I SBOM minimum elements, cryptographic hashes, SPDX licenses, and KEV/EOL checks passed cleanly.')
          );
          findingsBodyEl.replaceChildren(tr);
        } else {
          const rows = analysis.findings.map(function (f) {
            const tr = createEl(doc, 'tr', f.severity === 'CRITICAL' ? 'row-critical' : '');
            const tdSev = createEl(doc, 'td');
            const sevCls = f.severity === 'CRITICAL'
              ? 'pill pill-rose'
              : f.severity === 'HIGH'
                ? 'pill pill-amber'
                : 'pill pill-blue';
            tdSev.append(createEl(doc, 'span', sevCls, f.severity));

            const tdBody = createEl(doc, 'td');
            tdBody.append(
              createEl(doc, 'div', 'finding-title', f.title),
              createEl(doc, 'div', 'finding-detail', f.detail),
              createEl(doc, 'div', 'finding-fix', 'Remediation: ' + f.remediation)
            );

            tr.append(
              tdSev,
              createEl(doc, 'td', 'cell-code', f.craClause),
              createEl(doc, 'td', 'cell-code', f.component),
              tdBody
            );
            return tr;
          });
          findingsBodyEl.replaceChildren(...rows);
        }
      }

      if (inputManufacturer && analysis.productSupplier && !inputManufacturer.dataset.userEdited) {
        inputManufacturer.value = analysis.productSupplier;
      }
      renderDraftPreview();
    }

    function runAnalysis() {
      updateByteCount();
      currentAnalysis = analyzeSbomForCra(textarea.value, {
        detectedAt: new Date(detectedAnchorMs).toISOString(),
        now: new Date()
      });
      renderAnalysis(currentAnalysis);
    }

    btnCompliant.addEventListener('click', function () {
      textarea.value = PRESET_COMPLIANT_SBOM;
      setActivePreset(btnCompliant);
      if (inputManufacturer) delete inputManufacturer.dataset.userEdited;
      setFeedback('Loaded Preset 1: Compliant CycloneDX 1.6 Release SBOM (100/100 CRA Ready).');
      runAnalysis();
    });

    btnKev.addEventListener('click', function () {
      textarea.value = PRESET_KEV_INCIDENT_SBOM;
      setActivePreset(btnKev);
      if (inputManufacturer) delete inputManufacturer.dataset.userEdited;
      setActiveOffset(3.25);
      setFeedback('Loaded Preset 2: Actively Exploited KEV Incident — 24h ENISA Early Warning Clock ACTIVE.');
      runAnalysis();
    });

    btnLegacy.addEventListener('click', function () {
      textarea.value = PRESET_LEGACY_NONCOMPLIANT_SBOM;
      setActivePreset(btnLegacy);
      if (inputManufacturer) delete inputManufacturer.dataset.userEdited;
      setFeedback('Loaded Preset 3: Non-Compliant Legacy SPDX 2.3 Build (missing PURL/supplier/hashes/licenses + EOL).');
      runAnalysis();
    });

    btnAnalyze.addEventListener('click', function () {
      setActivePreset(null);
      setFeedback('Analyzed custom SBOM JSON locally (0 bytes uploaded).');
      runAnalysis();
    });

    if (btnClear) {
      btnClear.addEventListener('click', function () {
        textarea.value = '';
        setActivePreset(null);
        setFeedback('Cleared SBOM editor.');
        runAnalysis();
      });
    }

    if (fileInput) {
      fileInput.addEventListener('change', function () {
        const file = fileInput.files && fileInput.files[0];
        if (!file) return;
        const reader = new FileReader();
        reader.onload = function () {
          textarea.value = String(reader.result || '');
          setActivePreset(null);
          if (inputManufacturer) delete inputManufacturer.dataset.userEdited;
          setFeedback('Loaded local SBOM file "' + file.name + '" in browser memory.');
          runAnalysis();
        };
        reader.readAsText(file, 'utf-8');
        fileInput.value = '';
      });
    }

    for (let i = 0; i < offsetButtons.length; i++) {
      (function (btn, hrs) {
        if (!btn) return;
        btn.addEventListener('click', function () {
          setActiveOffset(hrs);
          if (currentAnalysis) {
            renderClockStrip(currentAnalysis);
            renderDraftPreview();
          }
          setFeedback('Updated simulated CVE awareness window (' + hrs + 'h elapsed).');
        });
      })(offsetButtons[i][0], offsetButtons[i][1]);
    }

    if (inputManufacturer) {
      inputManufacturer.addEventListener('input', function () {
        inputManufacturer.dataset.userEdited = '1';
        renderDraftPreview();
      });
    }
    if (inputCsirt) inputCsirt.addEventListener('change', renderDraftPreview);
    if (inputEmail) inputEmail.addEventListener('input', renderDraftPreview);

    function setDraftMode(mode) {
      currentDraftMode = mode;
      if (btnDraftMd) {
        btnDraftMd.classList.toggle('is-active', mode === 'markdown');
        btnDraftMd.setAttribute('aria-selected', mode === 'markdown' ? 'true' : 'false');
      }
      if (btnDraftJson) {
        btnDraftJson.classList.toggle('is-active', mode === 'json');
        btnDraftJson.setAttribute('aria-selected', mode === 'json' ? 'true' : 'false');
      }
      renderDraftPreview();
    }

    if (btnDraftMd) btnDraftMd.addEventListener('click', function () { setDraftMode('markdown'); });
    if (btnDraftJson) btnDraftJson.addEventListener('click', function () { setDraftMode('json'); });

    if (btnCopyDraft) {
      btnCopyDraft.addEventListener('click', function () {
        const text = draftOutputEl ? (draftOutputEl.textContent || '') : '';
        if (!text.trim()) return;
        if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(function () {
            setFeedback('Copied ENISA Article 14 draft (' + currentDraftMode.toUpperCase() + ') to clipboard.');
          }).catch(function () {
            setFeedback('Clipboard access unavailable — select directly from the preview box.');
          });
        } else {
          setFeedback('Clipboard API unavailable in this browser context.');
        }
      });
    }

    if (btnDownloadMd) {
      btnDownloadMd.addEventListener('click', function () {
        if (!currentAnalysis) runAnalysis();
        const draft = buildEnisaEarlyWarningDraft(currentAnalysis, getDraftMeta());
        const md = renderEnisaDraftMarkdown(draft);
        const token = sanitizeFilenameToken(currentAnalysis.productName || 'product');
        const filename = 'enisa-art14-early-warning-' + token + '.md';
        triggerSafeDownload(doc, filename, md, 'text/markdown;charset=utf-8');
        setFeedback('Downloaded ENISA Art. 14 Markdown Draft: ' + filename);
      });
    }

    if (btnDownloadJson) {
      btnDownloadJson.addEventListener('click', function () {
        if (!currentAnalysis) runAnalysis();
        const draft = buildEnisaEarlyWarningDraft(currentAnalysis, getDraftMeta());
        const token = sanitizeFilenameToken(currentAnalysis.productName || 'product');
        const filename = 'enisa-art14-early-warning-' + token + '.json';
        triggerSafeDownload(doc, filename, JSON.stringify(draft, null, 2), 'application/json;charset=utf-8');
        setFeedback('Downloaded ENISA Art. 14 JSON Draft: ' + filename);
      });
    }

    textarea.addEventListener('input', updateByteCount);

    // Preload Preset 2 (Actively Exploited KEV Incident) so CTO/AppSec visitors immediately see live 24h ENISA countdown & draft
    textarea.value = PRESET_KEV_INCIDENT_SBOM;
    setActivePreset(btnKev);
    setActiveOffset(3.25);
    runAnalysis();

    // Live 1-second tick for the ENISA countdown clock when active
    if (typeof setInterval === 'function') {
      clockIntervalId = setInterval(function () {
        if (currentAnalysis && currentAnalysis.stats && currentAnalysis.stats.kevCount > 0) {
          renderClockStrip(currentAnalysis);
        }
      }, 1000);
    }

    return function cleanup() {
      if (clockIntervalId !== null && typeof clearInterval === 'function') {
        clearInterval(clockIntervalId);
      }
    };
  }

  function initSite(doc) {
    initNavAndCopy(doc);
    initWorkbench(doc);
  }

  return {
    WORKBENCH_VERSION,
    ENISA_LEGAL_DISCLAIMER,
    BUILTIN_ADVISORIES,
    PRESET_COMPLIANT_SBOM,
    PRESET_KEV_INCIDENT_SBOM,
    PRESET_LEGACY_NONCOMPLIANT_SBOM,
    compareVersions,
    isVersionAffected,
    computeCraSlaClock,
    formatCountdown,
    parseSbomDocument,
    analyzeSbomForCra,
    buildEnisaEarlyWarningDraft,
    renderEnisaDraftMarkdown,
    initSite
  };
});

import { createHash } from 'node:crypto';
import type {
  AdvisoryRecord,
  CycloneDx16Sbom,
  EcosystemType,
  SbomComponent,
  SbomHash,
  VexJustification,
  VexStatus
} from './types.js';

export const OPENVEX_CONTEXT_URL = 'https://openvex.dev/ns/v0.2.0';

export const BUILTIN_ADVISORIES: readonly AdvisoryRecord[] = [
  {
    id: 'GHSA-35jh-r3h4-6jhm',
    cve: 'CVE-2021-23337',
    ecosystem: 'npm',
    packageName: 'lodash',
    introduced: '0.0.0',
    fixed: '4.17.21',
    severity: 'HIGH',
    activelyExploited: true,
    cisaKev: true,
    summary: 'Command injection via template in lodash (<4.17.21) — actively exploited in the wild',
    publishedAt: '2026-09-11T00:00:00.000Z'
  },
  {
    id: 'GHSA-c2qf-rxjj-qqgw',
    cve: 'CVE-2022-25883',
    ecosystem: 'npm',
    packageName: 'semver',
    introduced: '0.0.0',
    fixed: '7.5.2',
    severity: 'HIGH',
    activelyExploited: false,
    cisaKev: false,
    summary: 'Regular Expression Denial of Service (ReDoS) in semver',
    publishedAt: '2026-09-11T00:00:00.000Z'
  },
  {
    id: 'RUSTSEC-2024-0336',
    cve: 'CVE-2024-32650',
    ecosystem: 'cargo',
    packageName: 'rustls',
    introduced: '0.23.0',
    fixed: '0.23.5',
    severity: 'HIGH',
    activelyExploited: true,
    cisaKev: true,
    summary: 'Infinite loop DoS on crafted ClientHello in rustls (<0.23.5) — actively exploited',
    publishedAt: '2026-09-11T00:00:00.000Z'
  },
  {
    id: 'PYSEC-2024-48',
    cve: 'CVE-2024-34064',
    ecosystem: 'pypi',
    packageName: 'jinja2',
    introduced: '0.0.0',
    fixed: '3.1.4',
    severity: 'HIGH',
    activelyExploited: true,
    cisaKev: true,
    summary: 'HTML attribute injection / XSS in Jinja2 xmlattr filter (<3.1.4) — actively exploited',
    publishedAt: '2026-09-11T00:00:00.000Z'
  },
  {
    id: 'GHSA-9wx4-h78v-vm56',
    cve: 'CVE-2024-35195',
    ecosystem: 'pypi',
    packageName: 'requests',
    introduced: '0.0.0',
    fixed: '2.32.0',
    severity: 'MEDIUM',
    activelyExploited: false,
    cisaKev: false,
    summary: 'Requests Session ignores TLS verification after first verify=False call',
    publishedAt: '2026-09-11T00:00:00.000Z'
  }
];

export function deterministicUrnUuid(seed: string): string {
  const bytes = Buffer.from(createHash('sha256').update(seed).digest().subarray(0, 16));
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

export function normalizePypiName(name: string): string {
  return name.trim().toLowerCase().replace(/[-_.]+/g, '-').replace(/^-+|-+$/g, '');
}

export function parseEcosystemFromPurl(purl: string): EcosystemType | null {
  if (purl.startsWith('pkg:npm/')) return 'npm';
  if (purl.startsWith('pkg:cargo/')) return 'cargo';
  if (purl.startsWith('pkg:pypi/')) return 'pypi';
  return null;
}

export function compareVersions(a: string, b: string): number {
  const split = (v: string): { nums: number[]; pre: string | null } => {
    const clean = v.trim().replace(/^v/i, '').split('+')[0] ?? '';
    const dashIdx = clean.indexOf('-');
    const core = dashIdx >= 0 ? clean.slice(0, dashIdx) : clean;
    const pre = dashIdx >= 0 ? clean.slice(dashIdx + 1) : null;
    const nums = core.split('.').map((seg) => {
      const m = /^(\d+)/.exec(seg);
      return m?.[1] ? Number.parseInt(m[1], 10) : 0;
    });
    return { nums, pre };
  };

  const va = split(a);
  const vb = split(b);
  const len = Math.max(va.nums.length, vb.nums.length);
  for (let i = 0; i < len; i++) {
    const x = va.nums[i] ?? 0;
    const y = vb.nums[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  if (va.pre === null && vb.pre === null) return 0;
  if (va.pre !== null && vb.pre === null) return -1;
  if (va.pre === null && vb.pre !== null) return 1;
  return va.pre! < vb.pre! ? -1 : va.pre! > vb.pre! ? 1 : 0;
}

export function isVersionAffected(
  installed: string,
  introduced: string | null,
  fixed: string | null
): boolean {
  if (!installed.trim()) return false;
  if (introduced && introduced !== '0' && compareVersions(installed, introduced) < 0) {
    return false;
  }
  if (fixed && compareVersions(installed, fixed) >= 0) {
    return false;
  }
  return true;
}

export function packageNamesMatch(
  ecosystem: EcosystemType,
  advisoryPkg: string,
  componentName: string
): boolean {
  if (ecosystem === 'pypi') {
    return normalizePypiName(advisoryPkg) === normalizePypiName(componentName);
  }
  if (ecosystem === 'npm') {
    return advisoryPkg.trim().toLowerCase() === componentName.trim().toLowerCase();
  }
  return advisoryPkg.trim() === componentName.trim();
}

export function extractComponentsFromCycloneDx(sbom: unknown): {
  serialNumber: string;
  specVersion: string;
  components: SbomComponent[];
  normalizedSbom: CycloneDx16Sbom;
} {
  if (!sbom || typeof sbom !== 'object' || Array.isArray(sbom)) {
    throw new Error('SBOM payload must be a CycloneDX JSON object.');
  }
  const obj = sbom as Record<string, unknown>;
  if (obj.bomFormat !== 'CycloneDX') {
    throw new Error('Invalid SBOM: bomFormat must be "CycloneDX".');
  }
  const specVersion = typeof obj.specVersion === 'string' ? obj.specVersion : '';
  if (specVersion !== '1.6' && specVersion !== '1.5') {
    throw new Error(`Unsupported CycloneDX specVersion "${specVersion}". Expected "1.6".`);
  }
  if (!Array.isArray(obj.components)) {
    throw new Error('Invalid CycloneDX SBOM: "components" must be an array.');
  }
  if (obj.components.length > 5000) {
    throw new Error('CycloneDX SBOM exceeds 5,000 components limit.');
  }

  const components: SbomComponent[] = [];
  for (const raw of obj.components) {
    if (!raw || typeof raw !== 'object' || Array.isArray(raw)) continue;
    const rec = raw as Record<string, unknown>;
    const name = typeof rec.name === 'string' ? rec.name.trim() : '';
    const version = typeof rec.version === 'string' ? rec.version.trim() : '';
    const purl = typeof rec.purl === 'string' ? rec.purl.trim() : '';
    if (!name || !version || !purl) continue;
    const ecosystem = parseEcosystemFromPurl(purl);
    if (!ecosystem) continue;

    const hashes: SbomHash[] = [];
    if (Array.isArray(rec.hashes)) {
      for (const h of rec.hashes) {
        if (h && typeof h === 'object' && !Array.isArray(h)) {
          const hr = h as Record<string, unknown>;
          if (typeof hr.alg === 'string' && typeof hr.content === 'string') {
            hashes.push({ alg: hr.alg, content: hr.content });
          }
        }
      }
    }

    components.push({
      type: typeof rec.type === 'string' ? rec.type : 'library',
      name,
      version,
      purl,
      ecosystem,
      hashes
    });
  }

  const serialNumber =
    typeof obj.serialNumber === 'string' && obj.serialNumber.startsWith('urn:uuid:')
      ? obj.serialNumber
      : deterministicUrnUuid(JSON.stringify(components.map((c) => c.purl)));

  const normalizedSbom: CycloneDx16Sbom = {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber,
    version: typeof obj.version === 'number' && Number.isInteger(obj.version) ? obj.version : 1,
    metadata:
      obj.metadata && typeof obj.metadata === 'object' && !Array.isArray(obj.metadata)
        ? (obj.metadata as CycloneDx16Sbom['metadata'])
        : { timestamp: new Date().toISOString() },
    components: components.map((c) => ({
      type: c.type ?? 'library',
      'bom-ref': c.purl,
      name: c.name,
      version: c.version,
      purl: c.purl,
      hashes: c.hashes
    }))
  };

  return {
    serialNumber,
    specVersion: '1.6',
    components,
    normalizedSbom
  };
}

export function matchComponentsAgainstAdvisories(
  components: readonly SbomComponent[],
  advisories: readonly AdvisoryRecord[]
): Array<{ component: SbomComponent; advisory: AdvisoryRecord }> {
  const hits: Array<{ component: SbomComponent; advisory: AdvisoryRecord }> = [];
  for (const comp of components) {
    for (const adv of advisories) {
      if (adv.ecosystem !== comp.ecosystem) continue;
      if (!packageNamesMatch(comp.ecosystem, adv.packageName, comp.name)) continue;
      if (isVersionAffected(comp.version, adv.introduced, adv.fixed)) {
        hits.push({ component: comp, advisory: adv });
      }
    }
  }
  return hits;
}

export interface OpenVexStatementPayload {
  readonly vulnerabilityId: string;
  readonly summary: string;
  readonly purl: string;
  readonly status: VexStatus;
  readonly justification?: VexJustification | null;
  readonly notes?: string | null;
  readonly fixedVersion?: string | null;
  readonly activelyExploited?: boolean;
  readonly timestamp: string;
}

export function buildOpenVexDocument(params: {
  org: string;
  repoFullName: string;
  releaseTag: string;
  statements: readonly OpenVexStatementPayload[];
  timestamp?: string;
}): Record<string, unknown> {
  const ts = params.timestamp ?? new Date().toISOString();
  const docUuid = deterministicUrnUuid(
    `openvex:${params.org}:${params.repoFullName}:${params.releaseTag}:${params.statements.length}`
  );

  return {
    '@context': OPENVEX_CONTEXT_URL,
    '@id': `https://ngrey9.github.io/craguard/vex/${docUuid}`,
    author: `CRAGuard Hub (${params.org})`,
    role: 'EU CRA Article 14 Post-Release Compliance Monitor',
    timestamp: ts,
    version: 1,
    statements: params.statements.map((s) => {
      const base: Record<string, unknown> = {
        vulnerability: {
          name: s.vulnerabilityId,
          description: s.summary,
          '@id': s.vulnerabilityId.startsWith('CVE-')
            ? `https://nvd.nist.gov/vuln/detail/${s.vulnerabilityId}`
            : `https://osv.dev/vulnerability/${s.vulnerabilityId}`
        },
        products: [
          {
            '@id': s.purl,
            identifiers: { purl: s.purl }
          }
        ],
        status: s.status,
        timestamp: s.timestamp
      };

      if (s.status === 'not_affected') {
        base.justification = s.justification ?? 'vulnerable_code_not_present';
        base.impact_statement =
          s.notes ?? 'Assessed as not affected for this release under EU CRA Article 14 review.';
      }
      if (s.status === 'affected') {
        base.action_statement = s.fixedVersion
          ? `Upgrade component to >= ${s.fixedVersion}.${s.activelyExploited ? ' EU CRA Article 14 24h ENISA Early Warning required.' : ''}`
          : 'Apply vendor mitigation and monitor CRA Article 14 reporting timeline.';
        base.action_statement_timestamp = s.timestamp;
      }
      if (s.notes) {
        base.status_notes = s.notes;
      }
      return base;
    })
  };
}

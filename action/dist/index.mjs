import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const BUILTIN_KEV = [
  {
    id: 'GHSA-35jh-r3h4-6jhm',
    cve: 'CVE-2021-23337',
    ecosystem: 'npm',
    package: 'lodash',
    fixed: '4.17.21',
    severity: 'HIGH',
    actively_exploited: true,
    summary: 'Command injection via template in lodash (<4.17.21) — actively exploited'
  },
  {
    id: 'RUSTSEC-2024-0336',
    cve: 'CVE-2024-32650',
    ecosystem: 'cargo',
    package: 'rustls',
    fixed: '0.23.5',
    severity: 'HIGH',
    actively_exploited: true,
    summary: 'Infinite loop DoS on crafted ClientHello in rustls (<0.23.5) — actively exploited'
  },
  {
    id: 'PYSEC-2024-48',
    cve: 'CVE-2024-34064',
    ecosystem: 'pypi',
    package: 'jinja2',
    fixed: '3.1.4',
    severity: 'HIGH',
    actively_exploited: true,
    summary: 'HTML attribute injection in Jinja2 xmlattr filter (<3.1.4) — actively exploited'
  }
];

function getInput(env, name, fallback = '') {
  const key = `INPUT_${name.toUpperCase()}`;
  const altKey = `INPUT_${name.replace(/-/g, '_').toUpperCase()}`;
  const raw = env[key] ?? env[altKey] ?? fallback;
  return String(raw).trim();
}

function assertNoTraversal(rawPath, label) {
  if (!rawPath || /[\0\r\n]/.test(rawPath)) {
    throw new Error(`Invalid ${label}: empty or control characters detected.`);
  }
  const normalizedParts = rawPath.replace(/\\/g, '/').split('/');
  if (normalizedParts.includes('..')) {
    throw new Error(`Path traversal ('..') is forbidden in ${label}: ${rawPath}`);
  }
}

function writeGitHubOutputs(outputFile, outputs) {
  if (!outputFile) return;
  const lines = [];
  for (const [k, v] of Object.entries(outputs)) {
    const safeVal = String(v).replace(/[\r\n]/g, ' ');
    lines.push(`${k}=${safeVal}`);
  }
  appendFileSync(outputFile, `${lines.join('\n')}\n`, 'utf8');
}

function compareSemver(a, b) {
  const toNums = (v) =>
    String(v)
      .replace(/^v/i, '')
      .split('-')[0]
      .split('.')
      .map((s) => Number.parseInt(s, 10) || 0);
  const an = toNums(a);
  const bn = toNums(b);
  const len = Math.max(an.length, bn.length);
  for (let i = 0; i < len; i++) {
    const x = an[i] ?? 0;
    const y = bn[i] ?? 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

function deterministicUrnUuid(seed) {
  const b = Buffer.from(createHash('sha256').update(seed).digest().subarray(0, 16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = b.toString('hex');
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function fallbackScanLockfiles(targetPath, advisoriesPath) {
  const components = [];
  const files = [];
  if (statSync(targetPath).isDirectory()) {
    for (const candidate of ['package-lock.json', 'Cargo.lock', 'requirements.txt']) {
      const p = join(targetPath, candidate);
      if (existsSync(p)) files.push(p);
    }
  } else {
    files.push(targetPath);
  }

  for (const fp of files) {
    const lower = fp.toLowerCase();
    const content = readFileSync(fp, 'utf8');
    if (lower.endsWith('package-lock.json')) {
      const parsed = JSON.parse(content);
      const pkgs = parsed.packages ?? {};
      for (const [k, meta] of Object.entries(pkgs)) {
        if (!k || !meta || typeof meta !== 'object' || !meta.version) continue;
        const idx = k.lastIndexOf('node_modules/');
        const name = meta.name || (idx >= 0 ? k.slice(idx + 'node_modules/'.length) : '');
        if (!name) continue;
        const purl = name.includes('/')
          ? `pkg:npm/${encodeURIComponent(name.split('/')[0])}/${encodeURIComponent(name.split('/')[1])}@${encodeURIComponent(meta.version)}`
          : `pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(meta.version)}`;
        components.push({
          type: 'library',
          'bom-ref': purl,
          ecosystem: 'npm',
          name,
          version: String(meta.version),
          purl,
          hashes: []
        });
      }
    } else if (lower.endsWith('cargo.lock')) {
      const blocks = content.split('[[package]]').slice(1);
      for (const blk of blocks) {
        const nameM = /^\s*name\s*=\s*"([^"]+)"/m.exec(blk);
        const verM = /^\s*version\s*=\s*"([^"]+)"/m.exec(blk);
        const chkM = /^\s*checksum\s*=\s*"([0-9a-f]{64})"/im.exec(blk);
        if (nameM && verM) {
          const purl = `pkg:cargo/${encodeURIComponent(nameM[1])}@${encodeURIComponent(verM[1])}`;
          components.push({
            type: 'library',
            'bom-ref': purl,
            ecosystem: 'cargo',
            name: nameM[1],
            version: verM[1],
            purl,
            hashes: chkM ? [{ alg: 'SHA-256', content: chkM[1].toLowerCase() }] : []
          });
        }
      }
    } else if (lower.endsWith('.txt')) {
      for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.split('#')[0].trim();
        if (!line || line.startsWith('-')) continue;
        const m = /^([A-Za-z0-9._-]+)(?:\[[^\]]+\])?\s*(?:===|==|>=|~=)\s*([0-9A-Za-z._-]+)/.exec(line);
        if (m) {
          const norm = m[1].toLowerCase().replace(/[-_.]+/g, '-');
          const purl = `pkg:pypi/${encodeURIComponent(norm)}@${encodeURIComponent(m[2])}`;
          components.push({
            type: 'library',
            'bom-ref': purl,
            ecosystem: 'pypi',
            name: norm,
            version: m[2],
            purl,
            hashes: []
          });
        }
      }
    }
  }

  let advisories = [...BUILTIN_KEV];
  if (advisoriesPath && existsSync(advisoriesPath)) {
    const customParsed = JSON.parse(readFileSync(advisoriesPath, 'utf8'));
    const list = Array.isArray(customParsed) ? customParsed : (customParsed.advisories ?? []);
    advisories = [...advisories, ...list];
  }

  const findings = [];
  for (const c of components) {
    for (const adv of advisories) {
      if (String(adv.ecosystem).toLowerCase() !== c.ecosystem) continue;
      if (String(adv.package).toLowerCase() !== c.name.toLowerCase()) continue;
      if (!adv.fixed || compareSemver(c.version, adv.fixed) < 0) {
        findings.push({ component: c, advisory: adv });
      }
    }
  }

  const nowIso = new Date().toISOString();
  const sbom = {
    $schema: 'http://cyclonedx.org/schema/bom-1.6.schema.json',
    bomFormat: 'CycloneDX',
    specVersion: '1.6',
    serialNumber: deterministicUrnUuid(`fallback:${components.map((c) => c.purl).join('|')}`),
    version: 1,
    metadata: { timestamp: nowIso },
    components: components.map(({ ecosystem: _e, ...rest }) => rest)
  };

  const vex = {
    '@context': 'https://openvex.dev/ns/v0.2.0',
    '@id': `https://ngrey9.github.io/craguard/vex/${deterministicUrnUuid(`vex:${nowIso}:${findings.length}`)}`,
    author: 'CRAGuard Action',
    role: 'EU CRA Article 14 Compliance Gate',
    timestamp: nowIso,
    version: 1,
    statements: findings.map((f) => ({
      vulnerability: { name: f.advisory.cve ?? f.advisory.id, description: f.advisory.summary },
      products: [{ '@id': f.component.purl, identifiers: { purl: f.component.purl } }],
      status: 'affected',
      action_statement: 'Upgrade affected component and evaluate EU CRA Article 14 24h ENISA reporting.',
      timestamp: nowIso
    }))
  };

  const exploitedCount = findings.filter(
    (f) => f.advisory.actively_exploited === true || f.advisory.cisa_kev === true
  ).length;

  return { sbom, vex, componentsCount: components.length, exploitedCount };
}

export async function runAction(env = process.env, fetchImpl = fetch) {
  const workspace = env.GITHUB_WORKSPACE || process.cwd();
  const targetInput = getInput(env, 'target-path', '.');
  const cliPath = getInput(env, 'cli-path', '');
  const advisoriesInput = getInput(env, 'advisories-path', '');
  const sbomOutInput = getInput(env, 'sbom-out', 'craguard-sbom.cdx.json');
  const vexOutInput = getInput(env, 'vex-out', 'craguard-vex.openvex.json');
  const apiUrl = getInput(env, 'api-url', '');
  const apiKey = getInput(env, 'api-key', '');
  const releaseTag = getInput(env, 'release-tag', '') || env.GITHUB_REF_NAME || 'v0.0.0';
  const failOnExploited = getInput(env, 'fail-on-exploited', 'true').toLowerCase() !== 'false';
  const timeoutMs = Number.parseInt(getInput(env, 'timeout-ms', '5000'), 10) || 5000;

  assertNoTraversal(targetInput, 'target-path');
  assertNoTraversal(sbomOutInput, 'sbom-out');
  assertNoTraversal(vexOutInput, 'vex-out');
  if (advisoriesInput) assertNoTraversal(advisoriesInput, 'advisories-path');

  const resolvedTarget = isAbsolute(targetInput) ? targetInput : resolve(workspace, targetInput);
  const resolvedSbomOut = isAbsolute(sbomOutInput) ? sbomOutInput : resolve(workspace, sbomOutInput);
  const resolvedVexOut = isAbsolute(vexOutInput) ? vexOutInput : resolve(workspace, vexOutInput);
  const resolvedAdvisories = advisoriesInput
    ? isAbsolute(advisoriesInput)
      ? advisoriesInput
      : resolve(workspace, advisoriesInput)
    : '';

  mkdirSync(dirname(resolvedSbomOut), { recursive: true });
  mkdirSync(dirname(resolvedVexOut), { recursive: true });

  let componentsCount = 0;
  let exploitedCount = 0;
  let sbomObj;

  if (cliPath && existsSync(cliPath)) {
    const cliArgs = [
      'match-advisories',
      resolvedTarget,
      '--sbom-out',
      resolvedSbomOut,
      '--vex-out',
      resolvedVexOut
    ];
    if (resolvedAdvisories) {
      cliArgs.push('--advisories', resolvedAdvisories);
    }

    let stdoutStr = '';
    try {
      stdoutStr = execFileSync(cliPath, cliArgs, { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 });
    } catch (err) {
      if (err && typeof err === 'object' && err.status === 2) {
        stdoutStr = String(err.stdout ?? '');
      } else {
        throw err;
      }
    }

    const report = JSON.parse(stdoutStr);
    componentsCount = Number(report.components_scanned ?? 0);
    exploitedCount = Number(report.actively_exploited_count ?? 0);
    sbomObj = JSON.parse(readFileSync(resolvedSbomOut, 'utf8'));
  } else {
    const fallback = fallbackScanLockfiles(resolvedTarget, resolvedAdvisories);
    writeFileSync(resolvedSbomOut, `${JSON.stringify(fallback.sbom, null, 2)}\n`, 'utf8');
    writeFileSync(resolvedVexOut, `${JSON.stringify(fallback.vex, null, 2)}\n`, 'utf8');
    componentsCount = fallback.componentsCount;
    exploitedCount = fallback.exploitedCount;
    sbomObj = fallback.sbom;
  }

  let uploaded = false;
  if (apiUrl) {
    const parsedUrl = new URL(apiUrl);
    const allowHttp = env.CRAGUARD_ALLOW_HTTP_TESTS === '1';
    if (parsedUrl.protocol !== 'https:' && !(allowHttp && parsedUrl.protocol === 'http:')) {
      throw new Error(`CRAGuard api-url must use HTTPS (received "${parsedUrl.protocol}").`);
    }

    const repo = env.GITHUB_REPOSITORY || 'unknown-org/unknown-repo';
    const commitSha = env.GITHUB_SHA || 'unknown';
    const headers = { 'Content-Type': 'application/json' };
    if (apiKey) headers.Authorization = `Bearer ${apiKey}`;

    const endpoint = `${apiUrl.replace(/\/+$/, '')}/api/releases/ingest`;
    const res = await fetchImpl(endpoint, {
      method: 'POST',
      headers,
      redirect: 'error',
      body: JSON.stringify({
        repo,
        releaseTag,
        commitSha,
        isPrivateRepo: env.GITHUB_REPOSITORY_VISIBILITY === 'private',
        sbom: sbomObj
      }),
      signal: AbortSignal.timeout(timeoutMs)
    });
    if (!res.ok) {
      const errBody = await res.text();
      throw new Error(`CRAGuard Hub upload failed (${res.status}): ${errBody}`);
    }
    uploaded = true;
  }

  const enisa24hRequired = exploitedCount > 0;
  const complianceStatus = enisa24hRequired ? 'ENISA_24H_ACTION_REQUIRED' : 'CLEAN';

  const outputs = {
    'sbom-path': resolvedSbomOut,
    'vex-path': resolvedVexOut,
    'components-count': String(componentsCount),
    'exploited-count': String(exploitedCount),
    'enisa-24h-required': String(enisa24hRequired),
    'compliance-status': complianceStatus
  };

  writeGitHubOutputs(env.GITHUB_OUTPUT, outputs);

  const exitCode = enisa24hRequired && failOnExploited ? 2 : 0;
  return {
    exitCode,
    uploaded,
    componentsCount,
    exploitedCount,
    enisa24hRequired,
    complianceStatus,
    sbomPath: resolvedSbomOut,
    vexPath: resolvedVexOut
  };
}

const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  runAction()
    .then((result) => {
      console.log(JSON.stringify(result, null, 2));
      process.exit(result.exitCode);
    })
    .catch((err) => {
      console.error(`CRAGuard Action error: ${err instanceof Error ? err.message : String(err)}`);
      process.exit(1);
    });
}

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const DOCS_DIR = path.join(ROOT, 'docs');

const HTML_FILES = ['index.html', 'privacy.html', 'terms.html', 'refund.html'];
const ALL_DOCS_FILES = [...HTML_FILES, 'styles.css', 'app.js', 'favicon.svg'];

const POLAR_CRAGUARD_INDIE =
  'https://buy.polar.sh/polar_cl_rkZydixJXerDisAccHGmJJnWnSppFGsuSI5vt4eA1JU';
const POLAR_CRAGUARD_TEAM =
  'https://buy.polar.sh/polar_cl_EspE4Y0w5jDkROFKunZtbQCoq6T9cqrluxIjs0kPsHI';
const ALLOWED_POLAR_URLS = new Set([POLAR_CRAGUARD_INDIE, POLAR_CRAGUARD_TEAM]);
const EXPECTED_PRO_ZIP_SHA256 =
  '30b77eb4ecc89bbf88a44d864f6fa940015df8085c5ed24fdbedf2c1aa83b9a8';

function loadBrowserWorkbench() {
  const sandbox = {
    module: { exports: {} },
    exports: {},
    Date,
    TextEncoder
  };
  sandbox.globalThis = sandbox;
  vm.runInNewContext(fs.readFileSync(path.join(DOCS_DIR, 'app.js'), 'utf8'), sandbox, {
    filename: 'docs/app.js'
  });
  return sandbox.module.exports;
}

const VOID_TAGS = new Set([
  'area',
  'base',
  'br',
  'col',
  'embed',
  'hr',
  'img',
  'input',
  'link',
  'meta',
  'param',
  'source',
  'track',
  'wbr',
]);

function walkTrackedTextFiles(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (
      entry.name === '.git' ||
      entry.name === 'target' ||
      entry.name === 'node_modules' ||
      entry.name === 'dist'
    ) {
      // Keep action/dist/index.mjs in scope
      if (!(entry.name === 'dist' && path.basename(dir) === 'action')) {
        continue;
      }
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkTrackedTextFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
  return out;
}

function inspectHtmlDocument(html, fileLabel) {
  assert.match(html, /^<!DOCTYPE html>/i, `${fileLabel}: missing <!DOCTYPE html>`);
  assert.match(html, /<html\b[^>]*\blang="en"/i, `${fileLabel}: missing <html lang="en">`);
  assert.match(html, /<meta\b[^>]*charset="UTF-8"/i, `${fileLabel}: missing UTF-8 charset meta`);
  assert.match(html, /<meta\b[^>]*name="viewport"/i, `${fileLabel}: missing viewport meta`);
  assert.match(html, /<title>[^<]+<\/title>/i, `${fileLabel}: missing <title>`);

  const cleaned = html
    .replace(/<!--[\s\S]*?-->/g, '')
    .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, '<script></script>')
    .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, '<style></style>');

  const stack = [];
  const tagRegex = /<\/?([a-zA-Z][a-zA-Z0-9-]*)(?:\s[^<>]*?)?\/?>/g;
  let match;
  while ((match = tagRegex.exec(cleaned)) !== null) {
    const full = match[0];
    const tag = match[1].toLowerCase();
    if (VOID_TAGS.has(tag) || full.endsWith('/>')) {
      continue;
    }
    if (full.startsWith('</')) {
      assert.ok(stack.length > 0, `${fileLabel}: unexpected closing tag </${tag}>`);
      const popped = stack.pop();
      assert.equal(popped, tag, `${fileLabel}: mismatched closing tag </${tag}>, expected </${popped}>`);
    } else {
      stack.push(tag);
    }
  }
  assert.deepEqual(stack, [], `${fileLabel}: unclosed HTML tags remaining: ${stack.join(', ')}`);

  const h1Matches = cleaned.match(/<h1\b/gi) || [];
  assert.equal(h1Matches.length, 1, `${fileLabel}: expected exactly one <h1>, found ${h1Matches.length}`);

  const ids = new Set();
  const idRegex = /\bid="([^"]+)"/g;
  while ((match = idRegex.exec(cleaned)) !== null) {
    const id = match[1];
    assert.ok(!ids.has(id), `${fileLabel}: duplicate id="${id}"`);
    ids.add(id);
  }

  const refs = [];
  const refRegex = /\b(href|src)="([^"]+)"/g;
  while ((match = refRegex.exec(cleaned)) !== null) {
    refs.push({ attr: match[1], value: match[2] });
  }

  return { ids, refs };
}

test('OpenSSF governance files, CI workflow, CLI/Hub/Action structure, and docs/.nojekyll exist', () => {
  const requiredFiles = [
    'LICENSE',
    'README.md',
    'SECURITY.md',
    'CONTRIBUTING.md',
    'CHANGELOG.md',
    '.gitignore',
    '.github/workflows/ci.yml',
    'cli/Cargo.toml',
    'cli/Cargo.lock',
    'hub/package.json',
    'hub/package-lock.json',
    'hub/.env.example',
    'hub/github-app-manifest.json',
    'action/action.yml',
    'action/dist/index.mjs',
    'docs/.nojekyll',
    'docs/favicon.svg',
    'docs/index.html',
    'docs/styles.css',
    'docs/app.js',
    'docs/privacy.html',
    'docs/terms.html',
    'docs/refund.html',
  ];

  for (const rel of requiredFiles) {
    assert.ok(fs.existsSync(path.join(ROOT, rel)), `Missing required repository file: ${rel}`);
  }

  assert.equal(fs.statSync(path.join(DOCS_DIR, '.nojekyll')).size, 0, 'docs/.nojekyll must be 0 bytes');

  const cargoToml = fs.readFileSync(path.join(ROOT, 'cli/Cargo.toml'), 'utf8');
  const depsSection = cargoToml.split('[dependencies]')[1]?.split('[')[0]?.trim() ?? '';
  assert.equal(depsSection, '', 'cli/Cargo.toml must keep 0 external dependencies');

  const license = fs.readFileSync(path.join(ROOT, 'LICENSE'), 'utf8');
  assert.ok(license.includes('MIT License'), 'LICENSE must be MIT');
  assert.ok(license.includes('Nguyen Thanh Nhan'), 'LICENSE must credit Nguyen Thanh Nhan');
  assert.ok(license.includes('VeriStack Studio'), 'LICENSE must credit VeriStack Studio');

  execFileSync(process.execPath, ['--check', path.join(DOCS_DIR, 'app.js')], { stdio: 'pipe' });
  execFileSync(process.execPath, ['--check', path.join(ROOT, 'action/dist/index.mjs')], { stdio: 'pipe' });
});

test('GitHub Pages docs/ HTML pages have balanced tags, subpath-safe links, zero CDNs, and zero XSS sinks', () => {
  const parsedByFile = new Map();

  for (const file of HTML_FILES) {
    const content = fs.readFileSync(path.join(DOCS_DIR, file), 'utf8');
    const parsed = inspectHtmlDocument(content, `docs/${file}`);
    assert.ok(parsed.ids.has('nav-toggle'), `docs/${file}: missing #nav-toggle`);
    assert.ok(parsed.ids.has('primary-nav'), `docs/${file}: missing #primary-nav`);
    parsedByFile.set(file, parsed);

    assert.doesNotMatch(content, /\bon[a-z]+\s*=/i, `docs/${file}: inline event handler forbidden`);
    assert.doesNotMatch(content, /\bstyle\s*=/i, `docs/${file}: inline style attribute forbidden`);
    assert.doesNotMatch(content, /\binnerHTML\b/i, `docs/${file}: innerHTML forbidden`);
    assert.doesNotMatch(content, /<script\b[^>]*src="https?:/i, `docs/${file}: external script CDN forbidden`);
    assert.doesNotMatch(content, /<link\b[^>]*href="https?:/i, `docs/${file}: external stylesheet/font CDN forbidden`);
    assert.match(
      content,
      /<meta\s+http-equiv="Content-Security-Policy"\s+content="default-src 'none'; script-src 'self'; style-src 'self';/i,
      `docs/${file}: missing Strict CSP meta tag`
    );
  }

  const indexIds = parsedByFile.get('index.html').ids;
  for (const hookId of [
    'workbench',
    'sbom-input',
    'sbom-file-input',
    'sbom-byte-count',
    'sbom-format-badge',
    'btn-preset-compliant',
    'btn-preset-kev-incident',
    'btn-preset-legacy-noncompliant',
    'btn-analyze-sbom',
    'btn-clear-sbom',
    'cra-verdict',
    'enisa-clock-panel',
    'cra-score-grid',
    'cra-findings-body',
    'enisa-manufacturer',
    'enisa-csirt',
    'enisa-email',
    'btn-offset-3h',
    'btn-offset-20h',
    'btn-offset-26h',
    'btn-draft-md',
    'btn-draft-json',
    'enisa-draft-output',
    'btn-copy-enisa-draft',
    'btn-download-enisa-md',
    'btn-download-enisa-json',
    'cra-export-feedback'
  ]) {
    assert.ok(indexIds.has(hookId), `docs/index.html: missing workbench hook #${hookId}`);
  }

  const appJs = fs.readFileSync(path.join(DOCS_DIR, 'app.js'), 'utf8');
  for (const sink of [/\binnerHTML\b/i, /\bouterHTML\b/i, /\binsertAdjacentHTML\s*\(/i, /\bdocument\.write\s*\(/i, /\beval\s*\(/, /\bnew\s+Function\s*\(/]) {
    assert.doesNotMatch(appJs, sink, `docs/app.js matched forbidden sink ${sink}`);
  }

  for (const file of ALL_DOCS_FILES) {
    const content = fs.readFileSync(path.join(DOCS_DIR, file), 'utf8');
    for (const cdn of [/fonts\.googleapis\.com/i, /cdn\.jsdelivr\.net/i, /unpkg\.com/i, /cdnjs\.cloudflare\.com/i, /googletagmanager\.com/i]) {
      assert.doesNotMatch(content, cdn, `docs/${file}: external CDN/tracker forbidden (${cdn})`);
    }
  }

  for (const [file, { ids, refs }] of parsedByFile.entries()) {
    for (const { attr, value } of refs) {
      assert.ok(!value.startsWith('http://'), `docs/${file}: insecure http:// link ${value}`);
      assert.ok(!value.startsWith('javascript:'), `docs/${file}: forbidden javascript: link ${value}`);
      assert.ok(!value.startsWith('/'), `docs/${file}: root-absolute link breaks /craguard/ subpath: ${attr}="${value}"`);

      if (value.startsWith('mailto:')) {
        assert.match(value, /^mailto:nguyennhanqng123@gmail\.com(\?.*)?$/, `docs/${file}: unexpected mailto ${value}`);
        continue;
      }
      if (value.startsWith('https://')) {
        const u = new URL(value);
        if (u.hostname === 'buy.polar.sh') {
          assert.ok(
            ALLOWED_POLAR_URLS.has(value),
            `docs/${file}: unauthorized Polar.sh checkout URL ${value}`
          );
        }
        assert.ok(![['example', 'com'].join('.'), ['craguard', 'dev'].join('.')].includes(u.hostname), `docs/${file}: unowned/placeholder host ${u.hostname}`);
        continue;
      }
      if (value.startsWith('#')) {
        assert.ok(ids.has(value.slice(1)), `docs/${file}: broken in-page anchor ${value}`);
        continue;
      }
      assert.ok(value.startsWith('./'), `docs/${file}: local ref must start with ./ (${value})`);
      const [targetRelWithDot] = value.split('#');
      assert.ok(fs.existsSync(path.join(DOCS_DIR, targetRelWithDot.slice(2))), `docs/${file}: missing local target ${value}`);
    }
  }
});

test('Zero local paths, zero placeholders, zero unauthorized Polar links, zero pro-pack leaks, and exact live USD checkouts', () => {
  assert.equal(fs.existsSync(path.join(ROOT, 'pro-pack')), false, 'Commercial pro-pack/ must never leak into public MIT repo');

  const files = walkTrackedTextFiles(ROOT);
  const forbiddenPatterns = [
    { name: 'local workspace slug', re: new RegExp(['Make', 'Moneyv2'].join(''), 'i') },
    { name: 'Windows user path', re: new RegExp(['C:', '\\\\', 'Users'].join(''), 'i') },
    { name: 'Local projects path', re: new RegExp(['d:', '\\\\', 'projects'].join(''), 'i') },
    { name: 'placeholder token', re: new RegExp('\\b' + ['YO', 'UR_'].join('') + '[A-Z0-9_]+') },
    { name: 'unfinished marker', re: new RegExp('\\b(?:' + ['TO', 'DO'].join('') + '|' + ['FIX', 'ME'].join('') + ')\\b') },
    { name: 'placeholder domain', re: new RegExp(['example', '\\.com'].join(''), 'i') },
    { name: 'unowned product domain', re: new RegExp(['craguard', '\\.dev'].join(''), 'i') },
    { name: 'internal review note', re: new RegExp(['Wave 1-', '6|Verifier Audit #', '133'].join(''), 'i') },
  ];

  const polarUrlRe = /https:\/\/buy\.polar\.sh\/[A-Za-z0-9_-]+/g;
  for (const filePath of files) {
    assert.ok(!filePath.toLowerCase().endsWith('.zip'), `ZIP archive must not leak into public MIT repo: ${filePath}`);
    const content = fs.readFileSync(filePath, 'utf8');
    const rel = path.relative(ROOT, filePath);
    for (const { name, re } of forbiddenPatterns) {
      assert.doesNotMatch(content, re, `${rel}: forbidden pattern "${name}" found`);
    }
    for (const m of content.matchAll(polarUrlRe)) {
      assert.ok(
        ALLOWED_POLAR_URLS.has(m[0]),
        `${rel}: unauthorized Polar.sh checkout URL "${m[0]}" found`
      );
    }
  }

  const indexHtml = fs.readFileSync(path.join(DOCS_DIR, 'index.html'), 'utf8');
  const readmeMd = fs.readFileSync(path.join(ROOT, 'README.md'), 'utf8');
  const indexPolarSet = new Set([...indexHtml.matchAll(polarUrlRe)].map((m) => m[0]));
  const readmePolarSet = new Set([...readmeMd.matchAll(polarUrlRe)].map((m) => m[0]));
  assert.deepEqual(indexPolarSet, ALLOWED_POLAR_URLS, 'docs/index.html must contain exact 2/2 live Polar.sh checkout links');
  assert.deepEqual(readmePolarSet, ALLOWED_POLAR_URLS, 'README.md must contain exact 2/2 live Polar.sh checkout links');
  assert.ok(indexHtml.includes(EXPECTED_PRO_ZIP_SHA256), 'docs/index.html missing pinned craguard-pro-v1.0.0.zip SHA-256');
  assert.ok(readmeMd.includes(EXPECTED_PRO_ZIP_SHA256), 'README.md missing pinned craguard-pro-v1.0.0.zip SHA-256');

  for (const required of [
    'https://github.com/NGrey9/craguard',
    'https://github.com/NGrey9/craguard/releases',
    'https://ngrey9.github.io/veristack-studio/#services',
    'https://ngrey9.github.io/veristack-studio/#contact',
    'https://ngrey9.github.io/veristack-studio/',
    'nguyennhanqng123@gmail.com',
    'craguard scan',
    'craguard vex',
    'CycloneDX 1.6',
    'OpenVEX v0.2.0',
    'craguard-pro-v1.0.0.zip',
    '221,198 B',
    POLAR_CRAGUARD_INDIE,
    POLAR_CRAGUARD_TEAM,
  ]) {
    assert.ok(indexHtml.includes(required), `docs/index.html missing required reference: ${required}`);
  }
});

test('docs/app.js v1.1.0 EU CRA Art. 14 SBOM Workbench scores all 3 presets, clocks 24h/72h/14d SLA & builds ENISA drafts', () => {
  const wb = loadBrowserWorkbench();
  assert.equal(wb.WORKBENCH_VERSION, '1.1.0');

  const fixedNow = new Date('2026-12-26T12:00:00.000Z');
  const detectedAt = '2026-12-26T08:00:00.000Z';

  // Preset 1: Compliant CycloneDX 1.6 release SBOM -> 96-100/100, standby clock
  const p1 = wb.analyzeSbomForCra(wb.PRESET_COMPLIANT_SBOM, { detectedAt, now: fixedNow });
  assert.equal(p1.ok, true);
  assert.equal(p1.format, 'CycloneDX');
  assert.ok(p1.score >= 96 && p1.score <= 100, `Expected Preset 1 score 96-100, got ${p1.score}`);
  assert.equal(p1.grade, 'CRA_READY');
  assert.equal(p1.stats.kevCount, 0);
  assert.equal(p1.sla.enisa24hRequired, false);

  // Preset 2: Actively Exploited Critical CVE Incident -> triggers 24h/72h/14d ENISA clocks & drafts
  const p2 = wb.analyzeSbomForCra(wb.PRESET_KEV_INCIDENT_SBOM, { detectedAt, now: fixedNow });
  assert.equal(p2.ok, true);
  assert.equal(p2.grade, 'ENISA_24H_ACTION_REQUIRED');
  assert.ok(p2.stats.kevCount >= 3, `Expected >=3 KEV hits in Preset 2, got ${p2.stats.kevCount}`);
  assert.equal(p2.sla.enisa24hRequired, true);
  assert.equal(p2.sla.earlyWarning24hDeadline, '2026-12-27T08:00:00.000Z');
  assert.equal(p2.sla.vulnerabilityNotification72hDeadline, '2026-12-29T08:00:00.000Z');
  assert.equal(p2.sla.finalReport14dDeadline, '2027-01-09T08:00:00.000Z');
  assert.equal(p2.sla.earlyWarningRemainingSeconds, 20 * 3600);

  const draft = wb.buildEnisaEarlyWarningDraft(p2, {
    manufacturerName: 'EuroPay Gateway AG',
    csirtMemberState: 'DE (BSI)',
    securityContactEmail: 'psirt@europay-demo.invalid',
    generatedAt: fixedNow.toISOString()
  });
  assert.equal(draft.humanSubmissionRequired, true);
  assert.equal(draft.documentType, 'ENISA_CSIRT_ART14_24H_EARLY_WARNING_DRAFT');
  assert.equal(draft.advisory.url, 'https://ngrey9.github.io/veristack-studio/#services');
  assert.ok(draft.activelyExploitedVulnerabilities.some((v) => v.cve === 'CVE-2021-23337'));
  assert.ok(draft.activelyExploitedVulnerabilities.some((v) => v.cve === 'CVE-2024-32650'));

  const md = wb.renderEnisaDraftMarkdown(draft);
  assert.ok(md.includes('HUMAN SUBMISSION REQUIRED'));
  assert.ok(md.includes('CVE-2021-23337'));
  assert.ok(md.includes('2026-12-27T08:00:00.000Z'));
  assert.ok(md.includes('https://ngrey9.github.io/veristack-studio/#services'));

  // Preset 3: Non-Compliant Legacy Build (SPDX 2.3 missing purl, supplier, licenses, hashes + EOL)
  const p3 = wb.analyzeSbomForCra(wb.PRESET_LEGACY_NONCOMPLIANT_SBOM, { detectedAt, now: fixedNow });
  assert.equal(p3.ok, true);
  assert.equal(p3.format, 'SPDX');
  assert.equal(p3.specVersion, 'SPDX-2.3');
  assert.equal(p3.grade, 'NON_COMPLIANT_CE_BLOCKED');
  assert.ok(p3.score < 45, `Expected legacy build score < 45, got ${p3.score}`);
  assert.equal(p3.stats.purlCoveragePct, 0);
  assert.equal(p3.stats.supplierCoveragePct, 0);
  assert.equal(p3.stats.licenseCoveragePct, 0);
  assert.equal(p3.stats.hashCoveragePct, 0);
  assert.ok(p3.stats.eolCount >= 4, `Expected >=4 EOL findings, got ${p3.stats.eolCount}`);

  // Hostile XSS string inside JSON handled as inert text data
  const xssSbom = wb.PRESET_COMPLIANT_SBOM.replace('eu-industrial-gateway', '<img src=x onerror=window.__xss=1>');
  const pXss = wb.analyzeSbomForCra(xssSbom, { detectedAt, now: fixedNow });
  assert.equal(pXss.ok, true);
  assert.equal(pXss.productName, '<img src=x onerror=window.__xss=1>');
});

test('Companion GitHub Action fallback scanner smoke test (KEV exit 2, clean exit 0, path traversal blocked)', async () => {
  const actionUrl = pathToFileURL(path.join(ROOT, 'action/dist/index.mjs')).href;
  const { runAction } = await import(actionUrl);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'craguard-repo-smoke-'));

  try {
    const kevRes = await runAction({
      GITHUB_WORKSPACE: tmpDir,
      'INPUT_TARGET-PATH': path.join(ROOT, 'cli/fixtures/sample-package-lock.json'),
      'INPUT_SBOM-OUT': 'out/sbom.cdx.json',
      'INPUT_VEX-OUT': 'out/vex.openvex.json',
      'INPUT_FAIL-ON-EXPLOITED': 'true',
    });
    assert.equal(kevRes.exitCode, 2);
    assert.equal(kevRes.exploitedCount, 1);
    assert.equal(kevRes.enisa24hRequired, true);
    assert.equal(kevRes.complianceStatus, 'ENISA_24H_ACTION_REQUIRED');

    const vexDoc = JSON.parse(fs.readFileSync(kevRes.vexPath, 'utf8'));
    assert.equal(vexDoc['@context'], 'https://openvex.dev/ns/v0.2.0');
    assert.ok(String(vexDoc['@id']).startsWith('https://ngrey9.github.io/craguard/vex/'));

    const cleanRes = await runAction({
      GITHUB_WORKSPACE: tmpDir,
      'INPUT_TARGET-PATH': path.join(ROOT, 'cli/fixtures/sample-pyproject.toml'),
      'INPUT_SBOM-OUT': 'out/clean-sbom.cdx.json',
      'INPUT_VEX-OUT': 'out/clean-vex.openvex.json',
    });
    assert.equal(cleanRes.exitCode, 0);
    assert.equal(cleanRes.complianceStatus, 'CLEAN');

    await assert.rejects(
      () => runAction({ GITHUB_WORKSPACE: tmpDir, 'INPUT_TARGET-PATH': '../../etc/passwd' }),
      /Path traversal/
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');
const DOCS_DIR = path.join(ROOT, 'docs');

const HTML_FILES = ['index.html', 'privacy.html', 'terms.html', 'refund.html'];
const ALL_DOCS_FILES = [...HTML_FILES, 'styles.css', 'app.js'];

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
  }

  const appJs = fs.readFileSync(path.join(DOCS_DIR, 'app.js'), 'utf8');
  for (const sink of [/\binnerHTML\b/i, /\bouterHTML\b/i, /\binsertAdjacentHTML\s*\(/i, /\beval\s*\(/]) {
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
        assert.ok(u.hostname !== 'buy.polar.sh', `docs/${file}: fabricated Polar checkout URL forbidden`);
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

test('Zero local paths, zero placeholders, zero fake Polar links, and zero internal notes across repository', () => {
  const files = walkTrackedTextFiles(ROOT);
  const forbiddenPatterns = [
    { name: 'local workspace slug', re: new RegExp(['Make', 'Moneyv2'].join(''), 'i') },
    { name: 'Windows user path', re: new RegExp(['C:', '\\\\', 'Users'].join(''), 'i') },
    { name: 'Local projects path', re: new RegExp(['d:', '\\\\', 'projects'].join(''), 'i') },
    { name: 'placeholder token', re: new RegExp('\\b' + ['YO', 'UR_'].join('') + '[A-Z0-9_]+') },
    { name: 'unfinished marker', re: new RegExp('\\b(?:' + ['TO', 'DO'].join('') + '|' + ['FIX', 'ME'].join('') + ')\\b') },
    { name: 'placeholder domain', re: new RegExp(['example', '\\.com'].join(''), 'i') },
    { name: 'unowned product domain', re: new RegExp(['craguard', '\\.dev'].join(''), 'i') },
    { name: 'fabricated Polar checkout link', re: new RegExp(['buy\\.polar\\.sh/', 'polar_cl_'].join(''), 'i') },
    { name: 'internal review note', re: new RegExp(['Wave 1-', '6|Verifier Audit #', '133'].join(''), 'i') },
  ];

  for (const filePath of files) {
    const content = fs.readFileSync(filePath, 'utf8');
    const rel = path.relative(ROOT, filePath);
    for (const { name, re } of forbiddenPatterns) {
      assert.doesNotMatch(content, re, `${rel}: forbidden pattern "${name}" found`);
    }
  }

  const indexHtml = fs.readFileSync(path.join(DOCS_DIR, 'index.html'), 'utf8');
  for (const required of [
    'https://github.com/NGrey9/craguard',
    'https://github.com/NGrey9/craguard/releases',
    'https://ngrey9.github.io/veristack-studio/#contact',
    'https://ngrey9.github.io/veristack-studio/',
    'nguyennhanqng123@gmail.com',
    'craguard scan',
    'craguard vex',
    'CycloneDX 1.6',
    'OpenVEX v0.2.0',
  ]) {
    assert.ok(indexHtml.includes(required), `docs/index.html missing required reference: ${required}`);
  }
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

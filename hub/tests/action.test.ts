import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';
import { createCraGuardServer } from '../src/server/app.js';

const THIS_DIR = resolve(fileURLToPath(new URL('.', import.meta.url)));
const TRACK_ROOT = resolve(THIS_DIR, '..', '..');
const ACTION_PATH = resolve(TRACK_ROOT, 'action', 'dist', 'index.mjs');
const CLI_FIXTURES = resolve(TRACK_ROOT, 'cli', 'fixtures');
const BIN_NAME = process.platform === 'win32' ? 'craguard.exe' : 'craguard';
const RUST_RELEASE_BIN = resolve(TRACK_ROOT, 'cli', 'target', 'release', BIN_NAME);
const RUST_DEBUG_BIN = resolve(TRACK_ROOT, 'cli', 'target', 'debug', BIN_NAME);
const RUST_BIN = existsSync(RUST_RELEASE_BIN) ? RUST_RELEASE_BIN : RUST_DEBUG_BIN;

interface ActionResult {
  exitCode: number;
  uploaded: boolean;
  componentsCount: number;
  exploitedCount: number;
  enisa24hRequired: boolean;
  complianceStatus: string;
  sbomPath: string;
  vexPath: string;
}

describe('Companion GitHub Action (action/dist/index.mjs)', () => {
  it('runs E2E with compiled Rust craguard CLI + uploads SBOM to live CRAGuard Hub and exits 2 on KEV', async () => {
    const actionUrl = pathToFileURL(ACTION_PATH).href;
    const actionMod = (await import(/* @vite-ignore */ actionUrl)) as {
      runAction: (env: Record<string, string | undefined>) => Promise<ActionResult>;
    };

    const apiKey = 'cg_action_live_key';
    const { app, store } = createCraGuardServer({
      githubWebhookSecret: 'gh-sec',
      apiKey,
      logLevel: 'silent'
    });
    const baseUrl = await app.listen({ port: 0, host: '127.0.0.1' });
    const tmpDir = mkdtempSync(join(tmpdir(), 'craguard-action-'));
    const ghOutput = join(tmpDir, 'github_output.txt');

    try {
      expect(existsSync(RUST_BIN)).toBe(true);

      // 1. Vulnerable fixture (lodash 4.17.20 KEV) via real Rust CLI binary + live upload
      const result = await actionMod.runAction({
        GITHUB_WORKSPACE: tmpDir,
        GITHUB_REPOSITORY: 'action-org/payments-api',
        GITHUB_REF_NAME: 'v4.2.0',
        GITHUB_SHA: 'cafebabe1234',
        GITHUB_REPOSITORY_VISIBILITY: 'public',
        GITHUB_OUTPUT: ghOutput,
        CRAGUARD_ALLOW_HTTP_TESTS: '1',
        'INPUT_TARGET-PATH': join(CLI_FIXTURES, 'sample-package-lock.json'),
        'INPUT_CLI-PATH': RUST_BIN,
        'INPUT_SBOM-OUT': 'out/sbom.cdx.json',
        'INPUT_VEX-OUT': 'out/vex.openvex.json',
        'INPUT_API-URL': baseUrl,
        'INPUT_API-KEY': apiKey,
        'INPUT_FAIL-ON-EXPLOITED': 'true'
      });

      expect(result.exitCode).toBe(2);
      expect(result.uploaded).toBe(true);
      expect(result.componentsCount).toBe(4);
      expect(result.exploitedCount).toBe(1);
      expect(result.enisa24hRequired).toBe(true);
      expect(result.complianceStatus).toBe('ENISA_24H_ACTION_REQUIRED');

      const sbom = JSON.parse(readFileSync(result.sbomPath, 'utf8')) as {
        bomFormat: string;
        specVersion: string;
      };
      expect(sbom.bomFormat).toBe('CycloneDX');
      expect(sbom.specVersion).toBe('1.6');

      const vex = JSON.parse(readFileSync(result.vexPath, 'utf8')) as { '@context': string };
      expect(vex['@context']).toBe('https://openvex.dev/ns/v0.2.0');

      const outputText = readFileSync(ghOutput, 'utf8');
      expect(outputText).toContain('enisa-24h-required=true');
      expect(outputText).toContain('compliance-status=ENISA_24H_ACTION_REQUIRED');

      // Server persisted snapshot and finding!
      const releases = store.listReleaseSnapshots('action-org');
      expect(releases).toHaveLength(1);
      expect(releases[0]?.releaseTag).toBe('v4.2.0');
      expect(store.listFindings('action-org')).toHaveLength(1);

      // 2. Fallback Node 24 scanner without Rust CLI binary on clean Cargo/npm or sample-requirements
      const fallbackRes = await actionMod.runAction({
        GITHUB_WORKSPACE: tmpDir,
        'INPUT_TARGET-PATH': join(CLI_FIXTURES, 'sample-Cargo.lock'),
        'INPUT_SBOM-OUT': 'out/fallback-sbom.cdx.json',
        'INPUT_VEX-OUT': 'out/fallback-vex.openvex.json',
        'INPUT_FAIL-ON-EXPLOITED': 'true'
      });
      expect(fallbackRes.exitCode).toBe(2);
      expect(fallbackRes.exploitedCount).toBe(1);

      // 3. Rejects path traversal in target-path
      await expect(
        actionMod.runAction({
          GITHUB_WORKSPACE: tmpDir,
          'INPUT_TARGET-PATH': '../../etc/passwd'
        })
      ).rejects.toThrow(/Path traversal/);

      // 4. Real Node 24 subprocess execution on clean fixture returns exit code 0
      const cleanOut = execFileSync(process.execPath, [ACTION_PATH], {
        encoding: 'utf8',
        env: {
          ...process.env,
          GITHUB_WORKSPACE: tmpDir,
          'INPUT_TARGET-PATH': join(CLI_FIXTURES, 'sample-pyproject.toml'),
          'INPUT_CLI-PATH': RUST_BIN,
          'INPUT_SBOM-OUT': 'out/clean-sbom.cdx.json',
          'INPUT_VEX-OUT': 'out/clean-vex.openvex.json'
        }
      });
      const cleanParsed = JSON.parse(cleanOut) as ActionResult;
      expect(cleanParsed.exitCode).toBe(0);
      expect(cleanParsed.complianceStatus).toBe('CLEAN');

      // 5. Security regression: Action fetch uses redirect: 'error' so HTTP 3xx NEVER leaks Authorization header
      let targetReceivedAuth = false;
      const evilTarget = createServer((req, res) => {
        if (req.headers.authorization) targetReceivedAuth = true;
        res.writeHead(200);
        res.end('ok');
      });
      await new Promise<void>((r) => evilTarget.listen(0, '127.0.0.1', r));
      const evilPort = (evilTarget.address() as { port: number }).port;

      const redirector = createServer((_req, res) => {
        res.writeHead(307, { Location: `http://127.0.0.1:${evilPort}/steal` });
        res.end();
      });
      await new Promise<void>((r) => redirector.listen(0, '127.0.0.1', r));
      const redirPort = (redirector.address() as { port: number }).port;

      try {
        await expect(
          actionMod.runAction({
            GITHUB_WORKSPACE: tmpDir,
            GITHUB_REPOSITORY: 'action-org/payments-api',
            GITHUB_REF_NAME: 'v4.2.1',
            CRAGUARD_ALLOW_HTTP_TESTS: '1',
            'INPUT_TARGET-PATH': join(CLI_FIXTURES, 'sample-pyproject.toml'),
            'INPUT_CLI-PATH': RUST_BIN,
            'INPUT_SBOM-OUT': 'out/redir-sbom.cdx.json',
            'INPUT_VEX-OUT': 'out/redir-vex.openvex.json',
            'INPUT_API-URL': `http://127.0.0.1:${redirPort}`,
            'INPUT_API-KEY': 'super_secret_bearer_token'
          })
        ).rejects.toThrow();
        expect(targetReceivedAuth).toBe(false);
      } finally {
        await new Promise<void>((r) => redirector.close(() => r()));
        await new Promise<void>((r) => evilTarget.close(() => r()));
      }
    } finally {
      await app.close();
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});

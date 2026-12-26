# Changelog

All notable changes to **CRAGuard** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-26

### Added
- **Zero-Dependency Rust CLI (`cli/`):**
  - Pure-Rust (`edition = "2024"`, 0 external crates) parsers for `package-lock.json` (v1/v2/v3), `Cargo.lock`, `requirements.txt`, and `pyproject.toml`.
  - Spec-compliant **CycloneDX 1.6** JSON SBOM generation with canonical PURLs, SHA-256/SHA-512 hashes, and deterministic `urn:uuid` serial numbers.
  - **OpenVEX v0.2.0** document generator supporting all four canonical statuses (`affected`, `not_affected`, `fixed`, `under_investigation`) and five `not_affected` justifications.
  - Offline OSV / CISA-KEV advisory matching and **EU CRA Article 14** SLA clock calculation (`24h` Early Warning, `72h` Vulnerability Notification, `14d` Final Report) with deterministic CI exit codes (`0` clean, `2` actively exploited KEV, `1` operational/traversal error).
  - Strict `--root` canonical path containment and 32 MiB bounded UTF-8 file reading.
- **Continuous Post-Release Hub Server (`hub/`):**
  - Fastify 5 + TypeScript + built-in `node:sqlite` (WAL mode, `BEGIN IMMEDIATE` transactions) storing historical release CycloneDX 1.6 SBOM snapshots and OpenVEX v0.2.0 documents.
  - Continuous post-release re-scanning (`POST /api/monitor/scan`) for newly disclosed OSV / CISA-KEV advisories.
  - ENISA CSIRT Early Warning draft exporter (JSON & Markdown) with mandatory human-submission legal disclaimer.
  - Tamper-evident SHA-256 audit log chain (`GET /api/audit/verify`) and CWE-1236 formula-safe CSV export (`GET /api/export/csv`).
  - Hardened security controls: auth-locked `401` dashboard, strict CSP (`default-src 'none'`), zero `innerHTML`, GitHub `X-Hub-Signature-256` verification, Polar.sh Standard Webhooks (`whsec_<base64>`, ≤300s replay window), privileged policy field whitelist (`403`), cross-org isolation, and IPv4/IPv6/NAT64/DNS/3xx SSRF protection.
- **Companion GitHub Action (`action/`):**
  - Zero-dependency Node.js 24 GitHub Action wrapping the Rust `craguard` binary with built-in fallback lockfile scanning, HTTPS-only Hub upload with `redirect: 'error'`, and path-traversal protection.
- **Governance, CI & Documentation (`docs/`, `.github/workflows/ci.yml`):**
  - MIT license, `SECURITY.md`, `CONTRIBUTING.md`, cross-platform Linux/Windows CI workflow, zero-CDN GitHub Pages documentation site (`https://ngrey9.github.io/craguard/`), and zero-dependency `node --test` repository verification suite.

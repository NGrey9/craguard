# CRAGuard

**Zero-Dependency Rust CLI, Companion GitHub Action & Continuous Post-Release Monitoring Hub for EU Cyber Resilience Act (CRA) Article 14 Compliance.**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](./LICENSE)
[![Rust Zero-Dep CLI](https://img.shields.io/badge/Rust%20CLI-0%20External%20Crates-f59e0b.svg)](./cli/Cargo.toml)
[![CycloneDX 1.6](https://img.shields.io/badge/SBOM-CycloneDX%201.6-38bdf8.svg)](./cli/src/cyclonedx.rs)
[![OpenVEX v0.2.0](https://img.shields.io/badge/VEX-OpenVEX%20v0.2.0-14b8a6.svg)](./cli/src/openvex.rs)
[![Node.js >= 24](https://img.shields.io/badge/Hub%20%26%20Action-Node.js%20%3E%3D24-38bdf8.svg)](./hub/package.json)

**[Live SBOM & ENISA 24h Studio (v1.1.1)](https://ngrey9.github.io/craguard/)** · **[Buy Indie Pro ($49 USD)](https://buy.polar.sh/polar_cl_rkZydixJXerDisAccHGmJJnWnSppFGsuSI5vt4eA1JU)** · **[Buy Team CI ($149 USD)](https://buy.polar.sh/polar_cl_EspE4Y0w5jDkROFKunZtbQCoq6T9cqrluxIjs0kPsHI)** · **[GitHub Repository](https://github.com/NGrey9/craguard)** · **[Security Policy](./SECURITY.md)** · **[EU CRA Readiness Audit Sprint](https://ngrey9.github.io/veristack-studio/#services)**

> **Live v1.1.1 Zero-Install Browser Studio (Strict CSP · 0 Bytes Uploaded):**
> **[https://ngrey9.github.io/craguard/#workbench](https://ngrey9.github.io/craguard/#workbench)**
> Paste any **CycloneDX 1.5/1.6** or **SPDX 2.3 JSON** SBOM (or test 3 built-in enterprise scenarios) to compute a `0–100` EU CRA Readiness Score, run a live **24h / 72h / 14d ENISA Article 14 SLA countdown**, and export safe **ENISA Early-Warning Drafts (Markdown & JSON)** completely offline.
>
> **Commercial Pro Pack (Live USD Checkout via Polar.sh Merchant of Record):**
> **[Indie Pro (`$49` one-time)](https://buy.polar.sh/polar_cl_rkZydixJXerDisAccHGmJJnWnSppFGsuSI5vt4eA1JU)** · **[Team CI (`$149` one-time)](https://buy.polar.sh/polar_cl_EspE4Y0w5jDkROFKunZtbQCoq6T9cqrluxIjs0kPsHI)** — Instant **License Key** + **`craguard-pro-v1.0.0.zip`** (`221,198 B`, SHA-256 `30b77eb4ecc89bbf88a44d864f6fa940015df8085c5ed24fdbedf2c1aa83b9a8`) & **`.sha256`** delivery (kept strictly separate from this public MIT repository).

> **Important Legal Notice:** CRAGuard (`craguard` CLI, Companion GitHub Action, and `CRAGuard Hub`) is an automated technical evidence and compliance preparation toolkit only. It **does not** submit regulatory notifications to ENISA or national CSIRTs and **does not** constitute legal advice. A designated human officer within your organization remains solely responsible for reviewing accuracy and filing official notifications through the ENISA Single Reporting Platform (SRP) or designated CSIRT portal within statutory EU CRA deadlines.

---

## Why CRAGuard?

Article 14 of the **EU Cyber Resilience Act (Regulation (EU) 2024/2847 — CRA)** took effect on **11 September 2026**, requiring manufacturers of products with digital elements placed on the EU market to act on actively exploited vulnerabilities within strict statutory windows:

| CRA Article 14 Stage | Statutory Deadline | Trigger & Operational Purpose |
| :--- | :--- | :--- |
| **Stage 1 — Early Warning** | **24 hours** | Notify coordinator CSIRT / ENISA upon becoming aware of an actively exploited vulnerability |
| **Stage 2 — Vulnerability Notification** | **72 hours** | Provide initial severity assessment, exploitation indicators, and corrective or mitigating measures |
| **Stage 3 — Final Report** | **14 days** | Submit root-cause analysis and mitigation status after a corrective/mitigating measure is available |

Standard CI security scanners run once during build or pull-request checks and go blind the moment a release ships. **CRAGuard** solves both pre-release evidence generation and post-release continuous monitoring:

1. **Zero-Dependency Rust CLI (`cli/`):** Pure Rust (`edition = "2024"`, **0 external crates** in `Cargo.toml`) so your SBOM/VEX compliance tool never enlarges your own supply-chain attack surface. Parses `package-lock.json` (v1/v2/v3), `Cargo.lock`, `requirements.txt`, and `pyproject.toml`, emitting deterministic **CycloneDX 1.6 JSON SBOMs**, **OpenVEX v0.2.0** documents, and exact **24h / 72h / 14d CRA SLA clocks**.
2. **Continuous Post-Release Hub (`hub/`):** Node.js 24 + TypeScript + Fastify 5 + built-in `node:sqlite` (WAL mode with `BEGIN IMMEDIATE` transactions) stores immutable CycloneDX 1.6 SBOM snapshots per GitHub release tag and re-scans historical releases whenever new OSV or CISA KEV advisories emerge months later.
3. **Zero-Dependency Companion GitHub Action (`action/`):** Runs the compiled `craguard` binary (with a built-in zero-dependency Node.js 24 fallback scanner), exports SBOM/OpenVEX outputs, enforces exit code `2` on actively exploited KEV findings, and optionally uploads release snapshots to a self-hosted or managed CRAGuard Hub.

---

## Repository Architecture

```text
craguard/
├── cli/                           # Zero-dependency Rust CLI (`craguard`, 0 external crates)
│   ├── Cargo.toml                 # Edition 2024, opt-level=3 + LTO release profile
│   ├── src/
│   │   ├── main.rs                # Subcommands: sbom, vex, scan, match-advisories
│   │   ├── lib.rs                 # Unified lockfile / CycloneDX SBOM loader
│   │   ├── lockfile.rs            # Bounded parsers (package-lock.json, Cargo.lock, requirements.txt, pyproject.toml) + path traversal guard
│   │   ├── purl.rs                # Package URL (PURL) canonicalizer (npm, cargo, pypi)
│   │   ├── cyclonedx.rs           # Spec-compliant CycloneDX 1.6 JSON generator
│   │   ├── openvex.rs             # OpenVEX v0.2.0 generator (all 4 statuses + 5 justifications)
│   │   ├── advisories.rs          # Offline OSV / CISA-KEV matcher & 24h/72h/14d CRA SLA clock
│   │   ├── json.rs                # Zero-dependency RFC 8259 JSON parser & pretty serializer
│   │   ├── sha256.rs              # Pure-Rust FIPS 180-4 SHA-256 & deterministic urn:uuid v4
│   │   └── time.rs                # Pure-Rust UTC ISO-8601 civil date parser & formatter
│   ├── fixtures/                  # Reproducible npm, Cargo, PyPI & custom advisory fixtures
│   └── tests/integration_tests.rs # End-to-end CLI exit-code, SBOM/VEX & sandbox tests
├── hub/                           # Continuous Post-Release Monitoring Server (Node.js 24, Fastify 5, node:sqlite WAL)
│   ├── src/
│   │   ├── core/                  # types, sla (24h/72h/14d + ENISA JSON/MD drafts), scanner, store (WAL + SHA-256 chain), csv (CWE-1236)
│   │   ├── github/                # HMAC-SHA256 verification, strict slug validation, SSRF-guarded alert webhooks
│   │   ├── security/              # API auth, policy field whitelist, Polar.sh Standard Webhooks, strict CSP HTML, SSRF IP/DNS guard
│   │   └── server/                # Fastify server + /webhooks/*, /api/*, and auth-locked / dashboard
│   ├── tests/                     # Vitest suite (SLA/ENISA, scanner/OpenVEX, SQLite store, webhooks, security regressions, Action E2E)
│   ├── github-app-manifest.json   # Least-privilege GitHub App manifest template
│   └── .env.example               # Environment template (zero hardcoded secrets)
├── action/                        # Companion GitHub Action (Node.js 24, 0 npm dependencies)
│   ├── action.yml
│   └── dist/index.mjs
├── docs/                          # GitHub Pages landing & documentation site (https://ngrey9.github.io/craguard/)
├── tests/                         # Zero-dependency `node --test` repository, HTML/security & Action smoke tests
├── SECURITY.md                    # Vulnerability disclosure policy & SLA
├── CONTRIBUTING.md                # Contributor workflow & verification checklist
├── CHANGELOG.md                   # Release history (v1.0.0)
└── LICENSE                        # MIT License
```

---

## Quick Start

### 1. Rust Zero-Dependency CLI (`cli/`)

Requires **Rust `>= 1.88`** (verified on Rust `1.99.1`). Zero crates are downloaded from crates.io.

```bash
cd cli

# Run clippy with zero-warning gate and execute unit + integration tests
cargo clippy --all-targets -- -D warnings
cargo test

# Build optimized single binary (LTO, stripped symbols)
cargo build --release
```

#### Common CLI Commands

```bash
# 1. Generate a CycloneDX 1.6 JSON SBOM from any supported lockfile or polyglot directory
./target/release/craguard sbom ./fixtures/sample-Cargo.lock \
  --name eu-iot-firmware --version 1.2.0 --out sbom.cdx.json

# 2. Scan lockfiles or an existing CycloneDX SBOM for actively exploited vulnerabilities,
#    compute CRA Article 14 24h / 72h / 14d SLA deadlines, and emit SBOM + OpenVEX v0.2.0
./target/release/craguard scan ./fixtures/sample-package-lock.json \
  --name eu-fintech-api --version 2.4.0 \
  --detected-at 2026-12-26T00:00:00Z \
  --now 2026-12-26T04:00:00Z \
  --sbom-out sbom.cdx.json \
  --vex-out vex.openvex.json

# 3. Match a previously generated CycloneDX SBOM against a custom OSV/CISA-KEV catalog
./target/release/craguard match-advisories ./sbom.cdx.json \
  --advisories ./fixtures/sample-advisories.json \
  --only-custom-advisories

# 4. Emit a manual OpenVEX v0.2.0 statement with canonical justification
./target/release/craguard vex ./fixtures/sample-requirements.txt \
  --vuln CVE-2024-34064 \
  --status not_affected \
  --justification vulnerable_code_not_in_execute_path \
  --author "Product Security Team" \
  --out triage.openvex.json
```

**Deterministic CI Exit Codes:**

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Clean — no actively exploited vulnerability requiring a 24h ENISA Early Warning |
| `2` | Action Required — one or more actively exploited (KEV) vulnerabilities detected; EU CRA Article 14 24h clock active |
| `1` | Operational error — invalid CLI arguments, corrupt lockfile/JSON, I/O error, or blocked path traversal (`..` / outside `--root`) |

---

### 2. Continuous Post-Release Hub Server (`hub/`)

Requires **Node.js `>= 24.0.0`** (uses built-in `node:sqlite` in WAL mode; only 1 runtime npm dependency: `fastify`).

```bash
cd hub
npm ci
npm run typecheck
npm run build
npm test
```

Configure environment variables from `hub/.env.example` (`PORT`, `HOST`, `DATABASE_PATH`, `GITHUB_WEBHOOK_SECRET`, `CRAGUARD_API_KEY`, `POLAR_WEBHOOK_SECRET`) and start:

```bash
npm start
```

#### Core Hub Endpoints

| Endpoint | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /healthz` | Public | Liveness check (zero database writes) |
| `GET /?org=<org>` | Admin API Key (when configured) | CRA Article 14 dashboard (`401` auth-locked shell if unauthenticated; read-only, strict CSP) |
| `POST /webhooks/github` | `X-Hub-Signature-256` (`timingSafeEqual`) | Handles `release`, `push`, `installation`, `ping` with delivery deduplication |
| `POST /webhooks/polar` | Polar Standard Webhooks (`whsec_<base64>`, ≤300s) | Syncs `Free` / `Pro` / `Scale` entitlements across 6 `subscription.*` events |
| `POST /api/releases/ingest` | Admin API Key | Ingests CycloneDX 1.6 SBOM snapshots (blocks cross-org spoofing with `403`) |
| `POST /api/advisories` | Admin API Key | Upserts newly disclosed OSV / CISA KEV advisories |
| `POST /api/monitor/scan?org=<org>` | Admin API Key | Re-scans all historical release snapshots and dispatches SSRF-guarded alerts |
| `POST /api/findings/:id/vex?org=<org>` | Admin API Key | Records OpenVEX triage (`affected`, `not_affected`, `fixed`, `under_investigation`) |
| `GET /api/enisa/draft/:findingId?org=<org>&format=json\|markdown` | Admin API Key | Exports ENISA CSIRT Early Warning draft with mandatory legal disclaimer |
| `GET /api/export/csv?org=<org>` | Admin API Key | Exports CWE-1236 formula-safe CSV compliance register |
| `GET /api/audit/verify` | Admin API Key | Cryptographically verifies the SHA-256 hash chain in `audit_logs` |

---

### 3. Companion GitHub Action (`action/`)

```yaml
- name: EU CRA Article 14 SBOM & OpenVEX Gate
  uses: NGrey9/craguard/action@v1.0.0
  with:
    target-path: '.'
    sbom-out: 'craguard-sbom.cdx.json'
    vex-out: 'craguard-vex.openvex.json'
    fail-on-exploited: 'true'
```

To also upload release snapshots to a self-hosted CRAGuard Hub, configure `api-url` (HTTPS enforced; HTTP `3xx` redirects blocked to prevent `Authorization` header leakage) and `api-key` via GitHub Actions secrets.

---

### 4. Repository Governance & Verification Suite (`tests/`)

```bash
# Run zero-dependency governance, static docs, link hygiene & Action smoke tests
node --test tests/verify-repo.test.mjs
```

---

## Security Architecture

CRAGuard is engineered with defense-in-depth controls verified by dedicated automated security regressions:

- **Zero External Crate Footprint (`cli/`):** JSON parsing, SHA-256, deterministic UUID generation, UTC date math, PURL encoding, CycloneDX 1.6, and OpenVEX v0.2.0 are implemented purely on the Rust standard library.
- **Filesystem Containment (`--root`):** Both the Rust CLI and Companion Action reject `..` path traversal, NUL/control characters, symlinks or nonexistent parent paths escaping `--root`, and enforce a 32 MiB bounded read cap.
- **Fail-Closed Hub Dashboard & Zero DB Pollution:** When `CRAGUARD_API_KEY` is configured, unauthenticated requests to `GET /` receive HTTP `401` with an auth-locked shell leaking zero organization data; all `GET` endpoints are strictly read-only and never auto-insert rows into `org_policies`.
- **Zero XSS & Strict CSP:** External `/assets/dashboard.{css,js}`, HTML entity escaping, zero `innerHTML`, zero inline `onclick`, and `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; ...; frame-ancestors 'none'`.
- **Policy Whitelist & Tenant Isolation:** `PUT /api/org/policy` returns `403 Forbidden` on privileged billing/entitlement keys (`plan`, `tier`, `maxPrivateRepos`, `isEnterprise`, `role`, etc.); `POST /api/releases/ingest` blocks cross-org spoofing; release/finding routes enforce per-org isolation and strict `/^\d+$/` ID parsing.
- **SSRF Hardening:** Outbound alert webhooks enforce HTTPS, strip embedded credentials, block private/loopback/metadata IPv4 (including hex/octal/uint32 encodings), block IPv6 loopback/ULA/link-local/IPv4-mapped (`::ffff:127.0.0.1`)/NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`)/Teredo/6to4, resolve and validate DNS A/AAAA records, and disable HTTP `3xx` redirects.
- **CSV Formula Neutralization & Tamper-Evident Audit Trail:** Neutralizes `= + - @ \t \r \n` spreadsheet formula prefixes (CWE-1236), sanitizes `Content-Disposition` headers (RFC 6266), and links every Hub state mutation via a verifiable SHA-256 hash chain (`audit_logs`).

---

## Transparency: AI-Assisted Development & Verification

In alignment with OpenSSF and EU enterprise software assurance expectations, we disclose how CRAGuard is engineered and verified:

- **Human Accountability:** CRAGuard is designed, maintained, and released by **Nguyen Thanh Nhan (`NGrey9`, VeriStack Studio)**.
- **AI-Assisted Engineering:** AI coding assistants were used to accelerate boilerplate, test-case expansion, and documentation drafting.
- **Independent Automated Verification:** Every specification invariant (CycloneDX 1.6, OpenVEX v0.2.0, CRA Article 14 SLA clocks, FIPS 180-4 SHA-256 vectors, HMAC/Standard Webhooks signatures, SSRF blocking, CWE-1236 CSV neutralization, and sandbox path containment) is verified by deterministic offline automated test suites (`cargo clippy --all-targets -- -D warnings`, `cargo test`, `vitest run`, and `node --test`) running in CI across Linux and Windows.

---

## MIT Open Core vs. Commercial Pro Pack (Polar.sh USD) & EU CRA Readiness Audits

The entire `craguard` Rust CLI, Companion GitHub Action, Browser Studio, and self-hostable Hub codebase in this repository are licensed under the **MIT License**.

### Live Commercial Pro Pack (USD Checkout via Polar.sh Merchant of Record)

- **CRAGuard Indie Pro (`$49 USD` one-time via Polar.sh MoR):** [Buy Indie Pro — $49 USD on Polar.sh](https://buy.polar.sh/polar_cl_rkZydixJXerDisAccHGmJJnWnSppFGsuSI5vt4eA1JU) — Instant **License Key** + deterministic **`craguard-pro-v1.0.0.zip`** (`221,198 B`) & **`.sha256`** download (EU CRA Art. 14 24h CTO/CISO operational playbook, Annex I/VII checklists, ENISA SRP Stage 1/2/3 JSON & Markdown templates, OpenVEX v0.2.0 triage policy, and standalone `triage-cve-sla.mjs` CLI).
- **CRAGuard Team CI (`$149 USD` one-time, unlimited org seats, via Polar.sh MoR):** [Buy Team CI — $149 USD on Polar.sh](https://buy.polar.sh/polar_cl_EspE4Y0w5jDkROFKunZtbQCoq6T9cqrluxIjs0kPsHI) — Instant organization **License Key** + **`craguard-pro-v1.0.0.zip`** (`221,198 B`) & **`.sha256`**, reusable pinned-SHA org-wide GitHub Actions SARIF 2.1.0 SBOM gate (`craguard-org-sbom-gate.yml`), B2B upstream supplier CRA SBOM & 12h KEV notification contract addendum, full playbook/templates, and global VAT/GST tax invoice.
- **Commercial Archive Integrity & Zero-Leak Separation (`craguard-pro-v1.0.0.zip`):** Paid Pro Pack templates and playbooks are delivered exclusively via Polar.sh File Download Benefit (never bundled inside this public MIT repository). Verify your downloaded archive offline against SHA-256 `30b77eb4ecc89bbf88a44d864f6fa940015df8085c5ed24fdbedf2c1aa83b9a8` (`221,198 B`). Covered by our [14-Day Refund Policy](./docs/refund.html).

| Capability | MIT Open Core (`NGrey9/craguard`) | Commercial Pro Pack (`$49` / `$149` Polar.sh) & Enterprise CRA Readiness (`VeriStack Studio`) |
| :--- | :--- | :--- |
| Zero-dependency Rust CLI (`sbom`, `vex`, `scan`) | Included (MIT) | Included + standalone `triage-cve-sla.mjs` SLA & SARIF triage CLI |
| CycloneDX 1.6 SBOM + OpenVEX v0.2.0 + 24h/72h/14d SLA | Included (MIT) | Included + pinned-SHA org-wide GitHub Actions SARIF gate (`craguard-org-sbom-gate.yml`) & OpenVEX policy |
| Self-hosted Fastify + SQLite Hub (`hub/`) & Action (`action/`) | Included (MIT) | Included + B2B supplier CRA addendum, CTO/CISO 24h playbook & ENISA SRP Stage 1/2/3 templates |
| EU CRA Article 14 Readiness Audit & CSIRT Playbook | Community docs | One-time Pro Pack (`$49`/`$149` USD via Polar.sh) or fixed-price B2B Readiness Audit Sprint (`$2k–$18k`) |
| Support & SLA | GitHub Issues (best effort) | 14-day Polar.sh refund guarantee · Direct engineering SLA via VeriStack Studio |

Interested in a fixed-price **EU CRA Readiness Audit Sprint** or custom multi-repo rollout? Contact VeriStack Studio directly:

- **EU CRA Readiness Audit Sprint (VeriStack Studio):** [https://ngrey9.github.io/veristack-studio/#services](https://ngrey9.github.io/veristack-studio/#services)
- **Contact & Scope Form:** [https://ngrey9.github.io/veristack-studio/#contact](https://ngrey9.github.io/veristack-studio/#contact)
- **Direct Email:** [nguyennhanqng123@gmail.com](mailto:nguyennhanqng123@gmail.com)

---

## Maintainer & Links

- **Maintainer:** Nguyen Thanh Nhan (`NGrey9`) — [VeriStack Studio](https://ngrey9.github.io/veristack-studio/)
- **Documentation Site:** [https://ngrey9.github.io/craguard/](https://ngrey9.github.io/craguard/)
- **Source Repository:** [https://github.com/NGrey9/craguard](https://github.com/NGrey9/craguard)
- **Security Policy:** [SECURITY.md](./SECURITY.md)
- **Contributing Guide:** [CONTRIBUTING.md](./CONTRIBUTING.md)
- **Changelog:** [CHANGELOG.md](./CHANGELOG.md)
- **License:** [MIT](./LICENSE) — Copyright © 2026 Nguyen Thanh Nhan / VeriStack Studio

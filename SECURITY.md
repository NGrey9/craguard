# Security Policy

## Supported Versions

Security fixes are actively maintained for the latest `1.x` release line:

| Version | Supported |
| :--- | :---: |
| `1.0.x` | Yes |
| `< 1.0.0` | No |

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities publicly in GitHub Issues, Discussions, or Pull Requests before coordinated triage is complete.

Report vulnerabilities privately using either channel:

1. **GitHub Private Vulnerability Reporting (Preferred):**
   [https://github.com/NGrey9/craguard/security/advisories/new](https://github.com/NGrey9/craguard/security/advisories/new)
2. **Direct Maintainer Security Email:**
   `nguyennhanqng123@gmail.com` (subject prefix: `[CRAGuard Security]`)

Please include:
- Affected component (`cli/`, `hub/`, `action/`, or `docs/`) and version/commit SHA.
- Concrete reproduction steps, minimal proof-of-concept payload or lockfile fixture, and observed vs. expected behavior.
- Potential security impact (e.g., path traversal escape, SSRF bypass, signature bypass, cross-org isolation breach, XSS/CSP bypass, or parser panic/DoS).

## Response & Remediation SLA

We follow coordinated vulnerability disclosure practices aligned with OpenSSF recommendations and EU Cyber Resilience Act (CRA) Article 14 timelines:

- **Initial Acknowledgement:** Within **48 hours** of report receipt.
- **Triage & Severity Classification:** Within **5 business days**, including confirmation of reproducibility and target remediation milestone.
- **Actively Exploited Vulnerabilities:** Prioritized for immediate emergency patch coordination (**24–72 hour** advisory and mitigation guidance).
- **Standard Coordinated Disclosure Window:** **90 calendar days** from initial report, or earlier upon mutual agreement once a verified patch and regression test are released.
- **Credit:** Reporters are credited in release notes and GitHub Security Advisories unless anonymity is requested.

## Security Design & Operational Boundaries

CRAGuard enforces the following tested invariants:

- **Rust CLI (`cli/`):** Zero third-party crates; strict `--root` canonical path containment for input and output paths; 32 MiB bounded UTF-8 file reads; deterministic non-panicking parsers.
- **Hub Server (`hub/`):** Constant-time (`timingSafeEqual`) GitHub `X-Hub-Signature-256` and Polar.sh Standard Webhooks (`whsec_<base64>`, ≤300s replay guard) verification; fail-closed `401` auth-locked dashboard when `CRAGUARD_API_KEY` is configured; zero `innerHTML` / strict CSP; privileged-field `403` rejection on policy updates; tenant isolation; CWE-1236 CSV formula neutralization; tamper-evident SHA-256 audit hash chain.
- **Outbound Webhooks & DNS Rebinding:** Outbound alerts enforce HTTPS, validate resolved IPv4/IPv6/NAT64 addresses against private/loopback/metadata ranges, and disable HTTP `3xx` redirects. For high-assurance self-hosted deployments, operators should additionally restrict outbound egress at the network firewall or proxy layer to mitigate time-of-check/time-of-use (TOCTOU) DNS rebinding between resolution and socket connect.
- **Regulatory Scope:** CRAGuard prepares technical compliance evidence only and never transmits filings directly to ENISA or national CSIRTs.

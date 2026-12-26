# Contributing to CRAGuard

Thank you for helping strengthen open-source software supply-chain security and EU Cyber Resilience Act (CRA) Article 14 readiness.

## Prerequisites

- **Rust `>= 1.88`** (Edition 2024, `cargo`, `clippy`) for `cli/`
- **Node.js `>= 24.0.0`** (built-in `node:sqlite` & `node:test`) for `hub/`, `action/`, and `tests/`
- **Git**

## Core Engineering Principles

1. **Zero External Crates in `cli/`:** Keep `[dependencies]` in `cli/Cargo.toml` empty. Adding external crates requires a dedicated security review and maintainer sign-off.
2. **Zero External Runtime Dependencies in `action/`:** Keep `action/dist/index.mjs` pure Node.js 24 built-ins.
3. **Security-First Regressions:** Any change touching path handling, parsers, HMAC/webhook verification, auth, SSRF guards, CSV export, or HTML/CSP must include automated regression tests.
4. **No Fake Data or Local Paths:** Never commit secrets, `.env` files, SQLite databases, hardcoded local filesystem paths, or unowned placeholder domains.
5. **AI-Assisted Contributions:** AI-assisted code is welcome provided the contributor has personally reviewed every line, understands the security implications, verifies all tests locally, and notes material AI assistance in the pull request description.

## Local Verification Workflow

Before opening a pull request, run the full verification matrix locally:

```bash
# 1. Rust CLI lint, unit/integration tests, and release build
cd cli
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
cd ..

# 2. Repository governance, static docs, link hygiene & Action smoke tests
node --test tests/verify-repo.test.mjs

# 3. Hub server typecheck, build, and Vitest suite (includes Action + Rust CLI E2E)
cd hub
npm ci
npm run typecheck
npm run build
npm test
cd ..
```

## Pull Request Process

1. Fork `https://github.com/NGrey9/craguard` and create a focused feature or bugfix branch from `main`.
2. Keep pull requests scoped to a single concern with clear commit messages.
3. Ensure all CI checks (`ubuntu-latest` and `windows-latest`) pass with zero warnings.
4. Update `README.md`, `docs/`, or `CHANGELOG.md` when adding user-visible flags, endpoints, or lockfile formats.

## Licensing

By contributing to CRAGuard, you agree that your contributions will be licensed under the [MIT License](./LICENSE).

## Security Issues

If you discover a security vulnerability, please follow [SECURITY.md](./SECURITY.md) rather than opening a public issue.

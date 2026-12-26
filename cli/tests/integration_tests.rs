use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use craguard::advisories::{
    builtin_advisories, compute_cra_sla_clock, match_advisories, parse_advisories_json,
    DAYS_14_SECS, HOURS_24_SECS, HOURS_72_SECS,
};
use craguard::cyclonedx::{build_cyclonedx_1_6, SbomOptions};
use craguard::json::{parse_json, JsonValue};
use craguard::lockfile::{
    parse_cargo_lock, parse_package_lock, parse_pyproject_toml, parse_requirements_txt,
    resolve_safe_path, validate_safe_output_path,
};
use craguard::openvex::{
    build_openvex_0_2_0, OpenVexOptions, VexJustification, VexStatementInput, VexStatus,
    OPENVEX_CONTEXT,
};
use craguard::time::parse_iso8601_utc;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures")
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_craguard")
}

#[test]
fn parses_all_three_lockfile_ecosystems_to_standard_purls() {
    // 1. npm package-lock.json
    let npm_raw = fs::read_to_string(fixtures_dir().join("sample-package-lock.json")).unwrap();
    let npm = parse_package_lock(&npm_raw, "sample-package-lock.json").unwrap();
    assert_eq!(npm.len(), 4);
    let types_node = npm.iter().find(|c| c.name == "@types/node").unwrap();
    assert_eq!(types_node.purl, "pkg:npm/%40types/node@24.0.0");
    assert_eq!(types_node.hashes[0].alg, "SHA-256");
    assert_eq!(
        types_node.hashes[0].content,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // Also test package-lock v1 format
    let v1_json = r#"{"name":"legacy","lockfileVersion":1,"dependencies":{"minimist":{"version":"1.2.5","dependencies":{"nested":{"version":"0.1.0"}}}}}"#;
    let v1 = parse_package_lock(v1_json, "v1.json").unwrap();
    assert!(v1.iter().any(|c| c.purl == "pkg:npm/minimist@1.2.5"));
    assert!(v1.iter().any(|c| c.purl == "pkg:npm/nested@0.1.0"));

    // 2. Cargo.lock
    let cargo_raw = fs::read_to_string(fixtures_dir().join("sample-Cargo.lock")).unwrap();
    let cargo = parse_cargo_lock(&cargo_raw, "sample-Cargo.lock").unwrap();
    assert_eq!(cargo.len(), 3);
    let rustls = cargo.iter().find(|c| c.name == "rustls").unwrap();
    assert_eq!(rustls.purl, "pkg:cargo/rustls@0.23.4");
    assert_eq!(rustls.hashes.len(), 1);
    assert_eq!(rustls.hashes[0].alg, "SHA-256");

    // 3. Python requirements.txt & pyproject.toml
    let req_raw = fs::read_to_string(fixtures_dir().join("sample-requirements.txt")).unwrap();
    let reqs = parse_requirements_txt(&req_raw, "sample-requirements.txt").unwrap();
    assert_eq!(reqs.len(), 3);
    assert!(reqs.iter().any(|c| c.purl == "pkg:pypi/jinja2@3.1.3" && c.hashes.len() == 1));
    assert!(reqs.iter().any(|c| c.purl == "pkg:pypi/requests@2.31.0"));
    assert!(reqs.iter().any(|c| c.purl == "pkg:pypi/django-rest-framework@3.15.2"));

    let pyproj_raw = fs::read_to_string(fixtures_dir().join("sample-pyproject.toml")).unwrap();
    let pyproj = parse_pyproject_toml(&pyproj_raw, "sample-pyproject.toml").unwrap();
    assert!(pyproj.iter().any(|c| c.purl == "pkg:pypi/jinja2@3.1.4"));
    assert!(pyproj.iter().any(|c| c.purl == "pkg:pypi/urllib3@2.2.3"));
    assert!(pyproj.iter().any(|c| c.purl == "pkg:pypi/pyyaml@6.0.2"));
    assert!(pyproj.iter().any(|c| c.purl == "pkg:pypi/cryptography@43.0.1"));
}

#[test]
fn generates_valid_cyclonedx_1_6_sbom_schema() {
    let npm_raw = fs::read_to_string(fixtures_dir().join("sample-package-lock.json")).unwrap();
    let components = parse_package_lock(&npm_raw, "package-lock.json").unwrap();
    let sbom = build_cyclonedx_1_6(
        &components,
        &SbomOptions {
            project_name: "eu-fintech-api",
            project_version: "2.4.0",
            timestamp: "2026-12-26T10:00:00Z",
        },
    );

    let serialized = sbom.to_pretty_string();
    let reparsed = parse_json(&serialized).expect("SBOM must be valid RFC 8259 JSON");

    assert_eq!(reparsed.get("bomFormat").and_then(JsonValue::as_str), Some("CycloneDX"));
    assert_eq!(reparsed.get("specVersion").and_then(JsonValue::as_str), Some("1.6"));
    let serial = reparsed
        .get("serialNumber")
        .and_then(JsonValue::as_str)
        .unwrap();
    assert!(serial.starts_with("urn:uuid:"));
    assert_eq!(serial.len(), 45); // "urn:uuid:" (9) + 36

    let comps = reparsed.get("components").and_then(JsonValue::as_array).unwrap();
    assert_eq!(comps.len(), 4);
    for c in comps {
        assert!(c.get("purl").and_then(JsonValue::as_str).unwrap().starts_with("pkg:npm/"));
        assert!(!c.get("version").and_then(JsonValue::as_str).unwrap().is_empty());
        let hashes = c.get("hashes").and_then(JsonValue::as_array).unwrap();
        assert!(!hashes.is_empty());
        let content = hashes[0].get("content").and_then(JsonValue::as_str).unwrap();
        assert!(content.bytes().all(|b| b.is_ascii_hexdigit()));
    }
}

#[test]
fn generates_valid_openvex_0_2_0_with_all_statuses_and_justification() {
    let statements = vec![
        VexStatementInput {
            vulnerability_id: "CVE-2021-23337".to_string(),
            vulnerability_description: "lodash template command injection".to_string(),
            product_purls: vec!["pkg:npm/lodash@4.17.20".to_string()],
            status: VexStatus::Affected,
            justification: None,
            impact_statement: None,
            action_statement: Some("Upgrade lodash to 4.17.21 and submit ENISA Early Warning within 24h".to_string()),
            status_notes: Some("Actively exploited KEV".to_string()),
            timestamp: "2026-12-26T10:00:00Z".to_string(),
        },
        VexStatementInput {
            vulnerability_id: "CVE-2024-32650".to_string(),
            vulnerability_description: "rustls infinite loop".to_string(),
            product_purls: vec!["pkg:npm/fastify@5.7.4".to_string()],
            status: VexStatus::NotAffected,
            justification: Some(VexJustification::ComponentNotPresent),
            impact_statement: Some("rustls is not present in Node.js service".to_string()),
            action_statement: None,
            status_notes: None,
            timestamp: "2026-12-26T10:00:00Z".to_string(),
        },
        VexStatementInput {
            vulnerability_id: "CVE-2022-25883".to_string(),
            vulnerability_description: "semver ReDoS".to_string(),
            product_purls: vec!["pkg:npm/semver@7.6.3".to_string()],
            status: VexStatus::Fixed,
            justification: None,
            impact_statement: None,
            action_statement: None,
            status_notes: Some("Patched in >=7.5.2".to_string()),
            timestamp: "2026-12-26T10:00:00Z".to_string(),
        },
        VexStatementInput {
            vulnerability_id: "CVE-2026-00042".to_string(),
            vulnerability_description: "Pending reachability check".to_string(),
            product_purls: vec!["pkg:cargo/serde@1.0.215".to_string()],
            status: VexStatus::UnderInvestigation,
            justification: None,
            impact_statement: None,
            action_statement: None,
            status_notes: Some("Security triage in progress".to_string()),
            timestamp: "2026-12-26T10:00:00Z".to_string(),
        },
    ];

    let vex = build_openvex_0_2_0(
        &statements,
        &OpenVexOptions {
            author: "EU Security Team",
            role: "CRA Article 14 Compliance",
            timestamp: "2026-12-26T10:00:00Z",
        },
    );

    let reparsed = parse_json(&vex.to_pretty_string()).unwrap();
    assert_eq!(reparsed.get("@context").and_then(JsonValue::as_str), Some(OPENVEX_CONTEXT));
    let stmts = reparsed.get("statements").and_then(JsonValue::as_array).unwrap();
    assert_eq!(stmts.len(), 4);
    assert_eq!(stmts[0].get("status").and_then(JsonValue::as_str), Some("affected"));
    assert!(stmts[0].get("action_statement").and_then(JsonValue::as_str).is_some());
    assert_eq!(stmts[1].get("status").and_then(JsonValue::as_str), Some("not_affected"));
    assert_eq!(
        stmts[1].get("justification").and_then(JsonValue::as_str),
        Some("component_not_present")
    );
    assert_eq!(stmts[2].get("status").and_then(JsonValue::as_str), Some("fixed"));
    assert_eq!(
        stmts[3].get("status").and_then(JsonValue::as_str),
        Some("under_investigation")
    );
}

#[test]
fn calculates_cra_article_14_sla_24h_72h_14d_accurately() {
    let detected = parse_iso8601_utc("2026-09-11T08:00:00Z").unwrap();

    // Immediately at detection
    let sla_t0 = compute_cra_sla_clock(detected, detected, true);
    assert_eq!(sla_t0.early_warning_24h_deadline, "2026-09-12T08:00:00Z");
    assert_eq!(sla_t0.vulnerability_notification_72h_deadline, "2026-09-14T08:00:00Z");
    assert_eq!(sla_t0.final_report_14d_deadline, "2026-09-25T08:00:00Z");
    assert_eq!(sla_t0.early_warning_remaining_secs, HOURS_24_SECS);
    assert_eq!(sla_t0.vulnerability_notification_remaining_secs, HOURS_72_SECS);
    assert_eq!(sla_t0.final_report_remaining_secs, DAYS_14_SECS);
    assert!(sla_t0.enisa_24h_required);
    assert_eq!(sla_t0.urgency, "ACTIVE_24H_WINDOW");

    // 20 hours later (4 hours remaining -> CRITICAL_UNDER_6H)
    let sla_t20 = compute_cra_sla_clock(detected, detected + 20 * 3600, true);
    assert_eq!(sla_t20.early_warning_remaining_secs, 4 * 3600);
    assert_eq!(sla_t20.urgency, "CRITICAL_UNDER_6H");

    // 25 hours later -> BREACHED_24H
    let sla_t25 = compute_cra_sla_clock(detected, detected + 25 * 3600, true);
    assert_eq!(sla_t25.early_warning_remaining_secs, -3600);
    assert_eq!(sla_t25.urgency, "BREACHED_24H");

    // Non-actively-exploited -> ADVISORY_NON_KEV
    let sla_non_kev = compute_cra_sla_clock(detected, detected, false);
    assert!(!sla_non_kev.enisa_24h_required);
    assert_eq!(sla_non_kev.urgency, "ADVISORY_NON_KEV");
}

#[test]
fn rejects_corrupt_lockfiles_and_path_traversal() {
    assert!(parse_package_lock("{not valid json", "corrupt.json").is_err());
    assert!(parse_package_lock("{}", "empty-obj.json").is_err());
    assert!(parse_cargo_lock("just random garbage without packages", "Cargo.lock").is_err());
    assert!(parse_pyproject_toml("[project]\ndependencies = [\n  \"unclosed\"", "pyproject.toml").is_err());
    assert!(parse_advisories_json("{\"bad\":true}").is_err());

    let root = fixtures_dir();
    assert!(resolve_safe_path(Some(&root), Path::new("../Cargo.toml")).is_err());
    assert!(resolve_safe_path(Some(&root), Path::new("bad\0file.json")).is_err());
    assert!(validate_safe_output_path(Some(&root), Path::new("../../escape.json")).is_err());
}

#[test]
fn cli_binary_exit_codes_sbom_vex_and_custom_advisories_e2e() {
    let tmp_dir = std::env::temp_dir().join(format!("craguard-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).unwrap();

    // 1. Vulnerable package-lock.json (lodash 4.17.20 KEV) -> MUST exit with code 2!
    let sbom_out = tmp_dir.join("sbom.cdx.json");
    let vex_out = tmp_dir.join("vex.openvex.json");
    let output = Command::new(bin_path())
        .args([
            "match-advisories",
            fixtures_dir().join("sample-package-lock.json").to_str().unwrap(),
            "--name",
            "eu-fintech-api",
            "--version",
            "2.4.0",
            "--detected-at",
            "2026-12-26T00:00:00Z",
            "--now",
            "2026-12-26T06:00:00Z",
            "--sbom-out",
            sbom_out.to_str().unwrap(),
            "--vex-out",
            vex_out.to_str().unwrap(),
        ])
        .output()
        .unwrap();

    assert_eq!(
        output.status.code(),
        Some(2),
        "Expected exit code 2 for KEV finding, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let report = parse_json(&String::from_utf8(output.stdout).unwrap()).unwrap();
    assert_eq!(report.get("actively_exploited_count").and_then(JsonValue::as_f64), Some(1.0));
    assert_eq!(
        report.get("enisa_24h_early_warning_required").and_then(JsonValue::as_bool),
        Some(true)
    );

    // Verify generated CycloneDX 1.6 SBOM and OpenVEX v0.2.0 files
    let sbom_json = parse_json(&fs::read_to_string(&sbom_out).unwrap()).unwrap();
    assert_eq!(sbom_json.get("specVersion").and_then(JsonValue::as_str), Some("1.6"));
    let vex_json = parse_json(&fs::read_to_string(&vex_out).unwrap()).unwrap();
    assert_eq!(vex_json.get("@context").and_then(JsonValue::as_str), Some(OPENVEX_CONTEXT));

    // 2. Match previously generated CycloneDX SBOM directly against custom advisories JSON -> exit code 2!
    let custom_out = Command::new(bin_path())
        .args([
            "match-advisories",
            sbom_out.to_str().unwrap(),
            "--advisories",
            fixtures_dir().join("sample-advisories.json").to_str().unwrap(),
            "--only-custom-advisories",
        ])
        .output()
        .unwrap();
    assert_eq!(custom_out.status.code(), Some(2));
    let custom_report = parse_json(&String::from_utf8(custom_out.stdout).unwrap()).unwrap();
    assert_eq!(custom_report.get("total_findings").and_then(JsonValue::as_f64), Some(1.0));

    // 3. Clean pyproject.toml (Jinja2==3.1.4 fixed) -> MUST exit with code 0!
    let clean_out = Command::new(bin_path())
        .args([
            "match-advisories",
            fixtures_dir().join("sample-pyproject.toml").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        clean_out.status.code(),
        Some(0),
        "Clean fixture must return exit code 0, stderr: {}",
        String::from_utf8_lossy(&clean_out.stderr)
    );

    // 4. Path traversal attempt -> MUST exit with code 1!
    let trav_out = Command::new(bin_path())
        .args([
            "sbom",
            "../Cargo.toml",
            "--root",
            fixtures_dir().to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(trav_out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&trav_out.stderr).contains("Path traversal"));

    // 4b. Security regression: --out pointing to nonexistent directory OUTSIDE --root MUST be blocked!
    let sandbox_dir = tmp_dir.join("sandbox");
    fs::create_dir_all(&sandbox_dir).unwrap();
    fs::copy(
        fixtures_dir().join("sample-requirements.txt"),
        sandbox_dir.join("requirements.txt"),
    )
    .unwrap();
    let escaped_dir = tmp_dir.join("escaped_dir_nonexistent");
    let escaped_file = escaped_dir.join("pwned.json");
    let escape_out = Command::new(bin_path())
        .args([
            "sbom",
            "requirements.txt",
            "--root",
            sandbox_dir.to_str().unwrap(),
            "--out",
            escaped_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        escape_out.status.code(),
        Some(1),
        "Escaped --out outside --root MUST fail with exit 1"
    );
    assert!(
        !escaped_file.exists() && !escaped_dir.exists(),
        "Escaped output file/dir MUST NOT be created outside --root"
    );

    // 5. Verify direct library match_advisories against Cargo.lock KEV (rustls 0.23.4)
    let cargo_raw = fs::read_to_string(fixtures_dir().join("sample-Cargo.lock")).unwrap();
    let cargo_comps = parse_cargo_lock(&cargo_raw, "sample-Cargo.lock").unwrap();
    let cargo_matches = match_advisories(
        &cargo_comps,
        &builtin_advisories(),
        "2026-12-26T00:00:00Z",
        "2026-12-26T00:00:00Z",
    )
    .unwrap();
    assert_eq!(cargo_matches.len(), 1);
    assert_eq!(cargo_matches[0].advisory.cve.as_deref(), Some("CVE-2024-32650"));
    assert!(cargo_matches[0].sla.enisa_24h_required);

    // 6. Multi-lockfile project directory scan combines npm + Cargo + Python cleanly
    let multi_dir = tmp_dir.join("polyglot-repo");
    fs::create_dir_all(&multi_dir).unwrap();
    fs::copy(
        fixtures_dir().join("sample-package-lock.json"),
        multi_dir.join("package-lock.json"),
    )
    .unwrap();
    fs::copy(
        fixtures_dir().join("sample-Cargo.lock"),
        multi_dir.join("Cargo.lock"),
    )
    .unwrap();
    fs::copy(
        fixtures_dir().join("sample-requirements.txt"),
        multi_dir.join("requirements.txt"),
    )
    .unwrap();

    let multi_out = Command::new(bin_path())
        .args(["match-advisories", multi_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(multi_out.status.code(), Some(2));
    let multi_report = parse_json(&String::from_utf8(multi_out.stdout).unwrap()).unwrap();
    // 4 npm + 3 cargo + 3 pypi = 10 components; 3 KEVs (lodash, rustls, jinja2)
    assert_eq!(
        multi_report.get("components_scanned").and_then(JsonValue::as_f64),
        Some(10.0)
    );
    assert_eq!(
        multi_report
            .get("actively_exploited_count")
            .and_then(JsonValue::as_f64),
        Some(3.0)
    );

    let _ = fs::remove_dir_all(&tmp_dir);
}

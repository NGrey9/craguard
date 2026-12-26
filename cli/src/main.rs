//! `craguard` CLI entrypoint.
//! Exit codes:
//!   0 = Success / clean (no actively exploited CRA Article 14 24h vulnerabilities)
//!   1 = Operational / CLI / corrupt input / path-traversal error
//!   2 = Actively exploited vulnerability detected — EU CRA Article 14 24h ENISA Early Warning required!

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use craguard::advisories::{
    build_vex_statements_from_scan, builtin_advisories, format_match_report_json, match_advisories,
    parse_advisories_json,
};
use craguard::cyclonedx::{build_cyclonedx_1_6, SbomOptions};
use craguard::load_components_from_input;
use craguard::lockfile::{read_bounded_utf8, resolve_safe_path, scan_path, validate_safe_output_path};
use craguard::openvex::{
    build_openvex_0_2_0, OpenVexOptions, VexJustification, VexStatementInput, VexStatus,
};
use craguard::time::{now_iso8601_utc, parse_iso8601_utc};

fn print_usage() {
    eprintln!(
        r#"craguard v1.0.0 — EU CRA Article 14 SBOM, OpenVEX & 24h ENISA SLA CLI (0 dependencies)

USAGE:
  craguard sbom <lockfile_or_dir> [OPTIONS]
      Generate CycloneDX 1.6 JSON SBOM from package-lock.json, Cargo.lock, requirements.txt, pyproject.toml

  craguard vex <lockfile_or_sbom> [OPTIONS]
      Generate OpenVEX v0.2.0 JSON document

  craguard match-advisories <lockfile_or_sbom> [OPTIONS]
  craguard scan <lockfile_or_dir> [OPTIONS]
      Match SBOM components against OSV/CISA-KEV advisories, compute CRA Article 14 SLA
      (24h ENISA Early Warning / 72h Vulnerability Notification / 14d Final Report),
      and exit 2 if any actively exploited vulnerability requires 24h ENISA reporting.

COMMON OPTIONS:
  --root <dir>              Restrict input/output paths strictly inside <dir> (anti-traversal)
  --name <project>          Root project name for SBOM metadata (default: "project")
  --version <ver>           Root project version (default: "1.0.0")
  --advisories <file.json>  Custom OSV/CISA-KEV JSON advisory catalog (merged with or replaces builtin)
  --only-custom-advisories  Use only --advisories file instead of merging built-in catalog
  --detected-at <iso8601>   Override detection timestamp (UTC) for SLA calculation
  --now <iso8601>           Override evaluation timestamp (UTC)
  --timestamp <iso8601>     Override SBOM/VEX document timestamp (UTC)
  --out <file.json>         Write primary output JSON to file instead of stdout
  --sbom-out <file.json>    Also write CycloneDX 1.6 SBOM during match-advisories/scan
  --vex-out <file.json>     Also write OpenVEX v0.2.0 during match-advisories/scan
  --author <name>           OpenVEX author (default: "CRAGuard CLI")
  --status <status>         Manual OpenVEX statement status (affected|not_affected|fixed|under_investigation)
  --vuln <id>               Manual OpenVEX vulnerability ID (e.g. CVE-2024-34064)
  --justification <just>    Manual OpenVEX justification for not_affected
  --help, -h                Show help
  --version-info            Show CLI version
"#
    );
}

fn next_arg(args: &[String], idx: &mut usize, flag: &str) -> Result<String, String> {
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("Missing value for option '{}'", flag))
}

fn write_output(
    out_path: Option<&Path>,
    base_root: Option<&Path>,
    content: &str,
) -> Result<(), String> {
    if let Some(p) = out_path {
        let safe = validate_safe_output_path(base_root, p)?;
        if let Some(parent) = safe.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "Failed to create output directory '{}': {}",
                    parent.display(),
                    e
                )
            })?;
        }
        fs::write(&safe, content)
            .map_err(|e| format!("Failed to write '{}': {}", safe.display(), e))?;
    } else {
        print!("{}", content);
    }
    Ok(())
}

fn load_advisories(
    advisories_file: Option<&Path>,
    only_custom: bool,
    base_root: Option<&Path>,
) -> Result<Vec<craguard::advisories::Advisory>, String> {
    let mut list = if only_custom {
        Vec::new()
    } else {
        builtin_advisories()
    };
    if let Some(path) = advisories_file {
        let safe = resolve_safe_path(base_root, path)?;
        let content = read_bounded_utf8(&safe)?;
        let custom = parse_advisories_json(&content)?;
        list.extend(custom);
    }
    Ok(list)
}

fn run(args: &[String]) -> Result<u8, String> {
    if args.len() < 2 {
        print_usage();
        return Err("Missing subcommand (expected sbom, vex, match-advisories, or scan)".to_string());
    }

    let cmd = args[1].as_str();
    if matches!(cmd, "--help" | "-h" | "help") {
        print_usage();
        return Ok(0);
    }
    if cmd == "--version-info" {
        println!("craguard 1.0.0");
        return Ok(0);
    }

    let mut target: Option<PathBuf> = None;
    let mut base_root: Option<PathBuf> = None;
    let mut project_name = "project".to_string();
    let mut project_version = "1.0.0".to_string();
    let mut advisories_file: Option<PathBuf> = None;
    let mut only_custom = false;
    let mut out_path: Option<PathBuf> = None;
    let mut sbom_out: Option<PathBuf> = None;
    let mut vex_out: Option<PathBuf> = None;
    let mut timestamp = now_iso8601_utc();
    let mut detected_at: Option<String> = None;
    let mut now_override: Option<String> = None;
    let mut author = "CRAGuard CLI".to_string();
    let mut manual_status: Option<String> = None;
    let mut manual_vuln: Option<String> = None;
    let mut manual_justification: Option<String> = None;

    let mut i = 2;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--root" => base_root = Some(PathBuf::from(next_arg(args, &mut i, "--root")?)),
            "--name" => project_name = next_arg(args, &mut i, "--name")?,
            "--version" => project_version = next_arg(args, &mut i, "--version")?,
            "--advisories" => advisories_file = Some(PathBuf::from(next_arg(args, &mut i, "--advisories")?)),
            "--only-custom-advisories" => only_custom = true,
            "--out" => out_path = Some(PathBuf::from(next_arg(args, &mut i, "--out")?)),
            "--sbom-out" => sbom_out = Some(PathBuf::from(next_arg(args, &mut i, "--sbom-out")?)),
            "--vex-out" => vex_out = Some(PathBuf::from(next_arg(args, &mut i, "--vex-out")?)),
            "--timestamp" => {
                let ts = next_arg(args, &mut i, "--timestamp")?;
                parse_iso8601_utc(&ts)?;
                timestamp = ts;
            }
            "--detected-at" => {
                let ts = next_arg(args, &mut i, "--detected-at")?;
                parse_iso8601_utc(&ts)?;
                detected_at = Some(ts);
            }
            "--now" => {
                let ts = next_arg(args, &mut i, "--now")?;
                parse_iso8601_utc(&ts)?;
                now_override = Some(ts);
            }
            "--author" => author = next_arg(args, &mut i, "--author")?,
            "--status" => manual_status = Some(next_arg(args, &mut i, "--status")?),
            "--vuln" => manual_vuln = Some(next_arg(args, &mut i, "--vuln")?),
            "--justification" => manual_justification = Some(next_arg(args, &mut i, "--justification")?),
            "--help" | "-h" => {
                print_usage();
                return Ok(0);
            }
            other if other.starts_with('-') => {
                return Err(format!("Unknown option '{}'", other));
            }
            positional => {
                if target.is_none() {
                    target = Some(PathBuf::from(positional));
                } else {
                    return Err(format!("Unexpected extra positional argument '{}'", positional));
                }
            }
        }
        i += 1;
    }

    let target_path = target.ok_or_else(|| format!("Missing input path for '{}'", cmd))?;

    match cmd {
        "sbom" => {
            let components = scan_path(&target_path, base_root.as_deref())?;
            let sbom = build_cyclonedx_1_6(
                &components,
                &SbomOptions {
                    project_name: &project_name,
                    project_version: &project_version,
                    timestamp: &timestamp,
                },
            );
            write_output(out_path.as_deref(), base_root.as_deref(), &sbom.to_pretty_string())?;
            Ok(0)
        }
        "vex" => {
            let components = load_components_from_input(&target_path, base_root.as_deref())?;
            let statements = if let Some(status_raw) = manual_status {
                let status: VexStatus = status_raw.parse()?;
                let justification = match manual_justification {
                    Some(j) => Some(j.parse::<VexJustification>()?),
                    None => None,
                };
                let vuln_id = manual_vuln.unwrap_or_else(|| "CVE-0000-0000".to_string());
                let purls: Vec<String> = components.iter().map(|c| c.purl.clone()).collect();
                vec![VexStatementInput {
                    vulnerability_id: vuln_id,
                    vulnerability_description: "Manual CRA compliance VEX assessment".to_string(),
                    product_purls: purls,
                    status,
                    justification,
                    impact_statement: if status == VexStatus::NotAffected {
                        Some("Assessed as not affected by product security team.".to_string())
                    } else {
                        None
                    },
                    action_statement: None,
                    status_notes: Some("Generated via craguard vex".to_string()),
                    timestamp: timestamp.clone(),
                }]
            } else {
                let advs = load_advisories(advisories_file.as_deref(), only_custom, base_root.as_deref())?;
                let det = detected_at.as_deref().unwrap_or(&timestamp);
                let eval_now = now_override.as_deref().unwrap_or(det);
                let matches = match_advisories(&components, &advs, det, eval_now)?;
                build_vex_statements_from_scan(&components, &advs, &matches, &timestamp)
            };

            let vex = build_openvex_0_2_0(
                &statements,
                &OpenVexOptions {
                    author: &author,
                    role: "EU CRA Article 14 Compliance Assessment",
                    timestamp: &timestamp,
                },
            );
            write_output(out_path.as_deref(), base_root.as_deref(), &vex.to_pretty_string())?;
            Ok(0)
        }
        "match-advisories" | "scan" => {
            let components = load_components_from_input(&target_path, base_root.as_deref())?;
            let advs = load_advisories(advisories_file.as_deref(), only_custom, base_root.as_deref())?;
            let det = detected_at.as_deref().unwrap_or(&timestamp);
            let eval_now = now_override.as_deref().unwrap_or(det);
            let matches = match_advisories(&components, &advs, det, eval_now)?;

            if let Some(sp) = sbom_out.as_deref() {
                let sbom = build_cyclonedx_1_6(
                    &components,
                    &SbomOptions {
                        project_name: &project_name,
                        project_version: &project_version,
                        timestamp: &timestamp,
                    },
                );
                write_output(Some(sp), base_root.as_deref(), &sbom.to_pretty_string())?;
            }

            if let Some(vp) = vex_out.as_deref() {
                let stmts = build_vex_statements_from_scan(&components, &advs, &matches, &timestamp);
                let vex = build_openvex_0_2_0(
                    &stmts,
                    &OpenVexOptions {
                        author: &author,
                        role: "EU CRA Article 14 Compliance Assessment",
                        timestamp: &timestamp,
                    },
                );
                write_output(Some(vp), base_root.as_deref(), &vex.to_pretty_string())?;
            }

            let report = format_match_report_json(components.len(), &matches, eval_now);
            write_output(out_path.as_deref(), base_root.as_deref(), &report.to_pretty_string())?;

            let has_exploited = matches.iter().any(|m| m.advisory.actively_exploited);
            Ok(if has_exploited { 2 } else { 0 })
        }
        other => Err(format!(
            "Unknown subcommand '{}'. Expected: sbom, vex, match-advisories, scan",
            other
        )),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match run(&args) {
        Ok(code) => ExitCode::from(code),
        Err(msg) => {
            eprintln!("craguard error: {}", msg);
            ExitCode::from(1)
        }
    }
}

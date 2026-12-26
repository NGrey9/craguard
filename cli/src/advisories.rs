//! Offline OSV / CISA-KEV advisory matcher and EU CRA Article 14 SLA Clock calculator.
//! Statutory EU CRA Article 14 deadlines (effective 11 September 2026):
//!   - 24 hours: Early Warning to ENISA / CSIRT (for actively exploited vulnerabilities)
//!   - 72 hours: Vulnerability Notification
//!   - 14 days:  Final Report (after corrective or mitigating measure is available)

use std::collections::BTreeMap;

use crate::json::{parse_json, JsonValue};
use crate::lockfile::DependencyComponent;
use crate::openvex::{VexJustification, VexStatementInput, VexStatus};
use crate::purl::{normalize_pypi_name, Ecosystem};
use crate::time::{format_iso8601_utc, parse_iso8601_utc};

pub const HOURS_24_SECS: i64 = 24 * 3600;
pub const HOURS_72_SECS: i64 = 72 * 3600;
pub const DAYS_14_SECS: i64 = 14 * 86_400;

#[derive(Debug, Clone)]
pub struct Advisory {
    pub id: String,
    pub cve: Option<String>,
    pub ecosystem: Ecosystem,
    pub package: String,
    pub introduced: Option<String>,
    pub fixed: Option<String>,
    pub severity: String,
    pub actively_exploited: bool,
    pub cisa_kev: bool,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CraSlaClock {
    pub detected_at: String,
    pub early_warning_24h_deadline: String,
    pub vulnerability_notification_72h_deadline: String,
    pub final_report_14d_deadline: String,
    pub early_warning_remaining_secs: i64,
    pub vulnerability_notification_remaining_secs: i64,
    pub final_report_remaining_secs: i64,
    pub enisa_24h_required: bool,
    pub urgency: String,
}

#[derive(Debug, Clone)]
pub struct VulnerabilityMatch {
    pub advisory: Advisory,
    pub component: DependencyComponent,
    pub sla: CraSlaClock,
}

/// Computes the exact EU CRA Article 14 SLA Clock relative to `detected_epoch` and `now_epoch`.
pub fn compute_cra_sla_clock(
    detected_epoch: i64,
    now_epoch: i64,
    actively_exploited: bool,
) -> CraSlaClock {
    let ew_deadline = detected_epoch + HOURS_24_SECS;
    let vn_deadline = detected_epoch + HOURS_72_SECS;
    let fr_deadline = detected_epoch + DAYS_14_SECS;

    let ew_rem = ew_deadline - now_epoch;
    let vn_rem = vn_deadline - now_epoch;
    let fr_rem = fr_deadline - now_epoch;

    let urgency = if !actively_exploited {
        "ADVISORY_NON_KEV".to_string()
    } else if ew_rem <= 0 {
        "BREACHED_24H".to_string()
    } else if ew_rem <= 6 * 3600 {
        "CRITICAL_UNDER_6H".to_string()
    } else {
        "ACTIVE_24H_WINDOW".to_string()
    };

    CraSlaClock {
        detected_at: format_iso8601_utc(detected_epoch),
        early_warning_24h_deadline: format_iso8601_utc(ew_deadline),
        vulnerability_notification_72h_deadline: format_iso8601_utc(vn_deadline),
        final_report_14d_deadline: format_iso8601_utc(fr_deadline),
        early_warning_remaining_secs: ew_rem,
        vulnerability_notification_remaining_secs: vn_rem,
        final_report_remaining_secs: fr_rem,
        enisa_24h_required: actively_exploited,
        urgency,
    }
}

/// Embedded baseline OSV + CISA KEV advisory catalog for offline CRA Article 14 verification.
pub fn builtin_advisories() -> Vec<Advisory> {
    vec![
        Advisory {
            id: "GHSA-c2qf-rxjj-qqgw".to_string(),
            cve: Some("CVE-2022-25883".to_string()),
            ecosystem: Ecosystem::Npm,
            package: "semver".to_string(),
            introduced: Some("0.0.0".to_string()),
            fixed: Some("7.5.2".to_string()),
            severity: "HIGH".to_string(),
            actively_exploited: false,
            cisa_kev: false,
            summary: "Regular Expression Denial of Service (ReDoS) in semver".to_string(),
        },
        Advisory {
            id: "GHSA-35jh-r3h4-6jhm".to_string(),
            cve: Some("CVE-2021-23337".to_string()),
            ecosystem: Ecosystem::Npm,
            package: "lodash".to_string(),
            introduced: Some("0.0.0".to_string()),
            fixed: Some("4.17.21".to_string()),
            severity: "HIGH".to_string(),
            actively_exploited: true,
            cisa_kev: true,
            summary: "Command injection via template in lodash (<4.17.21) — actively exploited in the wild".to_string(),
        },
        Advisory {
            id: "GHSA-952p-6rrq-rcjv".to_string(),
            cve: Some("CVE-2024-21538".to_string()),
            ecosystem: Ecosystem::Npm,
            package: "cross-spawn".to_string(),
            introduced: Some("7.0.0".to_string()),
            fixed: Some("7.0.5".to_string()),
            severity: "HIGH".to_string(),
            actively_exploited: false,
            cisa_kev: false,
            summary: "Regular Expression Denial of Service in cross-spawn".to_string(),
        },
        Advisory {
            id: "RUSTSEC-2023-0071".to_string(),
            cve: Some("CVE-2023-49092".to_string()),
            ecosystem: Ecosystem::Cargo,
            package: "rsa".to_string(),
            introduced: Some("0.0.0".to_string()),
            fixed: Some("0.10.0".to_string()),
            severity: "MEDIUM".to_string(),
            actively_exploited: false,
            cisa_kev: false,
            summary: "Marvin Attack: potential key recovery through timing sidechannels in rsa crate".to_string(),
        },
        Advisory {
            id: "RUSTSEC-2024-0336".to_string(),
            cve: Some("CVE-2024-32650".to_string()),
            ecosystem: Ecosystem::Cargo,
            package: "rustls".to_string(),
            introduced: Some("0.23.0".to_string()),
            fixed: Some("0.23.5".to_string()),
            severity: "HIGH".to_string(),
            actively_exploited: true,
            cisa_kev: true,
            summary: "Infinite loop DoS on crafted ClientHello in rustls (<0.23.5) — actively exploited".to_string(),
        },
        Advisory {
            id: "PYSEC-2024-48".to_string(),
            cve: Some("CVE-2024-34064".to_string()),
            ecosystem: Ecosystem::PyPi,
            package: "jinja2".to_string(),
            introduced: Some("0.0.0".to_string()),
            fixed: Some("3.1.4".to_string()),
            severity: "HIGH".to_string(),
            actively_exploited: true,
            cisa_kev: true,
            summary: "HTML attribute injection / XSS in Jinja2 xmlattr filter (<3.1.4) — actively exploited".to_string(),
        },
        Advisory {
            id: "GHSA-9wx4-h78v-vm56".to_string(),
            cve: Some("CVE-2024-35195".to_string()),
            ecosystem: Ecosystem::PyPi,
            package: "requests".to_string(),
            introduced: Some("0.0.0".to_string()),
            fixed: Some("2.32.0".to_string()),
            severity: "MEDIUM".to_string(),
            actively_exploited: false,
            cisa_kev: false,
            summary: "Requests Session object does not verify requests after making first request with verify=False".to_string(),
        },
    ]
}

/// Parses an OSV/CISA-KEV advisory catalog JSON file.
/// Supports `{ "advisories": [...] }` or a top-level JSON array `[...]`.
pub fn parse_advisories_json(content: &str) -> Result<Vec<Advisory>, String> {
    let val = parse_json(content).map_err(|e| format!("Corrupt advisory JSON: {}", e))?;
    let arr = if let Some(a) = val.as_array() {
        a
    } else if let Some(a) = val.get("advisories").and_then(JsonValue::as_array) {
        a
    } else {
        return Err("Advisory JSON must be an array or an object with an 'advisories' array".to_string());
    };

    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let obj = item
            .as_object()
            .ok_or_else(|| format!("Advisory at index {} must be a JSON object", idx))?;

        let id = obj
            .get("id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Advisory at index {} missing string 'id'", idx))?
            .to_string();

        let eco_str = obj
            .get("ecosystem")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Advisory '{}' missing string 'ecosystem'", id))?;
        let ecosystem: Ecosystem = eco_str
            .parse()
            .map_err(|_| format!("Advisory '{}' has unsupported ecosystem '{}'", id, eco_str))?;

        let package = obj
            .get("package")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("Advisory '{}' missing string 'package'", id))?
            .to_string();

        let cve = obj
            .get("cve")
            .and_then(JsonValue::as_str)
            .map(|s| s.to_string());
        let introduced = obj
            .get("introduced")
            .and_then(JsonValue::as_str)
            .map(|s| s.to_string());
        let fixed = obj
            .get("fixed")
            .and_then(JsonValue::as_str)
            .map(|s| s.to_string());
        let severity = obj
            .get("severity")
            .and_then(JsonValue::as_str)
            .unwrap_or("HIGH")
            .to_ascii_uppercase();
        let cisa_kev = obj
            .get("cisa_kev")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let actively_exploited = obj
            .get("actively_exploited")
            .and_then(JsonValue::as_bool)
            .unwrap_or(cisa_kev);
        let summary = obj
            .get("summary")
            .and_then(JsonValue::as_str)
            .unwrap_or("Security advisory")
            .to_string();

        out.push(Advisory {
            id,
            cve,
            ecosystem,
            package,
            introduced,
            fixed,
            severity,
            actively_exploited,
            cisa_kev,
            summary,
        });
    }

    Ok(out)
}

/// Compares dotted numeric version tuples (with pre-release awareness: `1.0.0-alpha < 1.0.0`).
pub fn compare_versions(a: &str, b: &str) -> std::cmp::Ordering {
    fn split_ver(v: &str) -> (Vec<u64>, Option<&str>) {
        let stripped = v.trim().trim_start_matches('v');
        let main_part = stripped.split('+').next().unwrap_or(stripped);
        let (core, pre) = match main_part.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (main_part, None),
        };
        let nums: Vec<u64> = core
            .split('.')
            .map(|seg| {
                let digits: String = seg.chars().take_while(|c| c.is_ascii_digit()).collect();
                digits.parse::<u64>().unwrap_or(0)
            })
            .collect();
        (nums, pre)
    }

    let (an, ap) = split_ver(a);
    let (bn, bp) = split_ver(b);
    let max_len = an.len().max(bn.len());
    for i in 0..max_len {
        let av = *an.get(i).unwrap_or(&0);
        let bv = *bn.get(i).unwrap_or(&0);
        match av.cmp(&bv) {
            std::cmp::Ordering::Equal => continue,
            ord => return ord,
        }
    }
    match (ap, bp) {
        (None, None) => std::cmp::Ordering::Equal,
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(x), Some(y)) => x.cmp(y),
    }
}

fn names_match(eco: Ecosystem, advisory_pkg: &str, comp_name: &str) -> bool {
    match eco {
        Ecosystem::PyPi => normalize_pypi_name(advisory_pkg) == normalize_pypi_name(comp_name),
        Ecosystem::Npm => advisory_pkg.eq_ignore_ascii_case(comp_name),
        Ecosystem::Cargo => advisory_pkg == comp_name,
    }
}

fn version_is_affected(version: &str, introduced: Option<&str>, fixed: Option<&str>) -> bool {
    if version.trim().is_empty() {
        return false;
    }
    if let Some(intro) = introduced
        && !intro.is_empty()
        && intro != "0"
        && compare_versions(version, intro).is_lt()
    {
        return false;
    }
    if let Some(fix) = fixed
        && !fix.is_empty()
        && compare_versions(version, fix).is_ge()
    {
        return false;
    }
    true
}

/// Matches SBOM components against advisories and computes CRA Article 14 SLA clocks.
pub fn match_advisories(
    components: &[DependencyComponent],
    advisories: &[Advisory],
    detected_iso: &str,
    now_iso: &str,
) -> Result<Vec<VulnerabilityMatch>, String> {
    let detected_epoch = parse_iso8601_utc(detected_iso)?;
    let now_epoch = parse_iso8601_utc(now_iso)?;

    let mut matches = Vec::new();
    for comp in components {
        for adv in advisories {
            if adv.ecosystem != comp.ecosystem {
                continue;
            }
            if !names_match(comp.ecosystem, &adv.package, &comp.name) {
                continue;
            }
            if version_is_affected(&comp.version, adv.introduced.as_deref(), adv.fixed.as_deref()) {
                let sla = compute_cra_sla_clock(detected_epoch, now_epoch, adv.actively_exploited);
                matches.push(VulnerabilityMatch {
                    advisory: adv.clone(),
                    component: comp.clone(),
                    sla,
                });
            }
        }
    }
    Ok(matches)
}

/// Generates OpenVEX statements covering matched vulnerabilities (`affected`) and optionally
/// checked advisories whose components are already upgraded (`fixed`) or absent (`not_affected`).
pub fn build_vex_statements_from_scan(
    components: &[DependencyComponent],
    advisories: &[Advisory],
    matches: &[VulnerabilityMatch],
    timestamp: &str,
) -> Vec<VexStatementInput> {
    let mut statements = Vec::new();

    for m in matches {
        let vuln_id = m.advisory.cve.clone().unwrap_or_else(|| m.advisory.id.clone());
        let fix_hint = m
            .advisory
            .fixed
            .as_deref()
            .map(|f| format!("Upgrade {} to >= {}.", m.component.name, f))
            .unwrap_or_else(|| format!("Apply vendor mitigation for {}.", m.component.name));
        let cra_note = if m.advisory.actively_exploited {
            format!(
                " EU CRA Article 14 MANDATORY: Submit ENISA Early Warning before {} (24h SLA), Vulnerability Notification before {} (72h), Final Report before {} (14d).",
                m.sla.early_warning_24h_deadline,
                m.sla.vulnerability_notification_72h_deadline,
                m.sla.final_report_14d_deadline
            )
        } else {
            " Non-KEV vulnerability; track remediation under EU CRA Annex I vulnerability handling.".to_string()
        };

        statements.push(VexStatementInput {
            vulnerability_id: vuln_id,
            vulnerability_description: m.advisory.summary.clone(),
            product_purls: vec![m.component.purl.clone()],
            status: VexStatus::Affected,
            justification: None,
            impact_statement: None,
            action_statement: Some(format!("{}{}", fix_hint, cra_note)),
            status_notes: Some(format!(
                "Detected via CRAGuard CLI in {} (severity: {}, actively_exploited: {}, cisa_kev: {})",
                m.component.source_file,
                m.advisory.severity,
                m.advisory.actively_exploited,
                m.advisory.cisa_kev
            )),
            timestamp: timestamp.to_string(),
        });
    }

    // Record `fixed` statements for components present in SBOM at safe/fixed versions
    for comp in components {
        for adv in advisories {
            if adv.ecosystem != comp.ecosystem || !names_match(comp.ecosystem, &adv.package, &comp.name) {
                continue;
            }
            if let Some(fix) = &adv.fixed
                && !comp.version.is_empty()
                && compare_versions(&comp.version, fix).is_ge()
            {
                let vuln_id = adv.cve.clone().unwrap_or_else(|| adv.id.clone());
                statements.push(VexStatementInput {
                    vulnerability_id: vuln_id,
                    vulnerability_description: adv.summary.clone(),
                    product_purls: vec![comp.purl.clone()],
                    status: VexStatus::Fixed,
                    justification: None,
                    impact_statement: None,
                    action_statement: None,
                    status_notes: Some(format!(
                        "Installed version {} >= fixed version {}.",
                        comp.version, fix
                    )),
                    timestamp: timestamp.to_string(),
                });
            }
        }
    }

    // If clean with zero affected/fixed statements, emit an explicit not_affected attestation for KEV baseline
    if statements.is_empty() {
        let product_purls: Vec<String> = components.iter().take(10).map(|c| c.purl.clone()).collect();
        if !product_purls.is_empty()
            && let Some(kev) = advisories.iter().find(|a| a.actively_exploited)
        {
            let vuln_id = kev.cve.clone().unwrap_or_else(|| kev.id.clone());
            statements.push(VexStatementInput {
                vulnerability_id: vuln_id,
                vulnerability_description: kev.summary.clone(),
                product_purls,
                status: VexStatus::NotAffected,
                justification: Some(VexJustification::ComponentNotPresent),
                impact_statement: Some(format!(
                    "Vulnerable component '{}' is not present in the scanned lockfile SBOM.",
                    kev.package
                )),
                action_statement: None,
                status_notes: Some("Automated CRA Article 14 baseline check: clean.".to_string()),
                timestamp: timestamp.to_string(),
            });
        }
    }

    statements
}

pub fn format_match_report_json(
    components_count: usize,
    matches: &[VulnerabilityMatch],
    evaluated_at: &str,
) -> JsonValue {
    let actively_exploited_count = matches
        .iter()
        .filter(|m| m.advisory.actively_exploited)
        .count();

    let mut root = BTreeMap::new();
    root.insert("tool".to_string(), JsonValue::String("craguard".to_string()));
    root.insert("cra_article".to_string(), JsonValue::String("EU CRA Article 14 (effective 2026-09-11)".to_string()));
    root.insert("evaluated_at".to_string(), JsonValue::String(evaluated_at.to_string()));
    root.insert("components_scanned".to_string(), JsonValue::Number(components_count as f64));
    root.insert("total_findings".to_string(), JsonValue::Number(matches.len() as f64));
    root.insert("actively_exploited_count".to_string(), JsonValue::Number(actively_exploited_count as f64));
    root.insert("enisa_24h_early_warning_required".to_string(), JsonValue::Bool(actively_exploited_count > 0));
    root.insert("recommended_exit_code".to_string(), JsonValue::Number(if actively_exploited_count > 0 { 2.0 } else { 0.0 }));
    root.insert(
        "legal_disclaimer".to_string(),
        JsonValue::String(
            "CRAGuard assists with technical CRA Article 14 evidence preparation only. A designated human officer must review and submit official ENISA/CSIRT notifications.".to_string(),
        ),
    );

    let findings_arr: Vec<JsonValue> = matches
        .iter()
        .map(|m| {
            let mut fm = BTreeMap::new();
            fm.insert("advisory_id".to_string(), JsonValue::String(m.advisory.id.clone()));
            if let Some(cve) = &m.advisory.cve {
                fm.insert("cve".to_string(), JsonValue::String(cve.clone()));
            }
            fm.insert("purl".to_string(), JsonValue::String(m.component.purl.clone()));
            fm.insert("package".to_string(), JsonValue::String(m.component.name.clone()));
            fm.insert("installed_version".to_string(), JsonValue::String(m.component.version.clone()));
            if let Some(fix) = &m.advisory.fixed {
                fm.insert("fixed_version".to_string(), JsonValue::String(fix.clone()));
            }
            fm.insert("severity".to_string(), JsonValue::String(m.advisory.severity.clone()));
            fm.insert("actively_exploited".to_string(), JsonValue::Bool(m.advisory.actively_exploited));
            fm.insert("cisa_kev".to_string(), JsonValue::Bool(m.advisory.cisa_kev));
            fm.insert("summary".to_string(), JsonValue::String(m.advisory.summary.clone()));

            let mut sla = BTreeMap::new();
            sla.insert("detected_at".to_string(), JsonValue::String(m.sla.detected_at.clone()));
            sla.insert("early_warning_24h_deadline".to_string(), JsonValue::String(m.sla.early_warning_24h_deadline.clone()));
            sla.insert("vulnerability_notification_72h_deadline".to_string(), JsonValue::String(m.sla.vulnerability_notification_72h_deadline.clone()));
            sla.insert("final_report_14d_deadline".to_string(), JsonValue::String(m.sla.final_report_14d_deadline.clone()));
            sla.insert("early_warning_remaining_secs".to_string(), JsonValue::Number(m.sla.early_warning_remaining_secs as f64));
            sla.insert("vulnerability_notification_remaining_secs".to_string(), JsonValue::Number(m.sla.vulnerability_notification_remaining_secs as f64));
            sla.insert("final_report_remaining_secs".to_string(), JsonValue::Number(m.sla.final_report_remaining_secs as f64));
            sla.insert("enisa_24h_required".to_string(), JsonValue::Bool(m.sla.enisa_24h_required));
            sla.insert("urgency".to_string(), JsonValue::String(m.sla.urgency.clone()));
            fm.insert("cra_sla".to_string(), JsonValue::Object(sla));

            JsonValue::Object(fm)
        })
        .collect();

    root.insert("findings".to_string(), JsonValue::Array(findings_arr));
    JsonValue::Object(root)
}

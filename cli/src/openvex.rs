//! OpenVEX v0.2.0 JSON generator (`@context: "https://openvex.dev/ns/v0.2.0"`).
//! Supports all 4 canonical OpenVEX statuses (`affected`, `not_affected`, `fixed`, `under_investigation`)
//! and valid `justification` values for `not_affected` statements.

use std::collections::BTreeMap;
use std::str::FromStr;

use crate::json::JsonValue;
use crate::sha256::deterministic_urn_uuid;

pub const OPENVEX_CONTEXT: &str = "https://openvex.dev/ns/v0.2.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VexStatus {
    Affected,
    NotAffected,
    Fixed,
    UnderInvestigation,
}

impl VexStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            VexStatus::Affected => "affected",
            VexStatus::NotAffected => "not_affected",
            VexStatus::Fixed => "fixed",
            VexStatus::UnderInvestigation => "under_investigation",
        }
    }
}

impl FromStr for VexStatus {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "affected" => Ok(VexStatus::Affected),
            "not_affected" => Ok(VexStatus::NotAffected),
            "fixed" => Ok(VexStatus::Fixed),
            "under_investigation" => Ok(VexStatus::UnderInvestigation),
            other => Err(format!(
                "Invalid OpenVEX status '{}'. Must be affected, not_affected, fixed, or under_investigation",
                other
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VexJustification {
    ComponentNotPresent,
    VulnerableCodeNotPresent,
    VulnerableCodeNotInExecutePath,
    VulnerableCodeCannotBeControlledByAdversary,
    InlineMitigationsAlreadyExist,
}

impl VexJustification {
    pub fn as_str(self) -> &'static str {
        match self {
            VexJustification::ComponentNotPresent => "component_not_present",
            VexJustification::VulnerableCodeNotPresent => "vulnerable_code_not_present",
            VexJustification::VulnerableCodeNotInExecutePath => "vulnerable_code_not_in_execute_path",
            VexJustification::VulnerableCodeCannotBeControlledByAdversary => {
                "vulnerable_code_cannot_be_controlled_by_adversary"
            }
            VexJustification::InlineMitigationsAlreadyExist => "inline_mitigations_already_exist",
        }
    }
}

impl FromStr for VexJustification {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "component_not_present" => Ok(VexJustification::ComponentNotPresent),
            "vulnerable_code_not_present" => Ok(VexJustification::VulnerableCodeNotPresent),
            "vulnerable_code_not_in_execute_path" => {
                Ok(VexJustification::VulnerableCodeNotInExecutePath)
            }
            "vulnerable_code_cannot_be_controlled_by_adversary" => {
                Ok(VexJustification::VulnerableCodeCannotBeControlledByAdversary)
            }
            "inline_mitigations_already_exist" => {
                Ok(VexJustification::InlineMitigationsAlreadyExist)
            }
            other => Err(format!("Invalid OpenVEX justification '{}'", other)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VexStatementInput {
    pub vulnerability_id: String,
    pub vulnerability_description: String,
    pub product_purls: Vec<String>,
    pub status: VexStatus,
    pub justification: Option<VexJustification>,
    pub impact_statement: Option<String>,
    pub action_statement: Option<String>,
    pub status_notes: Option<String>,
    pub timestamp: String,
}

pub struct OpenVexOptions<'a> {
    pub author: &'a str,
    pub role: &'a str,
    pub timestamp: &'a str,
}

pub fn build_openvex_0_2_0(statements: &[VexStatementInput], opts: &OpenVexOptions<'_>) -> JsonValue {
    let mut seed = format!("openvex:0.2.0:{}:{}", opts.author, opts.timestamp);
    for st in statements {
        seed.push('|');
        seed.push_str(&st.vulnerability_id);
        seed.push(':');
        seed.push_str(st.status.as_str());
    }
    let doc_id = format!(
        "https://ngrey9.github.io/craguard/vex/{}",
        deterministic_urn_uuid(&seed)
    );

    let mut root = BTreeMap::new();
    root.insert("@context".to_string(), JsonValue::String(OPENVEX_CONTEXT.to_string()));
    root.insert("@id".to_string(), JsonValue::String(doc_id));
    root.insert("author".to_string(), JsonValue::String(opts.author.to_string()));
    root.insert("role".to_string(), JsonValue::String(opts.role.to_string()));
    root.insert("timestamp".to_string(), JsonValue::String(opts.timestamp.to_string()));
    root.insert("version".to_string(), JsonValue::Number(1.0));

    let stmt_values: Vec<JsonValue> = statements
        .iter()
        .map(|s| {
            let mut sm = BTreeMap::new();

            let mut vuln = BTreeMap::new();
            vuln.insert("name".to_string(), JsonValue::String(s.vulnerability_id.clone()));
            vuln.insert(
                "description".to_string(),
                JsonValue::String(s.vulnerability_description.clone()),
            );
            if s.vulnerability_id.starts_with("CVE-") {
                vuln.insert(
                    "@id".to_string(),
                    JsonValue::String(format!(
                        "https://nvd.nist.gov/vuln/detail/{}",
                        s.vulnerability_id
                    )),
                );
            } else {
                vuln.insert(
                    "@id".to_string(),
                    JsonValue::String(format!("https://osv.dev/vulnerability/{}", s.vulnerability_id)),
                );
            }
            sm.insert("vulnerability".to_string(), JsonValue::Object(vuln));

            let products: Vec<JsonValue> = s
                .product_purls
                .iter()
                .map(|purl| {
                    let mut ids = BTreeMap::new();
                    ids.insert("purl".to_string(), JsonValue::String(purl.clone()));
                    let mut prod = BTreeMap::new();
                    prod.insert("@id".to_string(), JsonValue::String(purl.clone()));
                    prod.insert("identifiers".to_string(), JsonValue::Object(ids));
                    JsonValue::Object(prod)
                })
                .collect();
            sm.insert("products".to_string(), JsonValue::Array(products));

            sm.insert("status".to_string(), JsonValue::String(s.status.as_str().to_string()));
            sm.insert("timestamp".to_string(), JsonValue::String(s.timestamp.clone()));

            if s.status == VexStatus::NotAffected {
                let just = s
                    .justification
                    .unwrap_or(VexJustification::VulnerableCodeNotPresent);
                sm.insert(
                    "justification".to_string(),
                    JsonValue::String(just.as_str().to_string()),
                );
                if let Some(impact) = &s.impact_statement {
                    sm.insert("impact_statement".to_string(), JsonValue::String(impact.clone()));
                }
            }

            if s.status == VexStatus::Affected {
                let action = s.action_statement.clone().unwrap_or_else(|| {
                    "Upgrade affected component to fixed version and assess EU CRA Article 14 reporting obligations.".to_string()
                });
                sm.insert("action_statement".to_string(), JsonValue::String(action));
                sm.insert(
                    "action_statement_timestamp".to_string(),
                    JsonValue::String(s.timestamp.clone()),
                );
            }

            if let Some(notes) = &s.status_notes {
                sm.insert("status_notes".to_string(), JsonValue::String(notes.clone()));
            }

            JsonValue::Object(sm)
        })
        .collect();

    root.insert("statements".to_string(), JsonValue::Array(stmt_values));
    JsonValue::Object(root)
}

//! CRAGuard CLI library — zero external crates.
//! Scans lockfiles (`package-lock.json`, `Cargo.lock`, `requirements.txt`, `pyproject.toml`),
//! generates CycloneDX 1.6 SBOM & OpenVEX v0.2.0 JSON, and computes EU CRA Article 14 SLA Clocks.

pub mod advisories;
pub mod cyclonedx;
pub mod json;
pub mod lockfile;
pub mod openvex;
pub mod purl;
pub mod sha256;
pub mod time;

use std::path::Path;

use crate::json::{parse_json, JsonValue};
use crate::lockfile::{read_bounded_utf8, resolve_safe_path, scan_path, ComponentHash, DependencyComponent};
use crate::purl::{build_purl, Ecosystem};

/// Loads components from either a CycloneDX 1.6 JSON SBOM file or a lockfile / project directory.
pub fn load_components_from_input(
    target: &Path,
    base_root: Option<&Path>,
) -> Result<Vec<DependencyComponent>, String> {
    let resolved = resolve_safe_path(base_root, target)?;
    if resolved.is_file() {
        let name_lower = resolved
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        // Detect CycloneDX JSON SBOM if it's a .json file other than package-lock.json
        if name_lower.ends_with(".json") && !name_lower.ends_with("package-lock.json") {
            let content = read_bounded_utf8(&resolved)?;
            let parsed = parse_json(&content)
                .map_err(|e| format!("Corrupt JSON input '{}': {}", resolved.display(), e))?;
            if parsed.get("bomFormat").and_then(JsonValue::as_str) == Some("CycloneDX") {
                return extract_components_from_cyclonedx(&parsed, &name_lower);
            }
            return Err(format!(
                "JSON file '{}' is neither package-lock.json nor a CycloneDX SBOM",
                resolved.display()
            ));
        }
    }
    scan_path(&resolved, base_root)
}

fn extract_components_from_cyclonedx(
    root: &JsonValue,
    source_file: &str,
) -> Result<Vec<DependencyComponent>, String> {
    let comps = root
        .get("components")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| "CycloneDX SBOM missing 'components' array".to_string())?;

    let mut out = Vec::with_capacity(comps.len());
    for c in comps {
        let Some(obj) = c.as_object() else {
            continue;
        };
        let purl = obj.get("purl").and_then(JsonValue::as_str).unwrap_or("");
        let name = obj.get("name").and_then(JsonValue::as_str).unwrap_or("");
        let version = obj.get("version").and_then(JsonValue::as_str).unwrap_or("");
        if name.is_empty() || version.is_empty() {
            continue;
        }
        let ecosystem = if purl.starts_with("pkg:npm/") {
            Ecosystem::Npm
        } else if purl.starts_with("pkg:cargo/") {
            Ecosystem::Cargo
        } else if purl.starts_with("pkg:pypi/") {
            Ecosystem::PyPi
        } else {
            continue;
        };
        let final_purl = if purl.is_empty() {
            build_purl(ecosystem, name, version)
        } else {
            purl.to_string()
        };
        let hashes = obj
            .get("hashes")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|h| {
                        let alg = h.get("alg")?.as_str()?.to_string();
                        let content = h.get("content")?.as_str()?.to_string();
                        Some(ComponentHash { alg, content })
                    })
                    .collect()
            })
            .unwrap_or_default();
        out.push(DependencyComponent {
            ecosystem,
            name: name.to_string(),
            version: version.to_string(),
            purl: final_purl,
            hashes,
            license: None,
            source_file: source_file.to_string(),
        });
    }
    Ok(out)
}

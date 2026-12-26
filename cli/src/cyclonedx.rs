//! CycloneDX 1.6 JSON SBOM serializer.
//! Produces spec-compliant CycloneDX 1.6 JSON (`bomFormat: "CycloneDX"`, `specVersion: "1.6"`,
//! `serialNumber: "urn:uuid:..."`, `components[]` with `purl`, `version`, `hashes`).

use std::collections::BTreeMap;

use crate::json::JsonValue;
use crate::lockfile::DependencyComponent;
use crate::sha256::deterministic_urn_uuid;

pub struct SbomOptions<'a> {
    pub project_name: &'a str,
    pub project_version: &'a str,
    pub timestamp: &'a str,
}

pub fn build_cyclonedx_1_6(
    components: &[DependencyComponent],
    opts: &SbomOptions<'_>,
) -> JsonValue {
    let mut seed = format!("cyclonedx:1.6:{}:{}", opts.project_name, opts.project_version);
    for c in components {
        seed.push('|');
        seed.push_str(&c.purl);
    }
    let serial = deterministic_urn_uuid(&seed);

    let mut root = BTreeMap::new();
    root.insert("$schema".to_string(), JsonValue::String("http://cyclonedx.org/schema/bom-1.6.schema.json".to_string()));
    root.insert("bomFormat".to_string(), JsonValue::String("CycloneDX".to_string()));
    root.insert("specVersion".to_string(), JsonValue::String("1.6".to_string()));
    root.insert("serialNumber".to_string(), JsonValue::String(serial));
    root.insert("version".to_string(), JsonValue::Number(1.0));

    // Metadata
    let mut tool_comp = BTreeMap::new();
    tool_comp.insert("type".to_string(), JsonValue::String("application".to_string()));
    tool_comp.insert("name".to_string(), JsonValue::String("craguard".to_string()));
    tool_comp.insert("version".to_string(), JsonValue::String("1.0.0".to_string()));
    tool_comp.insert("author".to_string(), JsonValue::String("CRAGuard Hub".to_string()));

    let mut tools = BTreeMap::new();
    tools.insert(
        "components".to_string(),
        JsonValue::Array(vec![JsonValue::Object(tool_comp)]),
    );

    let mut root_comp = BTreeMap::new();
    root_comp.insert("type".to_string(), JsonValue::String("application".to_string()));
    root_comp.insert("bom-ref".to_string(), JsonValue::String(format!("root:{}@{}", opts.project_name, opts.project_version)));
    root_comp.insert("name".to_string(), JsonValue::String(opts.project_name.to_string()));
    root_comp.insert("version".to_string(), JsonValue::String(opts.project_version.to_string()));

    let mut metadata = BTreeMap::new();
    metadata.insert("timestamp".to_string(), JsonValue::String(opts.timestamp.to_string()));
    metadata.insert("tools".to_string(), JsonValue::Object(tools));
    metadata.insert("component".to_string(), JsonValue::Object(root_comp));
    root.insert("metadata".to_string(), JsonValue::Object(metadata));

    // Components array
    let comp_values: Vec<JsonValue> = components
        .iter()
        .map(|c| {
            let mut m = BTreeMap::new();
            m.insert("type".to_string(), JsonValue::String("library".to_string()));
            m.insert("bom-ref".to_string(), JsonValue::String(c.purl.clone()));
            m.insert("name".to_string(), JsonValue::String(c.name.clone()));
            m.insert("version".to_string(), JsonValue::String(c.version.clone()));
            m.insert("purl".to_string(), JsonValue::String(c.purl.clone()));

            let hashes_arr: Vec<JsonValue> = c
                .hashes
                .iter()
                .map(|h| {
                    let mut hm = BTreeMap::new();
                    hm.insert("alg".to_string(), JsonValue::String(h.alg.clone()));
                    hm.insert("content".to_string(), JsonValue::String(h.content.clone()));
                    JsonValue::Object(hm)
                })
                .collect();
            m.insert("hashes".to_string(), JsonValue::Array(hashes_arr));

            if let Some(lic) = &c.license {
                let mut lic_inner = BTreeMap::new();
                lic_inner.insert("id".to_string(), JsonValue::String(lic.clone()));
                let mut lic_wrap = BTreeMap::new();
                lic_wrap.insert("license".to_string(), JsonValue::Object(lic_inner));
                m.insert("licenses".to_string(), JsonValue::Array(vec![JsonValue::Object(lic_wrap)]));
            }

            let mut prop = BTreeMap::new();
            prop.insert("name".to_string(), JsonValue::String("craguard:source_lockfile".to_string()));
            prop.insert("value".to_string(), JsonValue::String(c.source_file.clone()));
            m.insert("properties".to_string(), JsonValue::Array(vec![JsonValue::Object(prop)]));

            JsonValue::Object(m)
        })
        .collect();

    root.insert("components".to_string(), JsonValue::Array(comp_values));
    JsonValue::Object(root)
}

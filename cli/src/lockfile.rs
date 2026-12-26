//! Safe lockfile scanner for `package-lock.json`, `Cargo.lock`, `requirements.txt`, and `pyproject.toml`.
//! Enforces path-traversal protection and bounded file reads.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::json::{parse_json, JsonValue};
use crate::purl::{build_purl, normalize_pypi_name, Ecosystem};
use crate::sha256::{decode_base64, to_hex};

/// Maximum lockfile size allowed (32 MiB) to prevent memory exhaustion on hostile inputs.
pub const MAX_LOCKFILE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComponentHash {
    pub alg: String,
    pub content: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DependencyComponent {
    pub ecosystem: Ecosystem,
    pub name: String,
    pub version: String,
    pub purl: String,
    pub hashes: Vec<ComponentHash>,
    pub license: Option<String>,
    pub source_file: String,
}

/// Validates and resolves a user-supplied file path safely.
/// Rejects NUL bytes, control characters, and `..` path traversal segments.
/// When `base_root` is provided, verifies the canonical target stays strictly inside `base_root`.
pub fn resolve_safe_path(base_root: Option<&Path>, target: &Path) -> Result<PathBuf, String> {
    let raw_str = target.to_string_lossy();
    if raw_str.is_empty() {
        return Err("Empty path is not allowed".to_string());
    }
    if raw_str.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("Path contains forbidden control characters".to_string());
    }
    for comp in target.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "Path traversal ('..') is forbidden: '{}'",
                target.display()
            ));
        }
    }

    let candidate = if let Some(root) = base_root {
        if target.is_absolute() {
            target.to_path_buf()
        } else {
            root.join(target)
        }
    } else {
        target.to_path_buf()
    };

    let canonical_target = fs::canonicalize(&candidate)
        .map_err(|e| format!("Failed to resolve path '{}': {}", candidate.display(), e))?;

    if let Some(root) = base_root {
        let canonical_root = fs::canonicalize(root)
            .map_err(|e| format!("Failed to resolve root directory '{}': {}", root.display(), e))?;
        if !canonical_target.starts_with(&canonical_root) {
            return Err(format!(
                "Path escapes allowed root directory '{}': '{}'",
                canonical_root.display(),
                canonical_target.display()
            ));
        }
    }

    Ok(canonical_target)
}

/// Validates an output path safely (rejects `..` traversal and control characters; if `base_root`
/// is given, ensures parent directory resides inside `base_root`).
pub fn validate_safe_output_path(base_root: Option<&Path>, out_path: &Path) -> Result<PathBuf, String> {
    let raw_str = out_path.to_string_lossy();
    if raw_str.is_empty() {
        return Err("Empty output path is not allowed".to_string());
    }
    if raw_str.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        return Err("Output path contains forbidden control characters".to_string());
    }
    for comp in out_path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "Path traversal ('..') is forbidden in output path: '{}'",
                out_path.display()
            ));
        }
    }

    let candidate = if let Some(root) = base_root {
        if out_path.is_absolute() {
            out_path.to_path_buf()
        } else {
            root.join(out_path)
        }
    } else {
        out_path.to_path_buf()
    };

    if let Some(root) = base_root {
        let canonical_root = fs::canonicalize(root)
            .map_err(|e| format!("Failed to resolve root directory '{}': {}", root.display(), e))?;

        // If the target itself already exists (including symlinks), ensure it resolves inside root.
        if fs::symlink_metadata(&candidate).is_ok() {
            let canonical_existing = fs::canonicalize(&candidate).map_err(|e| {
                format!(
                    "Failed to resolve existing output path '{}': {}",
                    candidate.display(),
                    e
                )
            })?;
            if !canonical_existing.starts_with(&canonical_root) {
                return Err(format!(
                    "Output path escapes allowed root directory '{}'",
                    canonical_root.display()
                ));
            }
        }

        // Walk candidate.ancestors() to locate the nearest existing ancestor directory and verify
        // it resides strictly inside canonical_root (blocks arbitrary write via nonexistent parents!).
        let nearest_existing = candidate.ancestors().find(|anc| anc.exists()).ok_or_else(|| {
            format!(
                "Output path '{}' has no existing ancestor inside allowed root directory '{}'",
                candidate.display(),
                canonical_root.display()
            )
        })?;

        let canonical_ancestor = fs::canonicalize(nearest_existing).map_err(|e| {
            format!(
                "Failed to resolve output ancestor '{}': {}",
                nearest_existing.display(),
                e
            )
        })?;

        if !canonical_ancestor.starts_with(&canonical_root) {
            return Err(format!(
                "Output path escapes allowed root directory '{}'",
                canonical_root.display()
            ));
        }
    }

    Ok(candidate)
}

pub fn read_bounded_utf8(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("Failed to stat '{}': {}", path.display(), e))?;
    if !meta.is_file() {
        return Err(format!("Expected a regular file at '{}'", path.display()));
    }
    if meta.len() > MAX_LOCKFILE_BYTES {
        return Err(format!(
            "File '{}' exceeds maximum allowed size of {} bytes",
            path.display(),
            MAX_LOCKFILE_BYTES
        ));
    }
    fs::read_to_string(path)
        .map_err(|e| format!("Failed to read UTF-8 file '{}': {}", path.display(), e))
}

/// Scans a single lockfile (auto-detected by filename) or a directory (scans direct standard lockfiles).
pub fn scan_path(target: &Path, base_root: Option<&Path>) -> Result<Vec<DependencyComponent>, String> {
    let resolved = resolve_safe_path(base_root, target)?;
    let mut all = Vec::new();

    if resolved.is_dir() {
        let candidates = [
            "package-lock.json",
            "Cargo.lock",
            "requirements.txt",
            "pyproject.toml",
        ];
        let mut found_any = false;
        for fname in candidates {
            let p = resolved.join(fname);
            if p.is_file() {
                found_any = true;
                let parsed = scan_single_file(&p, Some(&resolved))?;
                all.extend(parsed);
            }
        }
        if !found_any {
            return Err(format!(
                "No supported lockfiles (package-lock.json, Cargo.lock, requirements.txt, pyproject.toml) found in '{}'",
                resolved.display()
            ));
        }
    } else {
        all.extend(scan_single_file(&resolved, base_root)?);
    }

    Ok(deduplicate_components(all))
}

pub fn scan_single_file(
    file_path: &Path,
    base_root: Option<&Path>,
) -> Result<Vec<DependencyComponent>, String> {
    let resolved = resolve_safe_path(base_root, file_path)?;
    let file_name = resolved
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("Invalid filename: '{}'", resolved.display()))?;
    let lower = file_name.to_ascii_lowercase();
    let content = read_bounded_utf8(&resolved)?;

    if lower == "package-lock.json" || lower.ends_with("package-lock.json") {
        parse_package_lock(&content, file_name)
    } else if lower == "cargo.lock" || lower.ends_with("cargo.lock") {
        parse_cargo_lock(&content, file_name)
    } else if lower == "requirements.txt" || (lower.contains("requirements") && lower.ends_with(".txt")) {
        parse_requirements_txt(&content, file_name)
    } else if lower == "pyproject.toml" || lower.ends_with("pyproject.toml") {
        parse_pyproject_toml(&content, file_name)
    } else {
        Err(format!(
            "Unsupported lockfile type '{}'. Supported: package-lock.json, Cargo.lock, requirements.txt, pyproject.toml",
            file_name
        ))
    }
}

fn deduplicate_components(components: Vec<DependencyComponent>) -> Vec<DependencyComponent> {
    let mut map: BTreeMap<String, DependencyComponent> = BTreeMap::new();
    for comp in components {
        match map.get_mut(&comp.purl) {
            Some(existing) => {
                if existing.hashes.is_empty() && !comp.hashes.is_empty() {
                    existing.hashes = comp.hashes;
                }
                if existing.license.is_none() && comp.license.is_some() {
                    existing.license = comp.license;
                }
            }
            None => {
                map.insert(comp.purl.clone(), comp);
            }
        }
    }
    map.into_values().collect()
}

/// Converts npm SRI integrity (`sha512-<b64>`, `sha256-<b64>`, `sha1-<b64>`) into CycloneDX hex hash.
fn parse_sri_integrity(integrity: &str) -> Vec<ComponentHash> {
    let mut hashes = Vec::new();
    for token in integrity.split_whitespace() {
        if let Some((alg_raw, b64)) = token.split_once('-') {
            let alg = match alg_raw.to_ascii_lowercase().as_str() {
                "sha512" => "SHA-512",
                "sha384" => "SHA-384",
                "sha256" => "SHA-256",
                "sha1" => "SHA-1",
                _ => continue,
            };
            if let Some(bytes) = decode_base64(b64) {
                hashes.push(ComponentHash {
                    alg: alg.to_string(),
                    content: to_hex(&bytes),
                });
            }
        }
    }
    hashes
}

fn extract_npm_name_from_path(pkg_key: &str) -> Option<String> {
    let marker = "node_modules/";
    let idx = pkg_key.rfind(marker)?;
    let tail = &pkg_key[idx + marker.len()..];
    if tail.is_empty() {
        None
    } else {
        Some(tail.to_string())
    }
}

/// Parses npm `package-lock.json` (lockfileVersion 1, 2, and 3).
pub fn parse_package_lock(content: &str, source_file: &str) -> Result<Vec<DependencyComponent>, String> {
    let root = parse_json(content)
        .map_err(|e| format!("Corrupt package-lock.json ({}): {}", source_file, e))?;
    let obj = root
        .as_object()
        .ok_or_else(|| format!("package-lock.json ({}) root must be a JSON object", source_file))?;

    let mut components = Vec::new();

    if let Some(packages_val) = obj.get("packages") {
        let packages = packages_val.as_object().ok_or_else(|| {
            format!(
                "package-lock.json ({}) 'packages' field must be an object",
                source_file
            )
        })?;

        for (pkg_path, meta_val) in packages {
            // Skip root workspace entry ""
            if pkg_path.is_empty() {
                continue;
            }
            let Some(meta) = meta_val.as_object() else {
                continue;
            };
            // Skip workspace symlink pointers without concrete version
            if meta.get("link").and_then(JsonValue::as_bool) == Some(true) {
                continue;
            }
            let Some(version) = meta.get("version").and_then(JsonValue::as_str) else {
                continue;
            };
            if version.trim().is_empty() {
                continue;
            }
            let name = meta
                .get("name")
                .and_then(JsonValue::as_str)
                .map(|s| s.to_string())
                .or_else(|| extract_npm_name_from_path(pkg_path));
            let Some(name) = name else {
                continue;
            };

            let hashes = meta
                .get("integrity")
                .and_then(JsonValue::as_str)
                .map(parse_sri_integrity)
                .unwrap_or_default();

            let license = meta
                .get("license")
                .and_then(JsonValue::as_str)
                .map(|s| s.to_string());

            let purl = build_purl(Ecosystem::Npm, &name, version);
            components.push(DependencyComponent {
                ecosystem: Ecosystem::Npm,
                name,
                version: version.to_string(),
                purl,
                hashes,
                license,
                source_file: source_file.to_string(),
            });
        }
    } else if let Some(deps_val) = obj.get("dependencies") {
        let deps = deps_val.as_object().ok_or_else(|| {
            format!(
                "package-lock.json ({}) 'dependencies' field must be an object",
                source_file
            )
        })?;
        collect_v1_npm_deps(deps, source_file, &mut components, 0)?;
    } else {
        return Err(format!(
            "package-lock.json ({}) missing both 'packages' and 'dependencies' fields",
            source_file
        ));
    }

    Ok(deduplicate_components(components))
}

fn collect_v1_npm_deps(
    deps: &BTreeMap<String, JsonValue>,
    source_file: &str,
    out: &mut Vec<DependencyComponent>,
    depth: usize,
) -> Result<(), String> {
    if depth > 64 {
        return Err("package-lock.json dependency nesting exceeds maximum depth".to_string());
    }
    for (name, val) in deps {
        let Some(obj) = val.as_object() else {
            continue;
        };
        if let Some(version) = obj.get("version").and_then(JsonValue::as_str) {
            let hashes = obj
                .get("integrity")
                .and_then(JsonValue::as_str)
                .map(parse_sri_integrity)
                .unwrap_or_default();
            let purl = build_purl(Ecosystem::Npm, name, version);
            out.push(DependencyComponent {
                ecosystem: Ecosystem::Npm,
                name: name.clone(),
                version: version.to_string(),
                purl,
                hashes,
                license: None,
                source_file: source_file.to_string(),
            });
        }
        if let Some(nested) = obj.get("dependencies").and_then(JsonValue::as_object) {
            collect_v1_npm_deps(nested, source_file, out, depth + 1)?;
        }
    }
    Ok(())
}

/// Parses Cargo.lock (v1–v4 TOML `[[package]]` tables).
pub fn parse_cargo_lock(content: &str, source_file: &str) -> Result<Vec<DependencyComponent>, String> {
    let mut components = Vec::new();
    let mut in_package = false;
    let mut saw_any_package = false;
    let mut cur_name: Option<String> = None;
    let mut cur_version: Option<String> = None;
    let mut cur_checksum: Option<String> = None;

    let flush = |name: &mut Option<String>,
                 version: &mut Option<String>,
                 checksum: &mut Option<String>,
                 out: &mut Vec<DependencyComponent>| {
        if let (Some(n), Some(v)) = (name.take(), version.take()) {
            let mut hashes = Vec::new();
            if let Some(chk) = checksum.take()
                && chk.len() == 64
                && chk.bytes().all(|b| b.is_ascii_hexdigit())
            {
                hashes.push(ComponentHash {
                    alg: "SHA-256".to_string(),
                    content: chk.to_ascii_lowercase(),
                });
            }
            let purl = build_purl(Ecosystem::Cargo, &n, &v);
            out.push(DependencyComponent {
                ecosystem: Ecosystem::Cargo,
                name: n,
                version: v,
                purl,
                hashes,
                license: None,
                source_file: source_file.to_string(),
            });
        } else {
            *name = None;
            *version = None;
            *checksum = None;
        }
    };

    for (line_idx, raw_line) in content.lines().enumerate() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[package]]" {
            if in_package {
                flush(&mut cur_name, &mut cur_version, &mut cur_checksum, &mut components);
            }
            in_package = true;
            saw_any_package = true;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if in_package {
                flush(&mut cur_name, &mut cur_version, &mut cur_checksum, &mut components);
                in_package = false;
            }
            continue;
        }
        if !in_package {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim();
            match key {
                "name" => {
                    cur_name = Some(parse_toml_string(val).ok_or_else(|| {
                        format!(
                            "Corrupt Cargo.lock ({}) invalid name string at line {}",
                            source_file,
                            line_idx + 1
                        )
                    })?);
                }
                "version" => {
                    cur_version = Some(parse_toml_string(val).ok_or_else(|| {
                        format!(
                            "Corrupt Cargo.lock ({}) invalid version string at line {}",
                            source_file,
                            line_idx + 1
                        )
                    })?);
                }
                "checksum" => {
                    if let Some(s) = parse_toml_string(val) {
                        cur_checksum = Some(s);
                    }
                }
                _ => {}
            }
        }
    }

    if in_package {
        flush(&mut cur_name, &mut cur_version, &mut cur_checksum, &mut components);
    }

    if !saw_any_package {
        return Err(format!(
            "Corrupt or empty Cargo.lock ({}): no [[package]] entries found",
            source_file
        ));
    }

    Ok(deduplicate_components(components))
}

/// Parses Python `requirements.txt` lines (handles comments, extras, environment markers,
/// line continuations, pinned `==` / `>=` / `~=` specifiers, and `--hash=sha256:...`).
pub fn parse_requirements_txt(
    content: &str,
    source_file: &str,
) -> Result<Vec<DependencyComponent>, String> {
    let mut logical_lines: Vec<String> = Vec::new();
    let mut current = String::new();

    for raw_line in content.lines() {
        let trimmed_end = raw_line.trim_end();
        if let Some(stripped) = trimmed_end.strip_suffix('\\') {
            current.push_str(stripped);
            current.push(' ');
        } else {
            current.push_str(trimmed_end);
            logical_lines.push(std::mem::take(&mut current));
        }
    }
    if !current.trim().is_empty() {
        logical_lines.push(current);
    }

    let mut components = Vec::new();

    for raw_line in logical_lines {
        let without_comment = match raw_line.find('#') {
            Some(i) => &raw_line[..i],
            None => &raw_line,
        };
        let line = without_comment.trim();
        if line.is_empty() {
            continue;
        }
        // Skip pip CLI directives (-r, -c, -e, --index-url, --extra-index-url, etc.) safely
        if line.starts_with('-') {
            continue;
        }

        // Extract optional --hash=sha256:<hex> tokens
        let mut hashes = Vec::new();
        let mut spec_tokens = Vec::new();
        for tok in line.split_whitespace() {
            if let Some(h) = tok.strip_prefix("--hash=") {
                if let Some((alg_raw, hex)) = h.split_once(':') {
                    let alg = match alg_raw.to_ascii_lowercase().as_str() {
                        "sha256" => Some("SHA-256"),
                        "sha384" => Some("SHA-384"),
                        "sha512" => Some("SHA-512"),
                        _ => None,
                    };
                    if let Some(a) = alg
                        && hex.len() >= 32
                        && hex.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        hashes.push(ComponentHash {
                            alg: a.to_string(),
                            content: hex.to_ascii_lowercase(),
                        });
                    }
                }
            } else if tok.starts_with("--") {
                continue;
            } else {
                spec_tokens.push(tok);
            }
        }

        let spec_joined = spec_tokens.join(" ");
        if let Some((name, version)) = parse_pep508_requirement(&spec_joined) {
            let norm = normalize_pypi_name(&name);
            if norm.is_empty() {
                continue;
            }
            let purl = build_purl(Ecosystem::PyPi, &norm, &version);
            components.push(DependencyComponent {
                ecosystem: Ecosystem::PyPi,
                name: norm,
                version,
                purl,
                hashes,
                license: None,
                source_file: source_file.to_string(),
            });
        }
    }

    Ok(deduplicate_components(components))
}

/// Parses Python `pyproject.toml` (`[project] dependencies = [...]`, `[project.optional-dependencies]`,
/// and `[tool.poetry.dependencies]`).
pub fn parse_pyproject_toml(
    content: &str,
    source_file: &str,
) -> Result<Vec<DependencyComponent>, String> {
    let mut components = Vec::new();
    let mut section = String::new();
    let mut collecting_array = false;
    let mut array_buf = String::new();
    let mut saw_table = false;

    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if collecting_array {
            array_buf.push(' ');
            array_buf.push_str(line);
            if line.contains(']') {
                collecting_array = false;
                extract_pep508_strings_from_toml_array(&array_buf, source_file, &mut components);
                array_buf.clear();
            }
            continue;
        }

        if line.starts_with('[') && line.ends_with(']') {
            saw_table = true;
            section = line[1..line.len() - 1].trim().to_string();
            continue;
        }

        if section == "project" || section == "project.optional-dependencies" {
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                let val = v.trim();
                if ((section == "project" && key == "dependencies")
                    || section == "project.optional-dependencies")
                    && val.starts_with('[')
                {
                    if val.contains(']') {
                        extract_pep508_strings_from_toml_array(val, source_file, &mut components);
                    } else {
                        collecting_array = true;
                        array_buf.clear();
                        array_buf.push_str(val);
                    }
                }
            }
        } else if section == "tool.poetry.dependencies"
            && let Some((k, v)) = line.split_once('=')
        {
            let pkg = k.trim().trim_matches('"').trim_matches('\'');
            if pkg.eq_ignore_ascii_case("python") {
                continue;
            }
            let val = v.trim();
            let raw_ver = if let Some(s) = parse_toml_string(val) {
                Some(s)
            } else if val.starts_with('{') && val.ends_with('}') {
                extract_inline_table_version(val)
            } else {
                None
            };

            if let Some(ver_spec) = raw_ver {
                let version = clean_version_spec(&ver_spec);
                let norm = normalize_pypi_name(pkg);
                if !norm.is_empty() && !version.is_empty() {
                    let purl = build_purl(Ecosystem::PyPi, &norm, &version);
                    components.push(DependencyComponent {
                        ecosystem: Ecosystem::PyPi,
                        name: norm,
                        version,
                        purl,
                        hashes: Vec::new(),
                        license: None,
                        source_file: source_file.to_string(),
                    });
                }
            }
        }
    }

    if collecting_array {
        return Err(format!(
            "Corrupt pyproject.toml ({}): unterminated dependency array",
            source_file
        ));
    }

    if !saw_table {
        return Err(format!(
            "Corrupt pyproject.toml ({}): no TOML tables found",
            source_file
        ));
    }

    Ok(deduplicate_components(components))
}

fn extract_pep508_strings_from_toml_array(
    array_src: &str,
    source_file: &str,
    out: &mut Vec<DependencyComponent>,
) {
    let bytes = array_src.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            i += 1;
            let start = i;
            while i < bytes.len() {
                if q == b'"' && bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    break;
                }
                i += 1;
            }
            if i <= bytes.len() {
                let item = &array_src[start..i];
                if let Some((name, version)) = parse_pep508_requirement(item) {
                    let norm = normalize_pypi_name(&name);
                    if !norm.is_empty() {
                        let purl = build_purl(Ecosystem::PyPi, &norm, &version);
                        out.push(DependencyComponent {
                            ecosystem: Ecosystem::PyPi,
                            name: norm,
                            version,
                            purl,
                            hashes: Vec::new(),
                            license: None,
                            source_file: source_file.to_string(),
                        });
                    }
                }
            }
        }
        i += 1;
    }
}

fn extract_inline_table_version(table: &str) -> Option<String> {
    let inner = table.trim().strip_prefix('{')?.strip_suffix('}')?;
    for part in inner.split(',') {
        if let Some((k, v)) = part.split_once('=')
            && k.trim() == "version"
        {
            return parse_toml_string(v.trim());
        }
    }
    None
}

fn parse_pep508_requirement(raw: &str) -> Option<(String, String)> {
    // Strip environment marker after ';'
    let core = raw.split(';').next()?.trim();
    if core.is_empty() {
        return None;
    }
    // Reject URL direct references unless standard package name present
    let core = core.split(" @ ").next()?.trim();

    // Parse package name up to '[', comparator, or whitespace
    let mut name_end = 0;
    for (idx, ch) in core.char_indices() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            name_end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    if name_end == 0 {
        return None;
    }
    let name = core[..name_end].to_string();
    let mut rest = core[name_end..].trim();

    // Skip extras like [standard,crypto]
    if rest.starts_with('[') {
        let close = rest.find(']')?;
        rest = rest[close + 1..].trim();
    }

    if rest.is_empty() {
        return Some((name, String::new()));
    }

    // Take first specifier clause before comma (e.g., ">=2.31.0,<3.0" -> "2.31.0")
    let first_clause = rest.split(',').next().unwrap_or("").trim();
    let version = clean_version_spec(first_clause);
    Some((name, version))
}

fn clean_version_spec(spec: &str) -> String {
    let trimmed = spec
        .trim()
        .trim_start_matches("===")
        .trim_start_matches("==")
        .trim_start_matches("~=")
        .trim_start_matches(">=")
        .trim_start_matches("<=")
        .trim_start_matches("!=")
        .trim_start_matches('^')
        .trim_start_matches('~')
        .trim_start_matches('>')
        .trim_start_matches('<')
        .trim_start_matches('=')
        .trim();
    trimmed.trim_end_matches(".*").trim().to_string()
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut prev_escape = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if ch == '\\' && !prev_escape {
                prev_escape = true;
                continue;
            }
            if ch == '"' && !prev_escape {
                in_double = false;
            }
            prev_escape = false;
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => {}
            }
        }
    }
    line
}

fn parse_toml_string(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        let inner = &trimmed[1..trimmed.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next()? {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    other => out.push(other),
                }
            } else {
                out.push(c);
            }
        }
        Some(out)
    } else if trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2 {
        Some(trimmed[1..trimmed.len() - 1].to_string())
    } else {
        None
    }
}

//! Package URL (PURL) specification encoder for npm, cargo, and pypi ecosystems.
//! Spec: https://github.com/package-url/purl-spec

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Ecosystem {
    Npm,
    Cargo,
    PyPi,
}

impl Ecosystem {
    pub fn purl_type(self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::Cargo => "cargo",
            Ecosystem::PyPi => "pypi",
        }
    }

    pub fn osv_name(self) -> &'static str {
        match self {
            Ecosystem::Npm => "npm",
            Ecosystem::Cargo => "crates.io",
            Ecosystem::PyPi => "PyPI",
        }
    }
}

impl std::str::FromStr for Ecosystem {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "npm" => Ok(Ecosystem::Npm),
            "cargo" | "crates.io" | "rust" => Ok(Ecosystem::Cargo),
            "pypi" | "python" | "pip" => Ok(Ecosystem::PyPi),
            other => Err(format!("Unsupported ecosystem '{}'", other)),
        }
    }
}

/// Percent-encodes a PURL segment according to RFC 3986 unreserved characters.
fn percent_encode_segment(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

/// Normalizes a PyPI distribution name per PEP 503 / PURL spec (lowercase, runs of `[-_.]` -> `-`).
pub fn normalize_pypi_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut last_dash = false;
    for ch in name.trim().chars() {
        if matches!(ch, '-' | '_' | '.') {
            if !last_dash && !out.is_empty() {
                out.push('-');
                last_dash = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        }
    }
    out.trim_end_matches('-').to_string()
}

/// Builds a canonical PURL string (`pkg:npm/...`, `pkg:cargo/...`, `pkg:pypi/...`).
pub fn build_purl(ecosystem: Ecosystem, raw_name: &str, version: &str) -> String {
    let ver = version.trim();
    match ecosystem {
        Ecosystem::Npm => {
            let trimmed = raw_name.trim();
            if let Some((scope, pkg)) = trimmed.split_once('/') {
                let ns = percent_encode_segment(scope);
                let name = percent_encode_segment(pkg);
                if ver.is_empty() {
                    format!("pkg:npm/{}/{}", ns, name)
                } else {
                    format!("pkg:npm/{}/{}@{}", ns, name, percent_encode_segment(ver))
                }
            } else {
                let name = percent_encode_segment(trimmed);
                if ver.is_empty() {
                    format!("pkg:npm/{}", name)
                } else {
                    format!("pkg:npm/{}@{}", name, percent_encode_segment(ver))
                }
            }
        }
        Ecosystem::Cargo => {
            let name = percent_encode_segment(raw_name.trim());
            if ver.is_empty() {
                format!("pkg:cargo/{}", name)
            } else {
                format!("pkg:cargo/{}@{}", name, percent_encode_segment(ver))
            }
        }
        Ecosystem::PyPi => {
            let norm = normalize_pypi_name(raw_name);
            let name = percent_encode_segment(&norm);
            if ver.is_empty() {
                format!("pkg:pypi/{}", name)
            } else {
                format!("pkg:pypi/{}@{}", name, percent_encode_segment(ver))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_standard_purls() {
        assert_eq!(
            build_purl(Ecosystem::Npm, "@types/node", "24.0.0"),
            "pkg:npm/%40types/node@24.0.0"
        );
        assert_eq!(
            build_purl(Ecosystem::Npm, "fastify", "5.7.4"),
            "pkg:npm/fastify@5.7.4"
        );
        assert_eq!(
            build_purl(Ecosystem::Cargo, "openssl-sys", "0.9.103"),
            "pkg:cargo/openssl-sys@0.9.103"
        );
        assert_eq!(
            build_purl(Ecosystem::PyPi, "Django_Rest.Framework", "3.15.2"),
            "pkg:pypi/django-rest-framework@3.15.2"
        );
    }
}

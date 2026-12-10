//! Vulnerability lookups using dnf security advisories (repository updateinfo metadata),
//! as printed by `dnf advisory info --json`.

use std::collections::HashSet;

use anyhow::Result;
use serde::Deserialize;

use crate::version::{self, Nevra};

#[derive(Deserialize)]
struct RawAdvisory {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Severity", default)]
    severity: String,
    #[serde(default)]
    references: Vec<RawReference>,
    #[serde(default)]
    collections: RawCollections,
}

#[derive(Deserialize)]
struct RawReference {
    #[serde(rename = "Id", default)]
    id: String,
    #[serde(rename = "Type", default)]
    kind: String,
    #[serde(rename = "Title", default)]
    title: String,
}

#[derive(Deserialize, Default)]
struct RawCollections {
    #[serde(default)]
    packages: Vec<String>,
}

/// A security advisory: its id, severity, referenced CVEs and the fixed packages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Advisory {
    pub name: String,
    pub severity: String,
    pub cves: Vec<String>,
    pub packages: Vec<Nevra>,
}

/// A known vulnerability affecting a package version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Vulnerability {
    /// CVE id, or the advisory id when the advisory references no CVE.
    pub id: String,
    pub advisory: String,
    pub severity: String,
    pub fixed_in: String,
}

/// Extracts CVE ids (`CVE-YYYY-NNNN...`) from free text.
pub fn find_cves(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    for (i, _) in text.match_indices("CVE-") {
        let rest = &text[i + 4..];
        let year: String = rest.chars().take_while(char::is_ascii_digit).collect();
        if year.len() != 4 || !rest[4..].starts_with('-') {
            continue;
        }
        let number: String = rest[5..].chars().take_while(char::is_ascii_digit).collect();
        if number.len() >= 4 {
            found.push(format!("CVE-{year}-{number}"));
        }
    }
    found
}

/// Parses `dnf advisory info --json` output. Duplicate advisories are merged.
pub fn parse(json: &str) -> Result<Vec<Advisory>> {
    if json.trim().is_empty() {
        return Ok(Vec::new());
    }
    let raw: Vec<RawAdvisory> = serde_json::from_str(json)?;
    let mut seen = HashSet::new();
    let mut advisories = Vec::new();
    for a in raw {
        if !seen.insert(a.name.clone()) {
            continue;
        }
        let mut cves: Vec<String> = Vec::new();
        for r in &a.references {
            let ids = if r.kind == "cve" {
                vec![r.id.clone()]
            } else {
                find_cves(&r.title)
            };
            for id in ids {
                if !cves.contains(&id) {
                    cves.push(id);
                }
            }
        }
        advisories.push(Advisory {
            name: a.name,
            severity: a.severity,
            cves,
            packages: a
                .collections
                .packages
                .iter()
                .filter_map(|p| Nevra::parse(p))
                .collect(),
        });
    }
    Ok(advisories)
}

/// Vulnerabilities of package `name` (of `arch`) at version `evr`: advisories that ship a
/// newer build of that package. An empty `arch` matches any binary architecture.
pub fn vulnerabilities(
    advisories: &[Advisory],
    name: &str,
    arch: &str,
    evr: &str,
) -> Vec<Vulnerability> {
    let mut vulns = Vec::new();
    for advisory in advisories {
        let fixed_in = advisory
            .packages
            .iter()
            .filter(|p| p.name == name && p.arch != "src")
            .filter(|p| arch.is_empty() || p.arch == arch || p.arch == "noarch")
            .filter(|p| version::compare(evr, &p.evr).is_lt())
            .map(|p| p.evr.as_str())
            .min_by(|a, b| version::compare(a, b));
        let Some(fixed_in) = fixed_in else {
            continue;
        };
        let ids = if advisory.cves.is_empty() {
            vec![advisory.name.clone()]
        } else {
            advisory.cves.clone()
        };
        vulns.extend(ids.into_iter().map(|id| Vulnerability {
            id,
            advisory: advisory.name.clone(),
            severity: advisory.severity.clone(),
            fixed_in: fixed_in.to_string(),
        }));
    }
    vulns
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"[
      {
        "Name":"FEDORA-2026-06ea890e0a",
        "Title":"mercurial-7.2.6-1.fc45",
        "Severity":"Critical",
        "Type":"security",
        "references":[
          {"Title":"CVE-2026-1111 mercurial: something bad [fedora-all]","Id":"1","Type":"bugzilla","Url":"u"},
          {"Title":"mercurial-7.2.6 is available","Id":"2","Type":"bugzilla","Url":"u"}
        ],
        "collections":{"packages":[
          "mercurial-7.2.6-1.fc45.src",
          "mercurial-7.2.6-1.fc45.x86_64",
          "mercurial-7.2.6-1.fc45.aarch64",
          "mercurial-chg-7.2.6-1.fc45.x86_64"
        ]}
      },
      {
        "Name":"FEDORA-2026-06ea890e0a",
        "Severity":"Critical",
        "references":[],
        "collections":{"packages":[]}
      },
      {
        "Name":"FEDORA-2026-ada4328480",
        "Severity":"Moderate",
        "references":[{"Title":"perl-libnet-3.17 is available","Id":"3","Type":"bugzilla"}],
        "collections":{"packages":["mercurial-7.1.0-1.fc45.x86_64", "perl-libnet-3.17-1.fc45.noarch"]}
      },
      {
        "Name":"FEDORA-2026-ffff",
        "Severity":"Low",
        "references":[{"Id":"CVE-2025-0001","Type":"cve"}],
        "collections":{"packages":["perl-libnet-3.18-1.fc45.noarch"]}
      }
    ]"#;

    #[test]
    fn finds_cve_ids() {
        assert_eq!(
            find_cves("CVE-2026-119741 rsync: CVE-2025-1234, not CVE-26-1 or CVE-2026-12"),
            vec!["CVE-2026-119741", "CVE-2025-1234"]
        );
        assert!(find_cves("nothing here").is_empty());
    }

    #[test]
    fn parses_and_dedupes_advisories() {
        let a = parse(SAMPLE).unwrap();
        assert_eq!(a.len(), 3);
        assert_eq!(a[0].name, "FEDORA-2026-06ea890e0a");
        assert_eq!(a[0].severity, "Critical");
        assert_eq!(a[0].cves, vec!["CVE-2026-1111"]);
        assert_eq!(a[0].packages.len(), 4);
        assert!(a[1].cves.is_empty());
        assert_eq!(a[2].cves, vec!["CVE-2025-0001"]);
    }

    #[test]
    fn empty_output() {
        assert!(parse("").unwrap().is_empty());
        assert!(parse("[]").unwrap().is_empty());
    }

    #[test]
    fn invalid_json_is_error() {
        assert!(parse("[{").is_err());
    }

    #[test]
    fn old_version_is_vulnerable() {
        let a = parse(SAMPLE).unwrap();
        let v = vulnerabilities(&a, "mercurial", "x86_64", "7.0.0-1.fc45");
        assert_eq!(v.len(), 2);
        assert_eq!(
            v[0],
            Vulnerability {
                id: "CVE-2026-1111".into(),
                advisory: "FEDORA-2026-06ea890e0a".into(),
                severity: "Critical".into(),
                fixed_in: "7.2.6-1.fc45".into(),
            }
        );
        // Advisory without CVE references falls back to the advisory id.
        assert_eq!(v[1].id, "FEDORA-2026-ada4328480");
        assert_eq!(v[1].fixed_in, "7.1.0-1.fc45");
    }

    #[test]
    fn partially_fixed_version() {
        let a = parse(SAMPLE).unwrap();
        let v = vulnerabilities(&a, "mercurial", "x86_64", "7.1.0-1.fc45");
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].id, "CVE-2026-1111");
    }

    #[test]
    fn fixed_version_is_clean() {
        let a = parse(SAMPLE).unwrap();
        assert!(vulnerabilities(&a, "mercurial", "x86_64", "7.2.6-1.fc45").is_empty());
        assert!(vulnerabilities(&a, "mercurial", "x86_64", "7.3.0-1.fc45").is_empty());
    }

    #[test]
    fn other_packages_and_arches_do_not_match() {
        let a = parse(SAMPLE).unwrap();
        assert!(vulnerabilities(&a, "mercurial-chgx", "x86_64", "1-1").is_empty());
        assert!(vulnerabilities(&a, "mercurial", "ppc64le", "1-1").is_empty());
        assert_eq!(vulnerabilities(&a, "mercurial", "", "1-1").len(), 2);
    }

    #[test]
    fn noarch_packages_match_any_arch() {
        let a = parse(SAMPLE).unwrap();
        let v = vulnerabilities(&a, "perl-libnet", "noarch", "3.16-1.fc45");
        let ids: Vec<&str> = v.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(ids, vec!["FEDORA-2026-ada4328480", "CVE-2025-0001"]);
    }
}

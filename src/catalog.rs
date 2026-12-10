//! Builds the package catalog from `dnf repoquery --queryformat` output.
//!
//! Fields are separated by ASCII unit separators (0x1F) and records by record separators
//! (0x1E), so multi-line fields such as the description survive intact. Every record
//! contains the name, EVR, arch and repo id, which also keeps dnf5 from deduplicating
//! otherwise identical output lines.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use anyhow::{Result, bail};

use crate::models::{Package, Repo};
use crate::{tui, version};

const FIELD_SEP: char = '\u{1f}';
const RECORD_SEP: char = '\u{1e}';

/// The repoquery tags bdnf requests, in record order.
pub const FIELDS: &[&str] = &[
    "name",
    "evr",
    "arch",
    "repoid",
    "reason",
    "from_repo",
    "downloadsize",
    "installsize",
    "license",
    "url",
    "source_name",
    "packager",
    "summary",
    "description",
];

/// The `--queryformat` argument matching [`FIELDS`].
pub fn query_format() -> String {
    let fields: Vec<String> = FIELDS.iter().map(|f| format!("%{{{f}}}")).collect();
    format!("{}{RECORD_SEP}\n", fields.join(&FIELD_SEP.to_string()))
}

/// One package record as emitted by `dnf repoquery --queryformat` with [`query_format`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QueryRecord {
    pub name: String,
    pub evr: String,
    pub arch: String,
    pub repoid: String,
    pub reason: String,
    pub from_repo: String,
    pub download_size: u64,
    pub installed_size: u64,
    pub license: String,
    pub url: String,
    pub source: String,
    pub packager: String,
    pub summary: String,
    pub description: String,
}

fn size(text: &str) -> u64 {
    text.trim().parse().unwrap_or(0)
}

/// Parses repoquery output produced with [`query_format`].
pub fn parse_records(text: &str) -> Result<Vec<QueryRecord>> {
    let mut records = Vec::new();
    for chunk in text.split(RECORD_SEP) {
        let chunk = chunk.trim_start_matches(['\n', '\r']);
        if chunk.trim().is_empty() {
            continue;
        }
        let f: Vec<&str> = chunk.split(FIELD_SEP).collect();
        if f.len() != FIELDS.len() {
            bail!(
                "unexpected repoquery record with {} fields (expected {}): {:.80}",
                f.len(),
                FIELDS.len(),
                chunk
            );
        }
        let s = |i: usize| f[i].trim().to_string();
        records.push(QueryRecord {
            name: s(0),
            evr: s(1),
            arch: s(2),
            repoid: s(3),
            reason: s(4),
            from_repo: s(5),
            download_size: size(f[6]),
            installed_size: size(f[7]),
            license: s(8),
            url: s(9),
            source: s(10),
            packager: s(11),
            summary: s(12),
            description: f[13].trim_end().to_string(),
        });
    }
    Ok(records)
}

/// Parses repoquery output with one package name per line.
pub fn parse_names(text: &str) -> HashSet<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

/// True for dnf install reasons that mean the user asked for the package
/// (what `dnf repoquery --userinstalled` reports).
pub fn is_user_installed(reason: &str) -> bool {
    matches!(reason, "User" | "External User" | "Group")
}

/// Orders records so the preferred one compares greatest: native/noarch arch first,
/// then the highest EVR.
fn preference(native_arch: &str) -> impl Fn(&QueryRecord, &QueryRecord) -> Ordering + '_ {
    move |a, b| {
        let rank = |r: &QueryRecord| r.arch == native_arch || r.arch == "noarch";
        rank(a)
            .cmp(&rank(b))
            .then_with(|| version::compare(&a.evr, &b.evr))
    }
}

/// Picks the preferred record for every package name.
fn best_by_name(records: Vec<QueryRecord>, native_arch: &str) -> HashMap<String, QueryRecord> {
    let prefer = preference(native_arch);
    let mut best: HashMap<String, QueryRecord> = HashMap::new();
    for record in records {
        match best.get(&record.name) {
            Some(current) if prefer(&record, current) != Ordering::Greater => {}
            _ => {
                best.insert(record.name.clone(), record);
            }
        }
    }
    best
}

/// Merges query results into the unified package list, sorted by name.
pub fn merge(
    available: Vec<QueryRecord>,
    installed: Vec<QueryRecord>,
    upgradable: &HashSet<String>,
    native_arch: &str,
) -> Vec<Package> {
    let available = best_by_name(available, native_arch);
    let mut installed = best_by_name(installed, native_arch);

    let names: HashSet<String> = available.keys().chain(installed.keys()).cloned().collect();
    let mut packages: Vec<Package> = names
        .into_iter()
        .map(|name| {
            let inst = installed.remove(&name);
            let (record, repo) = match available.get(&name) {
                Some(r) => (r.clone(), Repo::from_repoid(&r.repoid)),
                None => (inst.clone().unwrap_or_default(), Repo::Local),
            };
            Package {
                tui: tui::is_tui(&record.name, &record.summary),
                upgradable: inst.is_some() && upgradable.contains(&name),
                installed: inst.is_some(),
                explicit: inst.as_ref().is_some_and(|i| is_user_installed(&i.reason)),
                reason: inst.as_ref().map(|i| i.reason.clone()).unwrap_or_default(),
                installed_from: inst
                    .as_ref()
                    .map(|i| i.from_repo.clone())
                    .unwrap_or_default(),
                installed_version: inst.map(|i| i.evr),
                name,
                repo,
                version: record.evr,
                arch: record.arch,
                description: record.summary,
                long_description: record.description,
                url: record.url,
                license: record.license,
                source: record.source,
                packager: record.packager,
                download_size: record.download_size,
                installed_size: record.installed_size,
            }
        })
        .collect();
    packages.sort_by(|a, b| a.name.cmp(&b.name));
    packages
}

#[cfg(test)]
mod tests {
    use super::*;

    fn line(fields: &[&str]) -> String {
        format!("{}\u{1e}\n", fields.join("\u{1f}"))
    }

    fn sample() -> String {
        line(&[
            "btop",
            "1.4.7-2.fc45",
            "x86_64",
            "fedora",
            "",
            "",
            "630358",
            "1480846",
            "Apache-2.0",
            "https://github.com/aristocratos/btop",
            "btop",
            "Fedora Project",
            "Modern resource monitor",
            "Line one.\nLine two.\n",
        ]) + &line(&[
            "zsh",
            "5.9-7.fc45",
            "x86_64",
            "updates",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
        ])
    }

    fn rec(name: &str, evr: &str, repoid: &str) -> QueryRecord {
        QueryRecord {
            name: name.into(),
            evr: evr.into(),
            arch: "x86_64".into(),
            repoid: repoid.into(),
            ..Default::default()
        }
    }

    fn installed(name: &str, evr: &str, reason: &str) -> QueryRecord {
        QueryRecord {
            reason: reason.into(),
            from_repo: "fedora".into(),
            ..rec(name, evr, "@System")
        }
    }

    #[test]
    fn query_format_lists_all_fields() {
        let qf = query_format();
        assert!(qf.starts_with("%{name}\u{1f}%{evr}\u{1f}"));
        assert!(qf.ends_with("%{description}\u{1e}\n"));
        assert_eq!(qf.matches('\u{1f}').count(), FIELDS.len() - 1);
    }

    #[test]
    fn parses_full_record() {
        let recs = parse_records(&sample()).unwrap();
        assert_eq!(recs.len(), 2);
        let b = &recs[0];
        assert_eq!(b.name, "btop");
        assert_eq!(b.evr, "1.4.7-2.fc45");
        assert_eq!(b.arch, "x86_64");
        assert_eq!(b.repoid, "fedora");
        assert_eq!(b.download_size, 630358);
        assert_eq!(b.installed_size, 1480846);
        assert_eq!(b.license, "Apache-2.0");
        assert_eq!(b.url, "https://github.com/aristocratos/btop");
        assert_eq!(b.source, "btop");
        assert_eq!(b.packager, "Fedora Project");
        assert_eq!(b.summary, "Modern resource monitor");
        assert_eq!(b.description, "Line one.\nLine two.");
    }

    #[test]
    fn missing_values_default() {
        let recs = parse_records(&sample()).unwrap();
        assert_eq!(recs[1].summary, "");
        assert_eq!(recs[1].download_size, 0);
    }

    #[test]
    fn empty_output_is_empty_list() {
        assert!(parse_records("").unwrap().is_empty());
        assert!(parse_records("  \n").unwrap().is_empty());
    }

    #[test]
    fn malformed_record_is_error() {
        assert!(parse_records("a\u{1f}b\u{1e}\n").is_err());
    }

    #[test]
    fn parses_name_lists() {
        let names = parse_names("bear\nneovim\n\n neovim \n");
        assert_eq!(names.len(), 2);
        assert!(names.contains("neovim"));
    }

    #[test]
    fn user_installed_reasons() {
        assert!(is_user_installed("User"));
        assert!(is_user_installed("External User"));
        assert!(is_user_installed("Group"));
        assert!(!is_user_installed("Dependency"));
        assert!(!is_user_installed("Weak Dependency"));
        assert!(!is_user_installed(""));
    }

    #[test]
    fn merge_available_only() {
        let mut r = rec("curl", "8.0-1.fc45", "fedora");
        r.summary = "url tool".into();
        r.installed_size = 42;
        let pkgs = merge(vec![r], vec![], &HashSet::new(), "x86_64");
        assert_eq!(pkgs.len(), 1);
        let p = &pkgs[0];
        assert_eq!(p.name, "curl");
        assert_eq!(p.version, "8.0-1.fc45");
        assert_eq!(p.description, "url tool");
        assert_eq!(p.installed_size, 42);
        assert_eq!(p.repo, Repo::Fedora);
        assert!(!p.installed && !p.upgradable && !p.explicit && !p.tui);
        assert_eq!(p.installed_version, None);
    }

    #[test]
    fn merge_detects_tuis() {
        let mut r = rec("lazygit", "1", "fedora");
        r.summary = "Simple terminal UI for git commands".into();
        let pkgs = merge(
            vec![r, rec("curl", "1", "fedora")],
            vec![],
            &HashSet::new(),
            "x86_64",
        );
        assert!(pkgs[1].tui);
        assert!(!pkgs[0].tui);
    }

    #[test]
    fn merge_picks_highest_available_version() {
        let pkgs = merge(
            vec![
                rec("curl", "8.1-1.fc45", "updates"),
                rec("curl", "8.0-1.fc45", "fedora"),
            ],
            vec![],
            &HashSet::new(),
            "x86_64",
        );
        assert_eq!(pkgs.len(), 1);
        assert_eq!(pkgs[0].version, "8.1-1.fc45");
        assert_eq!(pkgs[0].repo, Repo::Updates);
    }

    #[test]
    fn merge_prefers_native_arch() {
        let mut i686 = rec("wine", "11.0-1", "fedora");
        i686.arch = "i686".into();
        let pkgs = merge(
            vec![i686, rec("wine", "10.0-1", "fedora")],
            vec![],
            &HashSet::new(),
            "x86_64",
        );
        assert_eq!(pkgs[0].arch, "x86_64");
    }

    #[test]
    fn merge_marks_installed_upgradable_and_explicit() {
        let up: HashSet<String> = ["curl".to_string()].into();
        let pkgs = merge(
            vec![
                rec("curl", "8.1-1.fc45", "updates"),
                rec("git", "2.0-1.fc45", "fedora"),
            ],
            vec![
                installed("curl", "8.0-1.fc45", "Dependency"),
                installed("git", "2.0-1.fc45", "User"),
            ],
            &up,
            "x86_64",
        );
        let curl = &pkgs[0];
        assert!(curl.installed && curl.upgradable && !curl.explicit);
        assert_eq!(curl.installed_version.as_deref(), Some("8.0-1.fc45"));
        assert_eq!(curl.version, "8.1-1.fc45");
        assert_eq!(curl.reason, "Dependency");
        assert_eq!(curl.installed_from, "fedora");
        let git = &pkgs[1];
        assert!(git.installed && !git.upgradable && git.explicit);
    }

    #[test]
    fn merge_keeps_newest_installed_version() {
        let pkgs = merge(
            vec![rec("kernel", "7.3.8-300.fc45", "updates")],
            vec![
                installed("kernel", "7.3.8-300.fc45", "Dependency"),
                installed("kernel", "7.3.3-300.fc45", "Dependency"),
            ],
            &HashSet::new(),
            "x86_64",
        );
        assert_eq!(pkgs[0].installed_version.as_deref(), Some("7.3.8-300.fc45"));
    }

    #[test]
    fn merge_includes_installed_packages_missing_from_repositories() {
        let mut local = installed("mytool", "0.1-1", "User");
        local.summary = "home built".into();
        local.from_repo = "@commandline".into();
        let pkgs = merge(
            vec![rec("curl", "8.0-1", "fedora")],
            vec![local],
            &HashSet::new(),
            "x86_64",
        );
        assert_eq!(pkgs.len(), 2);
        let m = pkgs.iter().find(|p| p.name == "mytool").unwrap();
        assert_eq!(m.repo, Repo::Local);
        assert!(m.installed && m.explicit);
        assert_eq!(m.installed_version.as_deref(), Some("0.1-1"));
        assert_eq!(m.version, "0.1-1");
        assert_eq!(m.description, "home built");
        assert_eq!(m.installed_from, "@commandline");
    }

    #[test]
    fn merge_ignores_upgrades_for_packages_not_installed() {
        let up: HashSet<String> = ["curl".to_string()].into();
        let pkgs = merge(vec![rec("curl", "1", "fedora")], vec![], &up, "x86_64");
        assert!(!pkgs[0].upgradable);
    }

    #[test]
    fn merge_sorts_by_name() {
        let pkgs = merge(
            vec![rec("zsh", "1", "fedora"), rec("bash", "1", "fedora")],
            vec![installed("mytool", "1", "User")],
            &HashSet::new(),
            "x86_64",
        );
        let names: Vec<&str> = pkgs.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["bash", "mytool", "zsh"]);
    }
}

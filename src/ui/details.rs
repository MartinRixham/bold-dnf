//! Content of the package details panel.

use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};

use super::format::human_size;
use crate::advisory::Vulnerability;
use crate::models::Package;

const SEPARATOR: &str = "────────────────────────";

fn title(text: impl Into<String>, color: Color) -> Vec<Line<'static>> {
    vec![
        Line::from(Span::styled(
            text.into(),
            Style::new().fg(color).add_modifier(Modifier::BOLD),
        )),
        Line::from(Span::styled(
            SEPARATOR,
            Style::new().add_modifier(Modifier::DIM),
        )),
    ]
}

fn field(label: &str, value: impl Into<String>) -> Line<'static> {
    field_styled(label, Span::raw(value.into()))
}

fn field_styled(label: &str, value: Span<'static>) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("• {label}: "), Style::new().fg(Color::Blue)),
        value,
    ])
}

fn status(pkg: &Package) -> Span<'static> {
    match (pkg.installed, pkg.upgradable) {
        (false, _) => Span::styled("Not installed", Style::new().fg(Color::Red)),
        (true, true) => Span::styled("Update available", Style::new().fg(Color::LightRed)),
        (true, false) => Span::styled("Installed", Style::new().fg(Color::Green)),
    }
}

fn basic(pkg: &Package) -> Vec<Line<'static>> {
    let mut lines = title(pkg.name.clone(), Color::Yellow);
    lines.extend([
        field("Type", format!("{} {}", pkg.repo.tag(), pkg.repo.label())),
        field("Version", pkg.version.clone()),
        field("Arch", pkg.arch.clone()),
        field_styled("Status", status(pkg)),
        field("Homepage", pkg.url.clone()),
        field("License", pkg.license.clone()),
        field("Source", pkg.source.clone()),
        field("Packager", pkg.packager.clone()),
        Line::default(),
    ]);
    lines.extend(title("Description", Color::Yellow));
    lines.push(Line::from(pkg.description.clone()));
    lines
}

/// Joins rpm's hard-wrapped description lines into paragraphs so the panel can rewrap them.
/// Indented lines (lists, code) keep their own line.
pub fn reflow(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut joinable = false;
    for line in text.lines() {
        if line.trim().is_empty() {
            if out.last().is_some_and(|l| !l.is_empty()) {
                out.push(String::new());
            }
            joinable = false;
        } else if line.starts_with([' ', '\t', '-', '*']) {
            out.push(line.trim_end().to_string());
            joinable = false;
        } else if joinable && let Some(last) = out.last_mut() {
            last.push(' ');
            last.push_str(line.trim());
        } else {
            out.push(line.trim().to_string());
            joinable = true;
        }
    }
    while out.last().is_some_and(String::is_empty) {
        out.pop();
    }
    out
}

fn about(pkg: &Package) -> Vec<Line<'static>> {
    if pkg.long_description.is_empty() || pkg.long_description == pkg.description {
        return Vec::new();
    }
    let mut lines = title("About", Color::Yellow);
    lines.extend(reflow(&pkg.long_description).into_iter().map(Line::from));
    lines
}

fn security(vulns: &[Vulnerability]) -> Vec<Line<'static>> {
    if vulns.is_empty() {
        let mut lines = title("Security", Color::Yellow);
        lines.push(Line::from(Span::styled(
            "✓ No known vulnerabilities",
            Style::new().fg(Color::Green),
        )));
        return lines;
    }
    let noun = if vulns.len() == 1 {
        "vulnerability"
    } else {
        "vulnerabilities"
    };
    let mut lines = title(format!("⚠ Security ({} {noun})", vulns.len()), Color::Red);
    for v in vulns {
        let mut extra = Vec::new();
        if v.advisory != v.id {
            extra.push(v.advisory.clone());
        }
        if !v.severity.is_empty() && v.severity != "None" {
            extra.push(v.severity.clone());
        }
        extra.push(format!("fixed in {}", v.fixed_in));
        lines.push(Line::from(vec![
            Span::styled(format!("  {}", v.id), Style::new().fg(Color::Red)),
            Span::styled(
                format!(" ({})", extra.join(", ")),
                Style::new().add_modifier(Modifier::DIM),
            ),
        ]));
    }
    lines
}

fn installation(pkg: &Package) -> Vec<Line<'static>> {
    let mut lines = title("Installation", Color::Yellow);
    if !pkg.installed {
        lines.push(Line::from("Not installed"));
        return lines;
    }
    lines.push(field(
        "Installed version",
        pkg.installed_version.clone().unwrap_or_default(),
    ));
    lines.push(field("Install reason", pkg.reason.clone()));
    lines.push(field(
        "User-installed",
        if pkg.explicit { "Yes" } else { "No" },
    ));
    lines.push(field("Installed from", pkg.installed_from.clone()));
    lines
}

fn dependencies(deps: Option<&Result<Vec<String>, String>>) -> Vec<Line<'static>> {
    let mut lines = title("Dependencies", Color::Yellow);
    match deps {
        None => lines.push(Line::from(Span::styled(
            "Loading...",
            Style::new().add_modifier(Modifier::DIM),
        ))),
        Some(Err(err)) => lines.push(Line::from(Span::styled(
            format!("Failed to load: {err}"),
            Style::new().fg(Color::Red),
        ))),
        Some(Ok(deps)) if deps.is_empty() => lines.push(Line::from("No dependencies")),
        Some(Ok(deps)) => {
            for chunk in deps.chunks(3) {
                lines.push(Line::from(chunk.join(", ")));
            }
        }
    }
    lines
}

fn sizes(pkg: &Package) -> Vec<Line<'static>> {
    let mut lines = title("Size", Color::Yellow);
    lines.push(field("Download size", human_size(pkg.download_size)));
    lines.push(field("Installed size", human_size(pkg.installed_size)));
    lines
}

/// Builds the details panel lines for a package. `vulns` is `None` when not scanned yet,
/// `deps` is `None` while the dependency lookup has not finished.
pub fn details_lines(
    pkg: Option<&Package>,
    vulns: Option<&Vec<Vulnerability>>,
    deps: Option<&Result<Vec<String>, String>>,
) -> Vec<Line<'static>> {
    let Some(pkg) = pkg else {
        return Vec::new();
    };
    let mut sections = vec![basic(pkg)];
    if let Some(vulns) = vulns {
        sections.push(security(vulns));
    }
    sections.extend([
        installation(pkg),
        dependencies(deps),
        sizes(pkg),
        about(pkg),
    ]);
    sections.retain(|s| !s.is_empty());
    let mut lines = Vec::new();
    for (i, section) in sections.into_iter().enumerate() {
        if i > 0 {
            lines.push(Line::default());
        }
        lines.extend(section);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::Repo;

    fn text(lines: &[Line]) -> String {
        lines
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn curl() -> Package {
        Package {
            name: "curl".into(),
            version: "8.15.0-4.fc45".into(),
            arch: "x86_64".into(),
            description: "A utility for getting files from remote servers".into(),
            long_description: "curl is a command line tool for transferring data.".into(),
            url: "https://curl.se/".into(),
            license: "curl".into(),
            source: "curl".into(),
            packager: "Fedora Project".into(),
            repo: Repo::Fedora,
            download_size: 630358,
            installed_size: 1480846,
            ..Default::default()
        }
    }

    fn details(pkg: &Package) -> String {
        text(&details_lines(Some(pkg), None, None))
    }

    #[test]
    fn no_package_is_empty() {
        assert!(details_lines(None, None, None).is_empty());
    }

    #[test]
    fn basic_information() {
        let t = details(&curl());
        for expected in [
            "curl",
            "• Type: [F] fedora",
            "• Version: 8.15.0-4.fc45",
            "• Arch: x86_64",
            "• Status: Not installed",
            "• Homepage: https://curl.se/",
            "• License: curl",
            "• Source: curl",
            "• Packager: Fedora Project",
            "Description",
            "Description\n────────────────────────\nA utility for getting files from remote servers",
        ] {
            assert!(t.contains(expected), "missing {expected:?} in\n{t}");
        }
    }

    #[test]
    fn long_description_is_last_section() {
        let t = details(&curl());
        assert!(
            t.ends_with("About\n────────────────────────\ncurl is a command line tool for transferring data."),
            "{t}"
        );
    }

    #[test]
    fn long_description_not_repeated() {
        let mut p = curl();
        p.long_description = p.description.clone();
        let t = details(&p);
        assert_eq!(t.matches("A utility for getting files").count(), 1, "{t}");
        assert!(!t.contains("About"));
    }

    #[test]
    fn reflow_joins_paragraph_lines() {
        let text = "Neovim is a refactor - and\nsometimes redactor.\n\n\nFeatures:\n  - fast\n  - small\nTrailing text\nmore.\n\n";
        assert_eq!(
            reflow(text),
            vec![
                "Neovim is a refactor - and sometimes redactor.",
                "",
                "Features:",
                "  - fast",
                "  - small",
                "Trailing text more.",
            ]
        );
        assert!(reflow("").is_empty());
    }

    #[test]
    fn installation_status_variants() {
        let mut p = curl();
        let t = details(&p);
        assert!(
            t.contains("Installation\n────────────────────────\nNot installed"),
            "{t}"
        );
        p.installed = true;
        p.installed_version = Some("8.15.0-4.fc45".into());
        p.explicit = true;
        p.reason = "User".into();
        p.installed_from = "fedora".into();
        let t = details(&p);
        assert!(t.contains("• Status: Installed"), "{t}");
        assert!(t.contains("• Installed version: 8.15.0-4.fc45"), "{t}");
        assert!(t.contains("• Install reason: User"), "{t}");
        assert!(t.contains("• User-installed: Yes"), "{t}");
        assert!(t.contains("• Installed from: fedora"), "{t}");
        p.upgradable = true;
        p.explicit = false;
        let t = details(&p);
        assert!(t.contains("• Status: Update available"), "{t}");
        assert!(t.contains("• User-installed: No"), "{t}");
    }

    #[test]
    fn dependencies_states() {
        let t = details(&curl());
        assert!(
            t.contains("Dependencies\n────────────────────────\nLoading..."),
            "{t}"
        );
        let deps = Ok(vec![
            "glibc".to_string(),
            "libcurl".into(),
            "openssl-libs".into(),
            "zlib-ng-compat".into(),
        ]);
        let t = text(&details_lines(Some(&curl()), None, Some(&deps)));
        assert!(
            t.contains("Dependencies\n────────────────────────\nglibc, libcurl, openssl-libs\nzlib-ng-compat"),
            "{t}"
        );
        let t = text(&details_lines(Some(&curl()), None, Some(&Ok(vec![]))));
        assert!(t.contains("No dependencies"), "{t}");
        let t = text(&details_lines(
            Some(&curl()),
            None,
            Some(&Err("offline".into())),
        ));
        assert!(t.contains("Failed to load: offline"), "{t}");
    }

    #[test]
    fn sizes_section() {
        let t = details(&curl());
        assert!(t.contains("• Download size: 615.6 KiB"), "{t}");
        assert!(t.contains("• Installed size: 1.4 MiB"), "{t}");
    }

    #[test]
    fn security_section_only_when_scanned() {
        assert!(!details(&curl()).contains("Security"));
        let t = text(&details_lines(Some(&curl()), Some(&vec![]), None));
        assert!(t.contains("✓ No known vulnerabilities"), "{t}");
        let v = vec![
            Vulnerability {
                id: "CVE-2025-1".into(),
                advisory: "FEDORA-2025-a".into(),
                severity: "Important".into(),
                fixed_in: "8.16.0-1.fc45".into(),
            },
            Vulnerability {
                id: "FEDORA-2025-b".into(),
                advisory: "FEDORA-2025-b".into(),
                severity: "None".into(),
                fixed_in: "8.17.0-1.fc45".into(),
            },
        ];
        let t = text(&details_lines(Some(&curl()), Some(&v), None));
        assert!(t.contains("⚠ Security (2 vulnerabilities)"), "{t}");
        assert!(
            t.contains("CVE-2025-1 (FEDORA-2025-a, Important, fixed in 8.16.0-1.fc45)"),
            "{t}"
        );
        assert!(t.contains("FEDORA-2025-b (fixed in 8.17.0-1.fc45)"), "{t}");
        let t = text(&details_lines(Some(&curl()), Some(&v[..1].to_vec()), None));
        assert!(t.contains("⚠ Security (1 vulnerability)"), "{t}");
    }

    #[test]
    fn local_package_label() {
        let mut p = curl();
        p.repo = Repo::Local;
        assert!(details(&p).contains("• Type: [L] local (not in any repository)"));
    }
}

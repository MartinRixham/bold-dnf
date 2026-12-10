//! Core domain types for bdnf.

/// The repository a package comes from.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Repo {
    Fedora,
    Updates,
    Testing,
    /// Any other repository (COPR, RPM Fusion, vendor repositories, ...), by repo id.
    Other(String),
    /// Installed but not available from any enabled repository.
    #[default]
    Local,
}

impl Repo {
    /// Derives the repository from a dnf repo id (`%{repoid}`).
    pub fn from_repoid(id: &str) -> Repo {
        match id {
            "" | "@System" | "@commandline" => Repo::Local,
            "fedora" => Repo::Fedora,
            "updates" => Repo::Updates,
            "updates-testing" => Repo::Testing,
            other => Repo::Other(other.to_string()),
        }
    }

    /// True for the official Fedora repositories.
    pub fn is_official(&self) -> bool {
        matches!(self, Repo::Fedora | Repo::Updates | Repo::Testing)
    }

    /// Short tag shown in the table's type column.
    pub fn tag(&self) -> &'static str {
        match self {
            Repo::Fedora => "[F]",
            Repo::Updates => "[U]",
            Repo::Testing => "[T]",
            Repo::Other(_) => "[O]",
            Repo::Local => "[L]",
        }
    }

    /// Human readable repository label.
    pub fn label(&self) -> String {
        match self {
            Repo::Fedora => "fedora".into(),
            Repo::Updates => "updates".into(),
            Repo::Testing => "updates-testing".into(),
            Repo::Other(name) => name.clone(),
            Repo::Local => "local (not in any repository)".into(),
        }
    }
}

/// A unified view of an rpm package for display.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Package {
    pub name: String,
    /// Latest available `[epoch:]version-release` (or the installed one for local packages).
    pub version: String,
    pub arch: String,
    /// One-line summary.
    pub description: String,
    /// Multi-line package description.
    pub long_description: String,
    pub url: String,
    pub license: String,
    /// Source package name.
    pub source: String,
    pub packager: String,
    pub repo: Repo,
    pub download_size: u64,
    pub installed_size: u64,
    pub installed: bool,
    pub installed_version: Option<String>,
    /// Repository the installed package came from.
    pub installed_from: String,
    /// dnf install reason, e.g. `User`, `Dependency`, `Group`.
    pub reason: String,
    pub upgradable: bool,
    /// Explicitly installed (dnf's "user-installed": reason User, External User or Group).
    pub explicit: bool,
    /// Looks like a terminal user interface application (see [`crate::tui`]).
    pub tui: bool,
}

/// How the package list is sorted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortMode {
    #[default]
    None,
    Size,
    Name,
}

impl SortMode {
    pub fn next(self) -> SortMode {
        match self {
            SortMode::None => SortMode::Size,
            SortMode::Size => SortMode::Name,
            SortMode::Name => SortMode::None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            SortMode::None => "None",
            SortMode::Size => "Size",
            SortMode::Name => "Name",
        }
    }
}

/// Active package filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Filter {
    #[default]
    None,
    Installed,
    Upgradable,
    UserInstalled,
    Official,
    ThirdParty,
    Tui,
}

impl Filter {
    pub fn matches(self, pkg: &Package) -> bool {
        match self {
            Filter::None => true,
            Filter::Installed => pkg.installed,
            Filter::Upgradable => pkg.installed && pkg.upgradable,
            Filter::UserInstalled => pkg.installed && pkg.explicit,
            Filter::Official => pkg.repo.is_official(),
            Filter::ThirdParty => matches!(pkg.repo, Repo::Other(_)),
            Filter::Tui => pkg.tui,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Filter::None => "All",
            Filter::Installed => "Installed",
            Filter::Upgradable => "Upgradable",
            Filter::UserInstalled => "User-installed",
            Filter::Official => "Fedora",
            Filter::ThirdParty => "Third-party",
            Filter::Tui => "TUI",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repo_from_repoid() {
        assert_eq!(Repo::from_repoid("fedora"), Repo::Fedora);
        assert_eq!(Repo::from_repoid("updates"), Repo::Updates);
        assert_eq!(Repo::from_repoid("updates-testing"), Repo::Testing);
        assert_eq!(
            Repo::from_repoid("copr:copr.fedorainfracloud.org:varlad:zellij"),
            Repo::Other("copr:copr.fedorainfracloud.org:varlad:zellij".into())
        );
        assert_eq!(Repo::from_repoid("@System"), Repo::Local);
        assert_eq!(Repo::from_repoid("@commandline"), Repo::Local);
        assert_eq!(Repo::from_repoid(""), Repo::Local);
    }

    #[test]
    fn official_repos() {
        assert!(Repo::Fedora.is_official());
        assert!(Repo::Updates.is_official());
        assert!(Repo::Testing.is_official());
        assert!(!Repo::Other("rpmfusion-free".into()).is_official());
        assert!(!Repo::Local.is_official());
    }

    #[test]
    fn repo_tags_and_labels() {
        assert_eq!(Repo::Fedora.tag(), "[F]");
        assert_eq!(Repo::Updates.tag(), "[U]");
        assert_eq!(Repo::Testing.tag(), "[T]");
        assert_eq!(Repo::Other("x".into()).tag(), "[O]");
        assert_eq!(Repo::Local.tag(), "[L]");
        assert_eq!(Repo::Fedora.label(), "fedora");
        assert_eq!(Repo::Testing.label(), "updates-testing");
        assert_eq!(Repo::Other("custom".into()).label(), "custom");
        assert_eq!(Repo::Local.label(), "local (not in any repository)");
    }

    #[test]
    fn sort_mode_cycles() {
        assert_eq!(SortMode::None.next(), SortMode::Size);
        assert_eq!(SortMode::Size.next(), SortMode::Name);
        assert_eq!(SortMode::Name.next(), SortMode::None);
        assert_eq!(SortMode::Size.label(), "Size");
        assert_eq!(SortMode::None.label(), "None");
        assert_eq!(SortMode::Name.label(), "Name");
    }

    fn pkg() -> Package {
        Package {
            name: "x".into(),
            repo: Repo::Fedora,
            ..Default::default()
        }
    }

    #[test]
    fn filter_none_matches_everything() {
        assert!(Filter::None.matches(&pkg()));
    }

    #[test]
    fn filter_installed() {
        let mut p = pkg();
        assert!(!Filter::Installed.matches(&p));
        p.installed = true;
        assert!(Filter::Installed.matches(&p));
    }

    #[test]
    fn filter_upgradable_requires_installed() {
        let mut p = pkg();
        p.upgradable = true;
        assert!(!Filter::Upgradable.matches(&p));
        p.installed = true;
        assert!(Filter::Upgradable.matches(&p));
    }

    #[test]
    fn filter_user_installed_requires_explicit_and_installed() {
        let mut p = pkg();
        p.explicit = true;
        assert!(!Filter::UserInstalled.matches(&p));
        p.installed = true;
        assert!(Filter::UserInstalled.matches(&p));
    }

    #[test]
    fn filter_by_repo() {
        let mut p = pkg();
        assert!(Filter::Official.matches(&p));
        assert!(!Filter::ThirdParty.matches(&p));
        p.repo = Repo::Updates;
        assert!(Filter::Official.matches(&p));
        p.repo = Repo::Other("rpmfusion-free".into());
        assert!(Filter::ThirdParty.matches(&p));
        assert!(!Filter::Official.matches(&p));
        p.repo = Repo::Local;
        assert!(!Filter::ThirdParty.matches(&p));
        assert!(!Filter::Official.matches(&p));
    }

    #[test]
    fn filter_tui() {
        let mut p = pkg();
        assert!(!Filter::Tui.matches(&p));
        p.tui = true;
        assert!(Filter::Tui.matches(&p));
    }

    #[test]
    fn filter_labels() {
        assert_eq!(Filter::None.label(), "All");
        assert_eq!(Filter::Installed.label(), "Installed");
        assert_eq!(Filter::Upgradable.label(), "Upgradable");
        assert_eq!(Filter::UserInstalled.label(), "User-installed");
        assert_eq!(Filter::Official.label(), "Fedora");
        assert_eq!(Filter::ThirdParty.label(), "Third-party");
        assert_eq!(Filter::Tui.label(), "TUI");
    }
}

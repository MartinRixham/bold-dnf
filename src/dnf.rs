//! dnf command construction, privilege handling and catalog loading.

use anyhow::{Context, Result};

use crate::advisory::{self, Vulnerability};
use crate::catalog::{self, QueryRecord};
use crate::exec::Runner;
use crate::models::Package;

/// How privileged dnf commands are executed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Privilege {
    Root,
    Sudo,
    Doas,
    Unavailable,
}

impl Privilege {
    /// Picks a privilege strategy. sudo is preferred as it is Fedora's default.
    pub fn detect(uid: u32, has_program: impl Fn(&str) -> bool) -> Privilege {
        if uid == 0 {
            Privilege::Root
        } else if has_program("sudo") {
            Privilege::Sudo
        } else if has_program("doas") {
            Privilege::Doas
        } else {
            Privilege::Unavailable
        }
    }

    fn tool(&self) -> Option<&'static str> {
        match self {
            Privilege::Sudo => Some("sudo"),
            Privilege::Doas => Some("doas"),
            Privilege::Root | Privilege::Unavailable => None,
        }
    }

    /// Prefixes a command with the escalation tool. Non-interactive mode passes `-n`
    /// so the tool fails instead of prompting for a password.
    pub fn wrap(&self, argv: Vec<String>, interactive: bool) -> Vec<String> {
        let Some(tool) = self.tool() else {
            return argv;
        };
        let mut wrapped = vec![tool.to_string()];
        if !interactive {
            wrapped.push("-n".into());
        }
        wrapped.extend(argv);
        wrapped
    }

    /// Command that succeeds only if privileged commands can run without a prompt.
    pub fn check_argv(&self) -> Option<Vec<String>> {
        self.tool()
            .map(|tool| vec![tool.into(), "-n".into(), "true".into()])
    }
}

/// The current effective user id.
pub fn current_uid() -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(u32::MAX)
}

/// True if `program` is found in PATH.
pub fn has_program(program: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| {
        std::fs::metadata(dir.join(program))
            .map(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    })
}

/// The rpm architecture name of the machine bdnf was built for.
pub fn native_arch() -> &'static str {
    match std::env::consts::ARCH {
        "x86" => "i686",
        "powerpc64" => "ppc64le",
        "arm" => "armv7hl",
        arch => arch,
    }
}

/// A package operation that modifies the system.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Operation {
    Install(String),
    Remove(String),
    Upgrade(String),
    UpgradeAll,
    UpdateIndex,
}

impl Operation {
    /// The dnf command line for this operation (without privilege escalation).
    pub fn argv(&self) -> Vec<String> {
        let mut argv = vec!["dnf".to_string()];
        let rest: Vec<&str> = match self {
            Operation::Install(name) => vec!["install", "-y", name],
            Operation::Remove(name) => vec!["remove", "-y", name],
            Operation::Upgrade(name) => vec!["upgrade", "-y", name],
            Operation::UpgradeAll => vec!["upgrade", "-y"],
            Operation::UpdateIndex => vec!["makecache", "--refresh"],
        };
        argv.extend(rest.into_iter().map(String::from));
        argv
    }

    /// Present participle, e.g. "Installing".
    pub fn verb(&self) -> &'static str {
        match self {
            Operation::Install(_) => "Installing",
            Operation::Remove(_) => "Removing",
            Operation::Upgrade(_) | Operation::UpgradeAll => "Upgrading",
            Operation::UpdateIndex => "Updating",
        }
    }

    /// Past tense, e.g. "Installed".
    pub fn past(&self) -> &'static str {
        match self {
            Operation::Install(_) => "Installed",
            Operation::Remove(_) => "Removed",
            Operation::Upgrade(_) | Operation::UpgradeAll => "Upgraded",
            Operation::UpdateIndex => "Updated",
        }
    }

    /// What the operation acts on, e.g. a package name.
    pub fn subject(&self) -> String {
        match self {
            Operation::Install(name) | Operation::Remove(name) | Operation::Upgrade(name) => {
                name.clone()
            }
            Operation::UpgradeAll => "all packages".into(),
            Operation::UpdateIndex => "package metadata".into(),
        }
    }
}

/// Short dnf version string, e.g. `dnf5 5.4.9.0`.
pub fn dnf_version(runner: &dyn Runner) -> Result<String> {
    let out = runner.capture(&["dnf".to_string(), "--version".to_string()])?;
    let first = out.lines().next().unwrap_or_default().trim();
    anyhow::ensure!(
        first.starts_with("dnf5 "),
        "bdnf requires dnf5 (found {first:?})"
    );
    Ok(first.replacen(" version", "", 1))
}

/// Runs a read-only dnf command, preferring the metadata cache (`-C`) and falling back to
/// letting dnf refresh metadata when the cache is missing (error or no output).
fn query_dnf(runner: &dyn Runner, args: &[&str], may_be_empty: bool) -> Result<String> {
    let argv = |cached: bool| {
        let mut argv = vec!["dnf", "-q"];
        if cached {
            argv.push("-C");
        }
        argv.extend(args);
        argv.into_iter().map(String::from).collect::<Vec<String>>()
    };
    match runner.capture(&argv(true)) {
        Ok(out) if may_be_empty || !out.trim().is_empty() => Ok(out),
        _ => runner.capture(&argv(false)),
    }
}

fn repoquery(runner: &dyn Runner, extra: &[&str], may_be_empty: bool) -> Result<Vec<QueryRecord>> {
    let qf = catalog::query_format();
    let mut args = vec!["repoquery", "--queryformat", qf.as_str()];
    args.extend(extra);
    catalog::parse_records(&query_dnf(runner, &args, may_be_empty)?)
}

fn join<T>(result: std::thread::Result<Result<T>>) -> Result<T> {
    result.unwrap_or_else(|_| Err(anyhow::anyhow!("dnf query thread panicked")))
}

/// Loads the full package catalog using `dnf repoquery`. The three queries run in parallel.
pub fn load_catalog(runner: &dyn Runner) -> Result<Vec<Package>> {
    let arch = native_arch();
    let arches = format!("{arch},noarch");
    let (available, installed, upgradable) = std::thread::scope(|s| {
        let available = s.spawn(|| {
            repoquery(
                runner,
                &["--available", "--latest-limit", "1", "--arch", &arches],
                false,
            )
            .context("failed to query available packages")
        });
        let installed = s.spawn(|| {
            repoquery(runner, &["--installed"], true).context("failed to query installed packages")
        });
        let upgradable = s.spawn(|| {
            query_dnf(
                runner,
                &["repoquery", "--upgrades", "--queryformat", "%{name}\n"],
                true,
            )
            .map(|out| catalog::parse_names(&out))
            .context("failed to query upgradable packages")
        });
        (
            join(available.join()),
            join(installed.join()),
            join(upgradable.join()),
        )
    });
    Ok(catalog::merge(available?, installed?, &upgradable?, arch))
}

/// Names of the packages providing the requirements of `pkg` (installed build if installed).
pub fn load_dependencies(runner: &dyn Runner, pkg: &Package) -> Result<Vec<String>> {
    let mut args = vec![
        "repoquery",
        "--providers-of=requires",
        "--queryformat",
        "%{name}\n",
    ];
    let arch = format!("{},noarch", native_arch());
    if pkg.installed {
        args.push("--installed");
    } else {
        args.extend(["--available", "--latest-limit", "1", "--arch", &arch]);
    }
    args.push(&pkg.name);
    let out = query_dnf(runner, &args, true)?;
    let mut names: Vec<String> = catalog::parse_names(&out)
        .into_iter()
        .filter(|n| n != &pkg.name)
        .collect();
    names.sort();
    Ok(names)
}

/// Security advisories that fix the installed version of `pkg`.
pub fn scan_package(runner: &dyn Runner, pkg: &Package) -> Result<Vec<Vulnerability>> {
    let installed = pkg
        .installed_version
        .as_deref()
        .context("only installed packages can be scanned")?;
    let contains = format!("--contains-pkgs={}", pkg.name);
    let out = query_dnf(
        runner,
        &[
            "advisory",
            "info",
            "--all",
            "--security",
            &contains,
            "--json",
        ],
        true,
    )?;
    let advisories = advisory::parse(&out).context("invalid advisory data from dnf")?;
    Ok(advisory::vulnerabilities(
        &advisories,
        &pkg.name,
        &pkg.arch,
        installed,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn v(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn detect_root() {
        assert_eq!(Privilege::detect(0, |_| true), Privilege::Root);
    }

    #[test]
    fn detect_prefers_sudo() {
        assert_eq!(Privilege::detect(1000, |_| true), Privilege::Sudo);
        assert_eq!(Privilege::detect(1000, |p| p == "doas"), Privilege::Doas);
        assert_eq!(Privilege::detect(1000, |_| false), Privilege::Unavailable);
    }

    #[test]
    fn wrap_commands() {
        let cmd = v(&["dnf", "install", "-y", "curl"]);
        assert_eq!(Privilege::Root.wrap(cmd.clone(), false), cmd);
        assert_eq!(
            Privilege::Sudo.wrap(cmd.clone(), false),
            v(&["sudo", "-n", "dnf", "install", "-y", "curl"])
        );
        assert_eq!(
            Privilege::Doas.wrap(cmd.clone(), false),
            v(&["doas", "-n", "dnf", "install", "-y", "curl"])
        );
        assert_eq!(
            Privilege::Sudo.wrap(cmd.clone(), true),
            v(&["sudo", "dnf", "install", "-y", "curl"])
        );
        assert_eq!(Privilege::Unavailable.wrap(cmd.clone(), false), cmd);
    }

    #[test]
    fn check_argv() {
        assert_eq!(Privilege::Root.check_argv(), None);
        assert_eq!(Privilege::Unavailable.check_argv(), None);
        assert_eq!(
            Privilege::Sudo.check_argv(),
            Some(v(&["sudo", "-n", "true"]))
        );
        assert_eq!(
            Privilege::Doas.check_argv(),
            Some(v(&["doas", "-n", "true"]))
        );
    }

    #[test]
    fn current_uid_matches_id_command() {
        let out = std::process::Command::new("id").arg("-u").output().unwrap();
        let expected: u32 = String::from_utf8_lossy(&out.stdout).trim().parse().unwrap();
        assert_eq!(current_uid(), expected);
    }

    #[test]
    fn has_program_searches_path() {
        assert!(has_program("sh"));
        assert!(!has_program("definitely-not-a-real-program-bdnf"));
    }

    #[test]
    fn native_arch_is_rpm_name() {
        let arch = native_arch();
        assert!(!arch.is_empty());
        assert_ne!(arch, "x86");
        assert_ne!(arch, "powerpc64");
    }

    #[test]
    fn operation_argv() {
        assert_eq!(
            Operation::Install("curl".into()).argv(),
            v(&["dnf", "install", "-y", "curl"])
        );
        assert_eq!(
            Operation::Remove("curl".into()).argv(),
            v(&["dnf", "remove", "-y", "curl"])
        );
        assert_eq!(
            Operation::Upgrade("curl".into()).argv(),
            v(&["dnf", "upgrade", "-y", "curl"])
        );
        assert_eq!(Operation::UpgradeAll.argv(), v(&["dnf", "upgrade", "-y"]));
        assert_eq!(
            Operation::UpdateIndex.argv(),
            v(&["dnf", "makecache", "--refresh"])
        );
    }

    #[test]
    fn operation_labels() {
        let i = Operation::Install("curl".into());
        assert_eq!(
            (i.verb(), i.past(), i.subject().as_str()),
            ("Installing", "Installed", "curl")
        );
        let r = Operation::Remove("curl".into());
        assert_eq!((r.verb(), r.past()), ("Removing", "Removed"));
        let u = Operation::Upgrade("curl".into());
        assert_eq!((u.verb(), u.past()), ("Upgrading", "Upgraded"));
        let a = Operation::UpgradeAll;
        assert_eq!(
            (a.verb(), a.past(), a.subject().as_str()),
            ("Upgrading", "Upgraded", "all packages")
        );
        let x = Operation::UpdateIndex;
        assert_eq!(
            (x.verb(), x.past(), x.subject().as_str()),
            ("Updating", "Updated", "package metadata")
        );
    }

    fn rec(fields: &[&str]) -> String {
        let mut f: Vec<&str> = fields.to_vec();
        f.resize(catalog::FIELDS.len(), "");
        format!("{}\u{1e}\n", f.join("\u{1f}"))
    }

    /// Fake runner returning canned output depending on the argv.
    struct FakeRunner {
        calls: Mutex<Vec<Vec<String>>>,
        /// When set, cache-only (`-C`) queries fail.
        no_cache: bool,
    }

    impl FakeRunner {
        fn new() -> Self {
            FakeRunner {
                calls: Mutex::new(Vec::new()),
                no_cache: false,
            }
        }
    }

    impl Runner for FakeRunner {
        fn capture(&self, argv: &[String]) -> Result<String> {
            self.calls.lock().unwrap().push(argv.to_vec());
            let has = |flag: &str| argv.iter().any(|a| a == flag);
            if self.no_cache && has("-C") {
                anyhow::bail!("Cache-only enabled but no cache");
            }
            Ok(if has("--version") {
                "dnf5 version 5.4.9.0\ndnf5 plugin API version 2.0\n".into()
            } else if has("--installed") && has("--providers-of=requires") {
                "glibc\nncurses-libs\nglibc\nhtop\n".into()
            } else if has("--installed") {
                rec(&["curl", "8.0-1.fc45", "x86_64", "@System", "User", "fedora"])
                    + &rec(&[
                        "local",
                        "1-1",
                        "x86_64",
                        "@System",
                        "Dependency",
                        "@commandline",
                    ])
            } else if has("--upgrades") {
                "curl\n".into()
            } else if has("advisory") {
                r#"[{"Name":"FEDORA-1","Severity":"Important",
                     "references":[{"Title":"CVE-2026-0001 curl: bad","Id":"1","Type":"bugzilla"}],
                     "collections":{"packages":["curl-8.1-1.fc45.x86_64"]}}]"#
                    .into()
            } else {
                rec(&["curl", "8.1-1.fc45", "x86_64", "updates"])
                    + &rec(&["zsh", "5.9-1.fc45", "x86_64", "fedora"])
            })
        }
    }

    #[test]
    fn dnf_version_is_shortened() {
        assert_eq!(dnf_version(&FakeRunner::new()).unwrap(), "dnf5 5.4.9.0");
    }

    #[test]
    fn dnf4_is_rejected() {
        struct Dnf4;
        impl Runner for Dnf4 {
            fn capture(&self, _: &[String]) -> Result<String> {
                Ok("4.21.1\n  Installed: dnf-0:4.21.1\n".into())
            }
        }
        assert!(dnf_version(&Dnf4).is_err());
    }

    #[test]
    fn load_catalog_merges_queries() {
        let pkgs = load_catalog(&FakeRunner::new()).unwrap();
        let names: Vec<&str> = pkgs.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, vec!["curl", "local", "zsh"]);
        let curl = &pkgs[0];
        assert!(curl.installed && curl.upgradable && curl.explicit);
        assert_eq!(curl.installed_version.as_deref(), Some("8.0-1.fc45"));
        assert!(!pkgs[1].explicit);
        assert!(!pkgs[2].installed);
    }

    #[test]
    fn load_catalog_uses_cached_repoqueries() {
        let runner = FakeRunner::new();
        load_catalog(&runner).unwrap();
        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 3);
        for call in calls.iter() {
            assert_eq!(&call[..4], &v(&["dnf", "-q", "-C", "repoquery"]));
        }
        let available = calls
            .iter()
            .find(|c| c.contains(&"--available".into()))
            .unwrap();
        assert!(available.windows(2).any(|w| w == ["--latest-limit", "1"]));
        assert!(
            available
                .windows(2)
                .any(|w| w[0] == "--queryformat" && w[1] == catalog::query_format())
        );
    }

    #[test]
    fn load_catalog_falls_back_without_cache() {
        let runner = FakeRunner {
            no_cache: true,
            ..FakeRunner::new()
        };
        assert_eq!(load_catalog(&runner).unwrap().len(), 3);
        let calls = runner.calls.lock().unwrap();
        assert_eq!(calls.len(), 6);
        assert!(calls.iter().any(|c| !c.contains(&"-C".to_string())));
    }

    #[test]
    fn dependencies_are_sorted_unique_and_exclude_self() {
        let pkg = Package {
            name: "htop".into(),
            installed: true,
            ..Default::default()
        };
        assert_eq!(
            load_dependencies(&FakeRunner::new(), &pkg).unwrap(),
            vec!["glibc", "ncurses-libs"]
        );
    }

    #[test]
    fn scan_reports_advisories_for_installed_version() {
        let mut pkg = Package {
            name: "curl".into(),
            arch: "x86_64".into(),
            installed: true,
            installed_version: Some("8.0-1.fc45".into()),
            ..Default::default()
        };
        let runner = FakeRunner::new();
        let v = scan_package(&runner, &pkg).unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].id, "CVE-2026-0001");
        assert_eq!(v[0].fixed_in, "8.1-1.fc45");
        let call = runner.calls.lock().unwrap().last().unwrap().clone();
        assert!(call.contains(&"--contains-pkgs=curl".to_string()));
        assert!(call.contains(&"--security".to_string()));

        pkg.installed_version = Some("8.1-1.fc45".into());
        assert!(scan_package(&runner, &pkg).unwrap().is_empty());
    }

    #[test]
    fn scan_requires_installed_package() {
        let pkg = Package {
            name: "curl".into(),
            ..Default::default()
        };
        assert!(scan_package(&FakeRunner::new(), &pkg).is_err());
    }
}

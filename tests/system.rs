//! Integration tests against the real dnf installation (skipped where dnf5 is absent).

use bdnf::dnf::{self, has_program};
use bdnf::exec::SystemRunner;

fn have_dnf5() -> bool {
    has_program("dnf") && dnf::dnf_version(&SystemRunner).is_ok()
}

#[test]
fn loads_real_catalog() {
    if !have_dnf5() {
        eprintln!("dnf5 not available; skipping");
        return;
    }
    let pkgs = dnf::load_catalog(&SystemRunner).expect("catalog loads");
    assert!(!pkgs.is_empty());
    let installed: Vec<_> = pkgs.iter().filter(|p| p.installed).collect();
    assert!(!installed.is_empty(), "some packages are installed");
    assert!(installed.iter().all(|p| p.installed_version.is_some()));
    assert!(installed.iter().all(|p| !p.reason.is_empty()));
    // dnf itself must be installed for this test to run at all.
    let dnf5 = pkgs
        .iter()
        .find(|p| p.name == "dnf5")
        .expect("dnf5 present");
    assert!(dnf5.installed);
    assert!(!dnf5.description.is_empty());
    // Package names are unique.
    let mut names: Vec<&str> = pkgs.iter().map(|p| p.name.as_str()).collect();
    names.dedup();
    assert_eq!(names.len(), pkgs.len());
}

#[test]
fn loads_real_dependencies() {
    if !have_dnf5() {
        return;
    }
    let pkgs = dnf::load_catalog(&SystemRunner).unwrap();
    let dnf5 = pkgs.iter().find(|p| p.name == "dnf5").unwrap();
    let deps = dnf::load_dependencies(&SystemRunner, dnf5).unwrap();
    assert!(deps.iter().any(|d| d == "glibc"), "{deps:?}");
}

#[test]
fn scans_real_package() {
    if !have_dnf5() {
        return;
    }
    let pkgs = dnf::load_catalog(&SystemRunner).unwrap();
    let dnf5 = pkgs.iter().find(|p| p.name == "dnf5").unwrap();
    dnf::scan_package(&SystemRunner, dnf5).expect("advisory query works");
}

#[test]
fn reads_real_dnf_version() {
    if !have_dnf5() {
        return;
    }
    let v = dnf::dnf_version(&SystemRunner).unwrap();
    assert!(v.starts_with("dnf5 "), "{v}");
}

#[test]
fn binary_prints_version() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_bdnf"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim(),
        format!("Bold DNF {}", env!("CARGO_PKG_VERSION"))
    );
}

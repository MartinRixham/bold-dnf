//! RPM version comparison (`rpmvercmp`) and EVR / NEVRA helpers.

use std::cmp::Ordering;

/// Compares two version (or release) strings using rpm's `rpmvercmp` algorithm,
/// including `~` (sorts before anything) and `^` (sorts after the base, before more text).
pub fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let (a, b) = (a.as_bytes(), b.as_bytes());
    let (mut i, mut j) = (0, 0);
    let separator = |c: u8| !c.is_ascii_alphanumeric() && c != b'~' && c != b'^';
    loop {
        while i < a.len() && separator(a[i]) {
            i += 1;
        }
        while j < b.len() && separator(b[j]) {
            j += 1;
        }
        let (ac, bc) = (a.get(i).copied(), b.get(j).copied());

        if ac == Some(b'~') || bc == Some(b'~') {
            if ac != Some(b'~') {
                return Ordering::Greater;
            }
            if bc != Some(b'~') {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }

        if ac == Some(b'^') || bc == Some(b'^') {
            match (ac, bc) {
                (None, _) => return Ordering::Less,
                (_, None) => return Ordering::Greater,
                (Some(x), _) if x != b'^' => return Ordering::Greater,
                (_, Some(y)) if y != b'^' => return Ordering::Less,
                _ => {}
            }
            i += 1;
            j += 1;
            continue;
        }

        let (Some(ac), Some(_)) = (ac, bc) else {
            break;
        };

        let numeric = ac.is_ascii_digit();
        let class = |c: u8| {
            if numeric {
                c.is_ascii_digit()
            } else {
                c.is_ascii_alphabetic()
            }
        };
        let (si, sj) = (i, j);
        while i < a.len() && class(a[i]) {
            i += 1;
        }
        while j < b.len() && class(b[j]) {
            j += 1;
        }
        let (sa, sb) = (&a[si..i], &b[sj..j]);
        if sb.is_empty() {
            // Segments of different types: numeric is newer than alpha.
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let ord = if numeric {
            let trim = |s: &[u8]| {
                let start = s.iter().position(|&c| c != b'0').unwrap_or(s.len());
                s[start..].to_vec()
            };
            let (sa, sb) = (trim(sa), trim(sb));
            sa.len().cmp(&sb.len()).then_with(|| sa.cmp(&sb))
        } else {
            sa.cmp(sb)
        };
        if ord != Ordering::Equal {
            return ord;
        }
    }
    match (i >= a.len(), j >= b.len()) {
        (true, true) => Ordering::Equal,
        (true, false) => Ordering::Less,
        _ => Ordering::Greater,
    }
}

/// An `[epoch:]version[-release]` triple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evr<'a> {
    pub epoch: u64,
    pub version: &'a str,
    pub release: Option<&'a str>,
}

impl<'a> Evr<'a> {
    pub fn parse(evr: &'a str) -> Evr<'a> {
        let (epoch, rest) = match evr.split_once(':') {
            Some((e, rest)) if e.chars().all(|c| c.is_ascii_digit()) => {
                (e.parse().unwrap_or(0), rest)
            }
            _ => (0, evr),
        };
        let (version, release) = match rest.rsplit_once('-') {
            Some((v, r)) => (v, Some(r)),
            None => (rest, None),
        };
        Evr {
            epoch,
            version,
            release,
        }
    }
}

/// Compares two EVR strings like rpm does. A missing release matches any release.
pub fn compare(a: &str, b: &str) -> Ordering {
    let (a, b) = (Evr::parse(a), Evr::parse(b));
    a.epoch
        .cmp(&b.epoch)
        .then_with(|| rpmvercmp(a.version, b.version))
        .then_with(|| match (a.release, b.release) {
            (Some(x), Some(y)) => rpmvercmp(x, y),
            _ => Ordering::Equal,
        })
}

/// A parsed `name-[epoch:]version-release.arch` string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nevra {
    pub name: String,
    pub evr: String,
    pub arch: String,
}

impl Nevra {
    pub fn parse(nevra: &str) -> Option<Nevra> {
        let (rest, arch) = nevra.rsplit_once('.')?;
        let (rest, release) = rest.rsplit_once('-')?;
        let (name, version) = rest.rsplit_once('-')?;
        if name.is_empty() || version.is_empty() || release.is_empty() || arch.is_empty() {
            return None;
        }
        Some(Nevra {
            name: name.into(),
            evr: format!("{version}-{release}"),
            arch: arch.into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering::*;

    #[test]
    fn rpmvercmp_basics() {
        assert_eq!(rpmvercmp("1.0", "1.0"), Equal);
        assert_eq!(rpmvercmp("1.0", "2.0"), Less);
        assert_eq!(rpmvercmp("2.0.1", "2.0"), Greater);
        assert_eq!(rpmvercmp("1.10", "1.9"), Greater);
        assert_eq!(rpmvercmp("1.05", "1.5"), Equal);
        assert_eq!(rpmvercmp("1.0a", "1.0"), Greater);
        assert_eq!(rpmvercmp("a", "1"), Less);
        assert_eq!(rpmvercmp("1", "a"), Greater);
        assert_eq!(rpmvercmp("1.0_1", "1.0.1"), Equal);
        assert_eq!(rpmvercmp("fc45", "fc44"), Greater);
    }

    #[test]
    fn rpmvercmp_tilde_sorts_before_release() {
        assert_eq!(rpmvercmp("1.0~rc1", "1.0"), Less);
        assert_eq!(rpmvercmp("1.0~rc1", "1.0~rc2"), Less);
        assert_eq!(rpmvercmp("1.0~~", "1.0~"), Less);
    }

    #[test]
    fn rpmvercmp_caret_sorts_after_base() {
        assert_eq!(rpmvercmp("1.0^git1", "1.0"), Greater);
        assert_eq!(rpmvercmp("1.0^git1", "1.0.1"), Less);
        assert_eq!(rpmvercmp("1.0^git1", "1.0^git2"), Less);
        assert_eq!(rpmvercmp("1.0^", "1.0~"), Greater);
    }

    #[test]
    fn evr_parsing() {
        assert_eq!(
            Evr::parse("1:25.0.5-1.1.fc45"),
            Evr {
                epoch: 1,
                version: "25.0.5",
                release: Some("1.1.fc45")
            }
        );
        assert_eq!(
            Evr::parse("3.5"),
            Evr {
                epoch: 0,
                version: "3.5",
                release: None
            }
        );
    }

    #[test]
    fn evr_comparison() {
        assert_eq!(compare("1.0-1.fc45", "1.0-2.fc45"), Less);
        assert_eq!(compare("1:1.0-1", "2.0-1"), Greater);
        assert_eq!(compare("0:2.0-1", "2.0-1"), Equal);
        assert_eq!(compare("7.2.6-1.fc45", "7.2.5-3.fc45"), Greater);
        assert_eq!(compare("2.0", "2.0-5"), Equal);
    }

    #[test]
    fn nevra_parsing() {
        assert_eq!(
            Nevra::parse("java-25-openjdk-1:25.0.5.1.2-1.1.fc45.x86_64"),
            Some(Nevra {
                name: "java-25-openjdk".into(),
                evr: "1:25.0.5.1.2-1.1.fc45".into(),
                arch: "x86_64".into()
            })
        );
        assert_eq!(Nevra::parse("bear-4.2.4-1.fc45.src").unwrap().arch, "src");
        assert_eq!(Nevra::parse("garbage"), None);
    }
}

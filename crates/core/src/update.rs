// SPDX-License-Identifier: GPL-3.0-or-later
//! The look for a newer version: one request to GitHub for the project's latest release.
//!
//! `https://github.com/<project>/releases/latest` answers with a redirect to the release's page, whose address ends
//! in the version's tag. That is all that is read: no body, no API with a request limit per address, and nothing
//! about this installation is sent but the app's version in the User-Agent. Drafts and pre-releases are never
//! "latest". Nothing is downloaded or installed: the user gets the release's page and installs the package the way
//! the first one was installed.

use crate::tls;
use std::fmt;

/// The project's pages on GitHub.
const PROJECT: &str = "https://github.com/makerspace-darmstadt/GateLink-VPN";

/// A released version, `major.minor.patch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u64, pub u64, pub u64);

impl Version {
    /// The version this program was built as.
    pub fn current() -> Self {
        env!("CARGO_PKG_VERSION")
            .parse()
            .expect("the crate's version is major.minor.patch")
    }
}

impl std::str::FromStr for Version {
    type Err = String;

    /// Three numbers of digits only, as the release workflow's tags have them.
    fn from_str(s: &str) -> Result<Self, String> {
        let mut parts = s.split('.').map(|p| {
            let digits = !p.is_empty() && p.len() <= 9 && p.bytes().all(|b| b.is_ascii_digit());
            digits.then(|| p.parse::<u64>().ok()).flatten()
        });
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(Some(a)), Some(Some(b)), Some(Some(c)), None) => Ok(Version(a, b, c)),
            _ => Err(format!("not a version: {s:?}")),
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// A release that is newer than this program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
}

impl Release {
    /// The release's page, with its packages and what changed. Built from the version, not taken from the answer:
    /// the browser is only ever sent to the project's own pages.
    pub fn page(&self) -> String {
        format!("{PROJECT}/releases/tag/v{}", self.version)
    }
}

/// The version a redirect to `location` names, when it goes to one of the project's releases.
fn released(location: &str) -> Option<Version> {
    location
        .strip_prefix(PROJECT)?
        .strip_prefix("/releases/tag/v")?
        .parse()
        .ok()
}

/// What the answer to the request for the latest release says about `current`: the newer release, or none.
fn newer(answer: &tls::Answer, current: Version) -> Result<Option<Release>, String> {
    let location = answer.header("location").unwrap_or_default();
    match released(location) {
        Some(version) if (300..400).contains(&answer.status) => {
            Ok((version > current).then_some(Release { version }))
        }
        _ => Err(format!(
            "GitHub didn't name a release (HTTP {})",
            answer.status
        )),
    }
}

/// Ask GitHub for the latest release: the one that is newer than this program, or none. Takes as long as the
/// network does (up to the timeouts in `tls`): call it off the thread that draws.
pub fn check() -> Result<Option<Release>, String> {
    let current = Version::current();
    let answer = tls::https_get(
        &format!("{PROJECT}/releases/latest"),
        &format!("gatelinkvpn/{current}"),
    )
    .map_err(|e| e.to_string())?;
    newer(&answer, current)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: u16, location: Option<&str>) -> tls::Answer {
        tls::Answer {
            status,
            headers: location
                .map(|l| ("Location".to_owned(), l.to_owned()))
                .into_iter()
                .collect(),
        }
    }

    #[test]
    fn versions_are_three_numbers_and_compare_as_numbers() {
        assert_eq!("1.2.3".parse(), Ok(Version(1, 2, 3)));
        assert!(Version(0, 10, 0) > Version(0, 9, 9));
        assert!(Version(1, 0, 0) > Version(0, 99, 99));
        for bad in [
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "1.2.-3",
            "1.2.+3",
            "v1.2.3",
            "1.2.3-rc1",
            "1..3",
            "1.2.3 ",
            "1.2.99999999999999999999",
        ] {
            assert!(bad.parse::<Version>().is_err(), "{bad:?}");
        }
        assert_eq!(Version(1, 2, 3).to_string(), "1.2.3");
        Version::current(); // parses
    }

    #[test]
    fn only_a_newer_release_of_this_project_is_news() {
        let at = |v: &str| answer(302, Some(&format!("{PROJECT}/releases/tag/v{v}")));
        let current = Version(0, 2, 1);
        let found = newer(&at("0.3.0"), current).unwrap().unwrap();
        assert_eq!(found.version, Version(0, 3, 0));
        assert_eq!(
            found.page(),
            "https://github.com/makerspace-darmstadt/GateLink-VPN/releases/tag/v0.3.0"
        );
        assert_eq!(newer(&at("0.2.1"), current), Ok(None), "the same");
        assert_eq!(newer(&at("0.1.0"), current), Ok(None), "an older one");
    }

    #[test]
    fn any_other_answer_is_an_error() {
        let current = Version(0, 2, 1);
        for a in [
            // no release yet: GitHub sends the list
            answer(302, Some(&format!("{PROJECT}/releases"))),
            answer(302, Some("https://example.com/releases/tag/v9.9.9")),
            answer(
                302,
                Some(
                    "https://github.com/makerspace-darmstadt/GateLink-VPN-fork/releases/tag/v9.9.9",
                ),
            ),
            answer(302, Some(&format!("{PROJECT}/releases/tag/v9.9.9/../../x"))),
            answer(302, Some(&format!("{PROJECT}/releases/tag/nightly"))),
            answer(200, Some(&format!("{PROJECT}/releases/tag/v9.9.9"))),
            answer(404, None),
            answer(302, None),
        ] {
            assert!(newer(&a, current).is_err(), "{a:?}");
        }
    }

    /// Against GitHub itself: `cargo test -p gatelinkvpn-core lab_update -- --ignored --nocapture`.
    #[test]
    #[ignore = "asks github.com"]
    fn lab_update_check() {
        println!("{:?}", check());
    }
}

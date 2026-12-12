// SPDX-License-Identifier: GPL-3.0-or-later
//! Errors as the app shows them: rustc-style text in the log (`error: headline` / `note:` / `help:`), and a banner
//! with the same parts. One value, so the two can't drift. What the code has to tell apart is a variant of
//! `ConnectError`, never a piece of that text.

use std::fmt;

#[derive(Clone, Debug, PartialEq)]
pub struct Diag {
    pub level: String,
    pub headline: String,
    pub note: String,
    pub help: String,
}

/// Why a connection didn't come up. `Display` is the text for the log and the banner.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub enum ConnectError {
    /// a value the user enters in one field is missing: the banner has a button that goes there
    #[error("{}", .0.diag())]
    Missing(Fix),
    /// anything else, as the text to show: a diag, or a plain sentence
    #[error("{0}")]
    Other(String),
}

impl From<String> for ConnectError {
    fn from(text: String) -> Self {
        ConnectError::Other(text)
    }
}

/// What a connection can't do without, each entered in one field.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fix {
    Gateway,
    Psk,
    Credentials,
}

impl Fix {
    pub fn button(self) -> &'static str {
        match self {
            Fix::Gateway => "Enter Remote Gateway",
            Fix::Psk => "Enter Pre-shared Key",
            Fix::Credentials => "Enter Username and Password",
        }
    }

    /// The error for the missing value: why it's needed and where to enter it.
    fn diag(self) -> Diag {
        let (what, why, help) = match self {
            Fix::Gateway => (
                "a remote gateway",
                "it's the FortiGate's address",
                "enter it under Connection → Remote Gateway",
            ),
            Fix::Psk => (
                "a pre-shared key",
                "the FortiGate proves who it is with it, also when you sign in with SSO. Ask your administrator for it",
                "enter it under Connection → Pre-shared Key",
            ),
            Fix::Credentials => (
                "a username and password",
                "with SSO off, this connection signs in with them",
                "enter them under Sign-in, or turn on Single Sign On",
            ),
        };
        Diag::new("error", &format!("can't connect without {what}"), why, help)
    }
}

impl Diag {
    pub fn new(level: &str, headline: &str, note: &str, help: &str) -> Self {
        Self {
            level: level.into(),
            headline: headline.into(),
            note: note.into(),
            help: help.into(),
        }
    }

    /// One diag as `Display` writes it; None for anything else (several joined, or free text).
    pub fn parse(s: &str) -> Option<Self> {
        // split on \n only: lines() also drops a \r at the end of a line, so a note ending in \r didn't round-trip
        let mut lines = s.strip_suffix('\n').unwrap_or(s).split('\n');
        let (level, headline) = lines.next()?.split_once(": ")?;
        let note = lines.next()?.strip_prefix("  note: ")?;
        let help = lines.next()?.strip_prefix("  help: ")?;
        lines
            .next()
            .is_none()
            .then(|| Self::new(level, headline, note, help))
    }
}

/// `s` with its first letter upper case: a diag headline as a banner title.
pub fn capitalised(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

/// `s` capitalised and ending in a full stop: a diag note or help as a banner line.
pub fn sentence(s: &str) -> String {
    let s = capitalised(s.trim());
    if s.ends_with(['.', '!', '?']) {
        s
    } else {
        s + "."
    }
}

impl fmt::Display for Diag {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{}: {}\n  note: {}\n  help: {}",
            self.level, self.headline, self.note, self.help
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_trailing_carriage_return_round_trips() {
        // found by the backend_event fuzzer
        let d = Diag::new("error", "x", "a note\r", "help");
        assert_eq!(Diag::parse(&d.to_string()), Some(d));
    }

    #[test]
    fn a_missing_value_reads_like_the_other_errors() {
        let e = ConnectError::Missing(Fix::Gateway);
        assert_eq!(
            e.to_string(),
            "error: can't connect without a remote gateway\n  note: it's the FortiGate's address\n  help: enter it under Connection → Remote Gateway"
        );
        assert!(Diag::parse(&e.to_string()).is_some());
        assert_eq!(ConnectError::from("plain".to_string()).to_string(), "plain");
    }

    #[test]
    fn diag_round_trips() {
        let d = Diag::new(
            "error",
            "can't connect without a pre-shared key",
            "the FortiGate proves who it is with it",
            "enter it under Connection → Pre-shared Key",
        );
        assert_eq!(
            d.to_string(),
            "error: can't connect without a pre-shared key\n  note: the FortiGate proves who it is with it\n  help: enter it under Connection → Pre-shared Key"
        );
        assert_eq!(Diag::parse(&d.to_string()), Some(d));
        assert_eq!(Diag::parse("something else"), None);
    }

    #[test]
    fn banner_text_is_capitalised_sentences() {
        let d = Diag::new(
            "error",
            "can't connect without a remote gateway",
            "it's the FortiGate's address",
            "enter it",
        );
        assert_eq!(
            capitalised(&d.headline),
            "Can't connect without a remote gateway"
        );
        assert_eq!(sentence(&d.note), "It's the FortiGate's address.");
        assert_eq!(sentence("ends with a stop."), "Ends with a stop.");
    }
}

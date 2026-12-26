//! Secure connections: when a certificate is rejected, whose fault is it?

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::command::{run, run_with_input};
use crate::report::CertProblem;

/// Certificates tolerate a clock that is a little off.
const CLOCK_TOLERANCE_SECONDS: i64 = 600;
/// The name on a certificate comes from the network, so it gets no say in how
/// much of the screen it fills.
const ISSUER_MAX_CHARS: usize = 60;

const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";

/// Claude answered curl: would the browser have been happy too?
pub fn check_accepted(certs: &str, host: &str) -> Option<CertProblem> {
    (macos_trusts(certs, host) == Some(false)).then_some(CertProblem::MacConfused)
}

/// A secure connection was rejected: find out whose fault it is. Connects
/// once more to look at the certificate, unless the clock explains it.
pub fn explain_rejected(host: &str, port: u16, clock_error: Option<i64>) -> CertProblem {
    if let Some(problem) = wrong_clock(clock_error) {
        return problem;
    }
    let target = format!("{host}:{port}");
    let args = [
        "s_client",
        "-connect",
        &target,
        "-servername",
        host,
        "-showcerts",
    ];
    let seen = run("/usr/bin/openssl", &args, Duration::from_secs(15))
        .map(|o| o.stdout)
        .unwrap_or_default();
    blame(&seen, macos_trusts(&seen, host))
}

fn wrong_clock(error: Option<i64>) -> Option<CertProblem> {
    error
        .filter(|s| s.abs() > CLOCK_TOLERANCE_SECONDS)
        .map(|seconds| CertProblem::WrongClock {
            minutes: seconds / 60,
        })
}

/// `seen` is what openssl reports about the certificate served now, and
/// `trusted` is macOS's opinion of it.
fn blame(seen: &str, trusted: Option<bool>) -> CertProblem {
    match trusted {
        // Everyone accepts it now, so the rejected one was somebody else's.
        Some(true) if seen.contains("Verify return code: 0 (ok)") => CertProblem::Passing,
        Some(true) => CertProblem::MacConfused,
        _ => CertProblem::Swapped {
            issuer: issuer_name(seen),
        },
    }
}

/// Does macOS itself accept these certificates? Browsers and most apps rely
/// on it, while curl has its own list, so the two can disagree. None if
/// macOS gave no clear answer. Sends no traffic (-L).
fn macos_trusts(certs: &str, host: &str) -> Option<bool> {
    let pem = pem_blocks(certs);
    if pem.is_empty() {
        return None;
    }
    let args = [
        "verify-cert",
        "-L",
        "-c",
        "/dev/stdin",
        "-p",
        "ssl",
        "-n",
        host,
    ];
    let out = run_with_input("/usr/bin/security", &args, pem, Duration::from_secs(8))?;
    parse_trust(&format!("{}{}", out.stdout, out.stderr))
}

/// Goes by the words, because the exit code is the same for "rejected" and
/// "couldn't check".
fn parse_trust(output: &str) -> Option<bool> {
    if output.contains("certificate verification successful") {
        Some(true)
    } else if output.contains("Cert Verify Result:") {
        Some(false)
    } else {
        None
    }
}

fn pem_blocks(text: &str) -> String {
    text.split(BEGIN)
        .skip(1)
        .filter_map(|block| block.split_once(END))
        .flat_map(|(body, _)| [BEGIN, body, END, "\n"])
        .collect()
}

/// Who signed the certificate, in a form fit for people. Depending on its
/// version, openssl writes "/C=FR/O=Name/CN=x" or "C=FR, O=Name, CN=x".
fn issuer_name(seen: &str) -> Option<String> {
    let issuer = seen
        .lines()
        .find_map(|l| l.trim().strip_prefix("issuer="))?
        .trim();
    let separator = if issuer.starts_with('/') { "/" } else { ", " };
    let part = |key: &str| issuer.split(separator).find_map(|p| p.strip_prefix(key));
    part("O=")
        .or_else(|| part("CN="))
        .map(|name| name.chars().take(ISSUER_MAX_CHARS).collect())
}

// ---- Clock ----

/// How many seconds this Mac's clock is ahead of the web server that sent
/// these headers.
pub fn clock_error(headers: &str) -> Option<i64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    Some(now.as_secs().cast_signed() - server_time(headers)?)
}

/// A copy kept by Apple's servers carries its age.
fn server_time(headers: &str) -> Option<i64> {
    let header = |name: &str| {
        headers.lines().find_map(|l| {
            let (key, value) = l.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    };
    let age: u32 = header("Age").and_then(|a| a.parse().ok()).unwrap_or(0);
    let date = httpdate::parse_http_date(header("Date")?).ok()?;
    let sent = date.duration_since(UNIX_EPOCH).ok()?;
    Some(sent.as_secs().cast_signed() + i64::from(age))
}

#[cfg(test)]
mod tests {
    use super::*;

    const GENUINE: &str =
        "issuer=/C=US/O=Google Trust Services/CN=WE1\n    Verify return code: 0 (ok)\n";
    const SELF_SIGNED: &str =
        "issuer=/O=Cabin Wifi/CN=localhost\n    Verify return code: 18 (self signed certificate)\n";

    /// The shape of a real answer from Apple: a day-old copy, so Date alone would be wrong.
    #[test]
    fn server_time_counts_the_age_of_the_copy() {
        let headers = "HTTP/1.1 200 OK\r\nDate: Thu, 01 Jan 2026 00:00:00 GMT\r\nAge: 114215\r\n";
        // 2 Jan 2026, 07:43:35 UTC
        assert_eq!(server_time(headers), Some(1_767_339_815));
        let fresh = headers.replace("Age: 114215\r\n", "");
        assert_eq!(server_time(&fresh), Some(1_767_339_815 - 114_215));
    }

    #[test]
    fn server_time_needs_a_sane_date() {
        for headers in ["", "Date: yesterday\r\n", "Date: \r\n", "Server: x\r\n"] {
            assert_eq!(server_time(headers), None, "{headers}");
        }
        let odd_age = "date: Thu, 01 Jan 2026 00:00:00 GMT\r\nage: -5\r\n";
        assert_eq!(server_time(odd_age), Some(1_767_339_815 - 114_215));
    }

    #[test]
    fn clock_error_has_the_right_sign() {
        let ahead = clock_error("Date: Thu, 01 Jan 1970 00:00:00 GMT\r\n").unwrap();
        assert!(ahead > 1_700_000_000);
        let behind = clock_error("Date: Fri, 31 Dec 9999 23:59:59 GMT\r\n").unwrap();
        assert!(behind < 0);
    }

    #[test]
    fn small_clock_errors_are_not_to_blame() {
        for fine in [None, Some(0), Some(600), Some(-600)] {
            assert_eq!(wrong_clock(fine), None, "{fine:?}");
        }
        let minutes = |s| match wrong_clock(Some(s)) {
            Some(CertProblem::WrongClock { minutes }) => minutes,
            other => panic!("{other:?}"),
        };
        assert_eq!(minutes(3600), 60);
        assert_eq!(minutes(-5400), -90);
    }

    #[test]
    fn a_certificate_that_is_genuine_again_needs_no_reboot() {
        assert_eq!(blame(GENUINE, Some(true)), CertProblem::Passing);
    }

    #[test]
    fn a_swapped_certificate_names_who_signed_it() {
        let swapped = |issuer: Option<&str>| CertProblem::Swapped {
            issuer: issuer.map(str::to_string),
        };
        assert_eq!(blame(SELF_SIGNED, Some(false)), swapped(Some("Cabin Wifi")));
        assert_eq!(blame(SELF_SIGNED, None), swapped(Some("Cabin Wifi")));
        assert_eq!(blame("", None), swapped(None));
    }

    #[test]
    fn trusted_by_macos_only_is_the_macs_problem() {
        assert_eq!(blame(SELF_SIGNED, Some(true)), CertProblem::MacConfused);
    }

    /// All captured from macOS.
    #[test]
    fn tells_rejected_from_not_checked() {
        let good = "...certificate verification successful.\n---\n";
        assert_eq!(parse_trust(good), Some(true));
        let mismatch = "Cert Verify Result: Host name mismatch\n---\n";
        assert_eq!(parse_trust(mismatch), Some(false));
        let unreadable = "***Error reading file /tmp/missing.pem\n";
        assert_eq!(parse_trust(unreadable), None);
        assert_eq!(parse_trust(""), None);
    }

    #[test]
    fn no_certificate_means_no_opinion() {
        assert_eq!(macos_trusts("", "localhost"), None);
        assert_eq!(check_accepted("nothing here", "localhost"), None);
    }

    #[test]
    fn extracts_every_certificate() {
        let one = format!("{BEGIN}\nAA\n{END}\n");
        let two = format!("{BEGIN}\nBB\n{END}\n");
        assert_eq!(
            pem_blocks(&format!("junk\n{one}junk {two}")),
            format!("{one}{two}")
        );
        assert_eq!(pem_blocks(&format!("{BEGIN}\ncut short")), "");
    }

    #[test]
    fn reads_issuer_in_both_styles() {
        let cases = [
            ("issuer=/C=FR/O=Cabin Wifi/CN=proxy", Some("Cabin Wifi")),
            ("issuer=/CN=portal", Some("portal")),
            (
                "issuer=C=US, O=Google Trust Services, CN=WE1",
                Some("Google Trust Services"),
            ),
            (" issuer= CN=portal", Some("portal")),
            ("issuer=/C=FR", None),
            ("subject=/O=Someone", None),
        ];
        for (line, expected) in cases {
            assert_eq!(issuer_name(line).as_deref(), expected, "{line}");
        }
        let long = format!("issuer=/O={}", "é".repeat(500));
        assert_eq!(issuer_name(&long).unwrap().chars().count(), 60);
    }
}

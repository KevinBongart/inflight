//! Checks that use the network. Each one is as small as it can be, so the
//! tool doesn't get its owner kicked off the wifi.

use std::net::ToSocketAddrs;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::certificates;
use crate::command::run;
use crate::report::{Fetch, Names, Ping, Portal, Speed};

/// The page macOS itself uses to detect login pages. Plain http on purpose:
/// a login page can only take over unencrypted requests.
pub const PORTAL_TEST_URL: &str = "http://captive.apple.com/hotspot-detect.html";
/// What that page contains when nothing is in the way.
const PORTAL_TEST_PAGE: &str =
    "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";
const CLAUDE_URL: &str = "https://api.anthropic.com/api/hello";
/// A well-known site on the open web. Its short address answers with a
/// redirect of about 300 bytes, which we don't follow: that is proof enough,
/// and the home page behind it is a hundred times bigger.
const OTHER_SITE_URL: &str = "https://wikipedia.org/";
const STATUS_URL: &str = "https://status.claude.com/api/v2/status.json";
const DOWNLOAD_URL: &str = "https://speed.cloudflare.com/__down?bytes=100000";
const UPLOAD_URL: &str = "https://speed.cloudflare.com/__up";
const UPLOAD_BYTES: usize = 50_000;
const PING_HOST: &str = "1.1.1.1";
/// Several, because macOS remembers recently used ones.
const NAMES: &str = "api.anthropic.com,www.apple.com,wikipedia.org";

const FETCH_TIMEOUT: u32 = 15;
const STATUS_TIMEOUT: u32 = 10;
const NAMES_TIMEOUT: Duration = Duration::from_secs(8);
/// The pages we ask for are far smaller. A login page or a broken server
/// may send more, and there's no point in downloading it.
const PAGE_MAX_BYTES: &str = "65536";
const SPEED_MAX_BYTES: &str = "1000000";

/// Lets tests point a check at a local server, e.g. INFLIGHT_CLAUDE_URL.
fn setting(name: &str, default: &str) -> String {
    std::env::var(format!("INFLIGHT_{name}")).unwrap_or_else(|_| default.into())
}

// ---- curl ----

/// The page, and curl's report about the transfer.
struct Transfer {
    page: String,
    report: Value,
}

fn curl(url: &str, timeout: u32, max_bytes: &str, extra: &[&str]) -> Option<Transfer> {
    let timeout_arg = timeout.to_string();
    let mut args = vec![
        "-q", // ignores ~/.curlrc
        "-s",
        "--proto",
        "=http,https",
        "--max-time",
        &timeout_arg,
        "--max-filesize",
        max_bytes,
        // The line break separates the page from the report.
        "-w",
        "\n%{json}",
    ];
    args.extend(extra);
    args.extend(["--url", url]);
    let limit = Duration::from_secs(u64::from(timeout) + 3);
    let out = run("/usr/bin/curl", &args, limit)?.stdout;
    let (page, report) = out.rsplit_once('\n')?;
    Some(Transfer {
        page: page.to_string(),
        report: serde_json::from_str(report).ok()?,
    })
}

fn number(report: &Value, key: &str) -> f64 {
    report[key].as_f64().unwrap_or_default()
}

fn http_status(report: &Value) -> u16 {
    report["http_code"]
        .as_u64()
        .and_then(|code| code.try_into().ok())
        .unwrap_or_default()
}

/// The numbers are curl's exit codes, listed in `man curl`.
fn to_fetch(report: &Value) -> Fetch {
    match report["exitcode"].as_i64() {
        // 63: it answered, with more than we care to download.
        Some(0 | 63) => Fetch::Answered {
            status: http_status(report),
            seconds: number(report, "time_total"),
        },
        Some(6) => Fetch::NameNotFound,
        Some(7) => Fetch::Failed("couldn't connect".into()),
        Some(28) => Fetch::timed_out(),
        Some(35) => Fetch::Cut,
        // Wrong or untrusted certificate.
        Some(51 | 60) => Fetch::Intercepted,
        _ => Fetch::Failed("connection dropped".into()),
    }
}

// ---- Claude and other sites ----

/// One try at reaching Claude.
pub struct ClaudeTry {
    pub fetch: Fetch,
    /// The certificates that came with the answer, if any.
    pub certs: String,
}

/// One tiny request to Claude, on a new connection.
pub fn claude() -> ClaudeTry {
    let url = setting("CLAUDE_URL", CLAUDE_URL);
    match curl(&url, FETCH_TIMEOUT, PAGE_MAX_BYTES, &[]) {
        Some(Transfer { report, .. }) => ClaudeTry {
            fetch: to_fetch(&report),
            certs: report["certs"].as_str().unwrap_or_default().into(),
        },
        None => ClaudeTry {
            fetch: Fetch::timed_out(),
            certs: String::new(),
        },
    }
}

/// Where Claude lives, for a closer look at its certificate.
pub fn claude_host() -> (String, u16) {
    host_and_port(&setting("CLAUDE_URL", CLAUDE_URL))
}

fn host_and_port(url: &str) -> (String, u16) {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let host = rest.split_once('/').map_or(rest, |(host, _)| host);
    match host.split_once(':') {
        Some((name, port)) => (name.into(), port.parse().unwrap_or(443)),
        None => (host.into(), 443),
    }
}

/// The unrelated page we try.
pub fn other_site_name() -> String {
    host_and_port(&setting("OTHER_URL", OTHER_SITE_URL)).0
}

pub fn other_site() -> Fetch {
    let url = setting("OTHER_URL", OTHER_SITE_URL);
    curl(&url, FETCH_TIMEOUT, PAGE_MAX_BYTES, &[])
        .map_or_else(Fetch::timed_out, |t| to_fetch(&t.report))
}

/// What Claude's own status page says, e.g. "All Systems Operational".
pub fn claude_status() -> Option<String> {
    let url = setting("STATUS_URL", STATUS_URL);
    parse_status(&curl(&url, STATUS_TIMEOUT, PAGE_MAX_BYTES, &[])?.page)
}

fn parse_status(page: &str) -> Option<String> {
    let page: Value = serde_json::from_str(page).ok()?;
    let description = page["status"]["description"].as_str()?;
    Some(description.chars().take(200).collect())
}

// ---- Login page ----

/// What Apple's test page revealed.
pub struct PortalCheck {
    pub portal: Portal,
    /// Seconds this Mac's clock is ahead. Comes over plain http, so it works
    /// even when secure connections don't. Only known when Apple itself
    /// answered: a login page's idea of the time proves nothing.
    pub clock_error: Option<i64>,
}

pub fn portal() -> PortalCheck {
    let url = setting("PORTAL_URL", PORTAL_TEST_URL);
    let headers_first = ["-D", "-"];
    let Some(transfer) = curl(&url, FETCH_TIMEOUT, PAGE_MAX_BYTES, &headers_first) else {
        return PortalCheck {
            portal: Portal::Unknown("no answer in time".into()),
            clock_error: None,
        };
    };
    let (headers, body) = transfer
        .page
        .split_once("\r\n\r\n")
        .unwrap_or((&transfer.page, ""));
    let portal = to_portal(body, &transfer.report);
    let clock_error = match portal {
        Portal::Clear { .. } => certificates::clock_error(headers),
        _ => None,
    };
    PortalCheck {
        portal,
        clock_error,
    }
}

fn to_portal(body: &str, report: &Value) -> Portal {
    match to_fetch(report) {
        Fetch::Answered {
            status: 200,
            seconds,
        } if body.contains("<BODY>Success</BODY>") => Portal::Clear { seconds },
        Fetch::Answered { status: 500.., .. } => Portal::Unknown("the test page is broken".into()),
        Fetch::Answered { .. } | Fetch::Intercepted => Portal::LoginRequired {
            url: login_url(report),
        },
        // Cut short, but what did arrive is enough to know it isn't Apple's.
        Fetch::Failed(_) if http_status(report) == 200 && !could_be_test_page(body) => {
            Portal::LoginRequired { url: None }
        }
        Fetch::Failed(why) => Portal::Unknown(why),
        Fetch::NameNotFound => Portal::Unknown("the DNS lookup failed".into()),
        Fetch::Cut | Fetch::Skipped => Portal::Unknown("connection dropped".into()),
    }
}

fn could_be_test_page(start: &str) -> bool {
    PORTAL_TEST_PAGE.starts_with(start.trim())
}

/// Only a web address, without anything unprintable: it comes from the
/// network and gets opened.
fn login_url(report: &Value) -> Option<String> {
    report["redirect_url"]
        .as_str()
        .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
        .filter(|u| u.chars().all(|c| c.is_ascii_graphic()))
        .map(str::to_string)
}

// ---- Names (DNS) ----

/// Looks up a few site names, and says how many were found in time.
pub fn names() -> Names {
    let list = setting("NAMES", NAMES);
    let hosts: Vec<String> = list.split(',').map(str::to_string).collect();
    let asked = hosts.len();
    let (sender, receiver) = mpsc::channel();
    for host in hosts {
        let sender = sender.clone();
        // Lookups can't be cancelled, so a stuck one is simply left behind.
        thread::spawn(move || sender.send((host.as_str(), 443).to_socket_addrs().is_ok()));
    }
    drop(sender);
    let deadline = Instant::now() + NAMES_TIMEOUT;
    let mut found = 0;
    while let Ok(ok) = receiver.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        found += usize::from(ok);
    }
    Names { found, asked }
}

// ---- Ping ----

pub fn ping() -> Ping {
    let host = setting("PING_HOST", PING_HOST);
    let args = ["-n", "-c", "3", "-i", "1", "-t", "6", &host];
    run("/sbin/ping", &args, Duration::from_secs(8))
        .map_or(Ping::NoReply, |out| parse_ping(&out.stdout, &out.stderr))
}

fn parse_ping(stdout: &str, stderr: &str) -> Ping {
    match loss_percent(stdout) {
        // Any reply at all proves this Mac may send.
        Some(loss_percent) if loss_percent < 100.0 => Ping::Answered {
            loss_percent,
            avg_ms: average_ms(stdout),
        },
        _ if refused_to_send(stderr) => Ping::Refused,
        _ => Ping::NoReply,
    }
}

fn refused_to_send(stderr: &str) -> bool {
    stderr.contains("sendto: No route to host")
        || stderr.contains("sendto: Operation not permitted")
}

fn loss_percent(out: &str) -> Option<f64> {
    let summary = out.lines().find(|l| l.contains("packet loss"))?;
    let (percent, _) = summary.split(", ").find_map(|p| p.split_once('%'))?;
    percent.parse().ok()
}

fn average_ms(out: &str) -> Option<f64> {
    let times = out
        .lines()
        .find_map(|l| l.strip_prefix("round-trip")?.split(" = ").nth(1))?;
    times.split('/').nth(1)?.parse().ok()
}

// ---- Speed ----

/// Moves 100 kB down and 50 kB up, at the same time since they use opposite
/// directions. A transfer cut off by the timeout counts for what it moved.
pub fn speed() -> Speed {
    let payload = "0".repeat(UPLOAD_BYTES);
    let measure = |url: &str, extra: &[&str], size_key: &str| {
        let transfer = curl(url, FETCH_TIMEOUT, SPEED_MAX_BYTES, extra)?;
        kilobytes_per_second(&transfer.report, size_key)
    };
    thread::scope(|s| {
        let down = s.spawn(|| {
            let url = setting("DOWNLOAD_URL", DOWNLOAD_URL);
            measure(&url, &["-o", "/dev/null"], "size_download")
        });
        let up = measure(
            &setting("UPLOAD_URL", UPLOAD_URL),
            &["-o", "/dev/null", "-d", &payload],
            "size_upload",
        );
        Speed {
            down: down.join().ok().flatten(),
            up,
        }
    })
}

fn kilobytes_per_second(report: &Value, size_key: &str) -> Option<f64> {
    // An error page says nothing about speed; 0 means cut off before a reply.
    if !matches!(http_status(report), 0 | 200) {
        return None;
    }
    let seconds = number(report, "time_total") - number(report, "time_pretransfer");
    let bytes = number(report, size_key);
    (bytes > 0.0 && seconds > 0.0).then(|| bytes / 1000.0 / seconds)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn understands_curl_exit_codes() {
        let fetch = |code: i64| to_fetch(&json!({"exitcode": code, "http_code": 0}));
        assert_eq!(fetch(6), Fetch::NameNotFound);
        assert_eq!(fetch(7), Fetch::Failed("couldn't connect".into()));
        assert_eq!(fetch(28), Fetch::Failed("no answer in time".into()));
        assert_eq!(fetch(35), Fetch::Cut);
        assert_eq!(fetch(51), Fetch::Intercepted);
        assert_eq!(fetch(60), Fetch::Intercepted);
        assert_eq!(fetch(56), Fetch::Failed("connection dropped".into()));
        let unreadable = to_fetch(&json!({}));
        assert_eq!(unreadable, Fetch::Failed("connection dropped".into()));
    }

    #[test]
    fn an_oversized_page_is_still_an_answer() {
        for code in [0, 63] {
            let report = json!({"exitcode": code, "http_code": 200, "time_total": 1.5});
            let expected = Fetch::Answered {
                status: 200,
                seconds: 1.5,
            };
            assert_eq!(to_fetch(&report), expected);
        }
    }

    #[test]
    fn an_impossible_status_is_not_wrapped_around() {
        // 65736 cut down to 16 bits would be 200.
        assert_eq!(http_status(&json!({"http_code": 65_736})), 0);
    }

    #[test]
    fn splits_addresses() {
        let cases = [
            (CLAUDE_URL, "api.anthropic.com", 443),
            ("https://localhost:8443/api", "localhost", 8443),
            ("https://localhost", "localhost", 443),
            ("localhost:99", "localhost", 99),
            ("https://localhost:nope/", "localhost", 443),
        ];
        for (url, host, port) in cases {
            assert_eq!(host_and_port(url), (host.to_string(), port), "{url}");
        }
    }

    #[test]
    fn reads_the_status_page() {
        let page = r#"{"status":{"indicator":"none","description":"All Systems Operational"}}"#;
        assert_eq!(
            parse_status(page).as_deref(),
            Some("All Systems Operational")
        );
        for odd in ["", "<html>", "{}", r#"{"status":{"description":3}}"#] {
            assert_eq!(parse_status(odd), None, "{odd}");
        }
        let long = json!({"status": {"description": "x".repeat(5000)}}).to_string();
        assert_eq!(parse_status(&long).unwrap().len(), 200);
    }

    fn login(url: Option<&str>) -> Portal {
        Portal::LoginRequired {
            url: url.map(str::to_string),
        }
    }

    #[test]
    fn tells_login_page_from_open_internet() {
        let ok = json!({"exitcode": 0, "http_code": 200, "time_total": 1.4});
        assert_eq!(
            to_portal(PORTAL_TEST_PAGE, &ok),
            Portal::Clear { seconds: 1.4 }
        );
        assert_eq!(to_portal("<h1>Welcome aboard</h1>", &ok), login(None));
        let huge = json!({"exitcode": 63, "http_code": 200, "time_total": 1.4});
        assert_eq!(to_portal("<html>", &huge), login(None));
        let swapped = json!({"exitcode": 60, "http_code": 0});
        assert_eq!(to_portal("", &swapped), login(None));
    }

    #[test]
    fn a_page_cut_short_can_still_give_a_login_page_away() {
        let slow = json!({"exitcode": 28, "http_code": 200});
        assert_eq!(to_portal("<!DOCTYPE html><h1>Welc", &slow), login(None));
        // The start of Apple's page, or nothing yet: no way to know.
        for start in ["", "<HTML><HEAD><TITLE>Succ"] {
            assert!(
                matches!(to_portal(start, &slow), Portal::Unknown(_)),
                "{start}"
            );
        }
    }

    #[test]
    fn no_page_means_we_cannot_tell() {
        for code in [6, 7, 28, 35, 56] {
            let report = json!({"exitcode": code, "http_code": 0});
            assert!(
                matches!(to_portal("", &report), Portal::Unknown(_)),
                "{code}"
            );
        }
        let broken = json!({"exitcode": 0, "http_code": 502});
        assert!(matches!(to_portal("", &broken), Portal::Unknown(_)));
    }

    #[test]
    fn only_opens_plain_web_addresses() {
        let to = |url: &str| {
            let report = json!({"exitcode": 0, "http_code": 302, "redirect_url": url});
            to_portal("", &report)
        };
        let good = "https://portal.example/login?mac=1&next=%2F";
        assert_eq!(to(good), login(Some(good)));
        for bad in [
            "file:///etc/hosts",
            "javascript:alert(1)",
            "-a Calculator",
            "",
            "http://x.example/\u{1b}[31mred",
            "http://x.example/\u{202e}gpj",
            "http://x.example/a b",
        ] {
            assert_eq!(to(bad), login(None), "{bad:?}");
        }
    }

    #[test]
    fn reads_ping_summary() {
        let good = "4 packets transmitted, 3 packets received, 25.0% packet loss\nround-trip min/avg/max/stddev = 608.545/883.251/1050.134/180.458 ms";
        let answered = Ping::Answered {
            loss_percent: 25.0,
            avg_ms: Some(883.251),
        };
        assert_eq!(parse_ping(good, ""), answered);
        let dead = "3 packets transmitted, 0 packets received, 100.0% packet loss";
        assert_eq!(parse_ping(dead, ""), Ping::NoReply);
        assert_eq!(parse_ping("", ""), Ping::NoReply);
    }

    #[test]
    fn refused_only_when_nothing_got_through() {
        let dead = "3 packets transmitted, 0 packets received, 100.0% packet loss";
        for why in ["No route to host", "Operation not permitted"] {
            let stderr = format!("ping: sendto: {why}\n");
            assert_eq!(parse_ping(dead, &stderr), Ping::Refused, "{why}");
        }
        let one_lost = "3 packets transmitted, 2 packets received, 33.3% packet loss";
        assert!(matches!(
            parse_ping(one_lost, "ping: sendto: No route to host\n"),
            Ping::Answered { .. }
        ));
    }

    #[test]
    fn speed_ignores_connection_setup() {
        let report = |status: u16, bytes: u32| json!({"http_code": status, "size_download": bytes, "time_total": 4.0, "time_pretransfer": 2.0});
        let speed = |r: Value| kilobytes_per_second(&r, "size_download");
        assert_eq!(speed(report(200, 100_000)), Some(50.0));
        assert_eq!(speed(report(0, 10_000)), Some(5.0), "cut off");
        assert_eq!(speed(report(429, 100)), None, "error page");
        assert_eq!(speed(report(200, 0)), None, "nothing moved");
    }
}

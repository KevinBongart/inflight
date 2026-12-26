//! Measurements, made with the tools macOS ships. Nothing here changes
//! any network setting.

use std::io::Read;
use std::net::ToSocketAddrs;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::mac;
use crate::verdict::{Address, Fetch, Ping, Portal, Speed, Wifi};

/// The page macOS itself uses to detect login pages. Plain http on purpose:
/// a login page can only take over unencrypted requests.
pub const PORTAL_TEST_URL: &str = "http://captive.apple.com/hotspot-detect.html";
const CLAUDE_URL: &str = "https://api.anthropic.com/api/hello";
const OTHER_SITE_URL: &str = "https://www.apple.com/library/test/success.html";
const STATUS_URL: &str = "https://status.claude.com/api/v2/status.json";
const DOWNLOAD_URL: &str = "https://speed.cloudflare.com/__down?bytes=100000";
const UPLOAD_URL: &str = "https://speed.cloudflare.com/__up";
const UPLOAD_BYTES: usize = 50_000;

const FETCH_TIMEOUT: u32 = 15;
const SPEED_TIMEOUT: u32 = 15;

/// Lets tests point a check at a local server, e.g. INFLIGHT_CLAUDE_URL.
fn url(name: &str, default: &str) -> String {
    std::env::var(format!("INFLIGHT_{name}_URL")).unwrap_or_else(|_| default.into())
}

pub struct Output {
    pub stdout: String,
    pub stderr: String,
    pub success: bool,
}

fn drain(mut pipe: impl Read + Send + 'static) -> thread::JoinHandle<String> {
    thread::spawn(move || {
        let mut bytes = Vec::new();
        pipe.read_to_end(&mut bytes).ok();
        String::from_utf8_lossy(&bytes).into_owned()
    })
}

/// Runs a command, or gives None if it can't start or outlives `timeout`.
pub fn run_full(program: &str, args: &[&str], timeout: Duration) -> Option<Output> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let stdout = drain(child.stdout.take()?);
    let stderr = drain(child.stderr.take()?);
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return Some(Output {
                    stdout: stdout.join().ok()?,
                    stderr: stderr.join().ok()?,
                    success: status.success(),
                });
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(20)),
            _ => {
                child.kill().ok();
                child.wait().ok();
                return None;
            }
        }
    }
}

/// Just the output. A failing command still returns it: ping and curl use
/// their exit code to report ordinary network failures.
pub fn run(program: &str, args: &[&str], timeout: Duration) -> Option<String> {
    run_full(program, args, timeout).map(|o| o.stdout)
}

pub const LOCAL: Duration = Duration::from_secs(5);

// ---- This Mac and the wifi ----

/// "en0" on most Macs.
pub fn wifi_device() -> Option<String> {
    parse_wifi_device(&run(
        "/usr/sbin/networksetup",
        &["-listallhardwareports"],
        LOCAL,
    )?)
}

fn parse_wifi_device(ports: &str) -> Option<String> {
    let mut lines = ports.lines();
    lines.find(|l| *l == "Hardware Port: Wi-Fi")?;
    lines.next()?.strip_prefix("Device: ").map(str::to_string)
}

pub fn wifi_and_address(device: Option<&str>) -> (Wifi, Address) {
    let Some(device) = device else {
        return (Wifi::NoHardware, Address::Missing);
    };
    let power = run(
        "/usr/sbin/networksetup",
        &["-getairportpower", device],
        LOCAL,
    );
    if power.is_some_and(|p| p.trim().ends_with(": Off")) {
        return (Wifi::Off, Address::Missing);
    }
    let summary = run("/usr/sbin/ipconfig", &["getsummary", device], LOCAL);
    parse_summary(&summary.unwrap_or_default())
}

fn parse_summary(summary: &str) -> (Wifi, Address) {
    let field = |name: &str| {
        summary
            .lines()
            .find_map(|l| l.trim().strip_prefix(name)?.strip_prefix(" : "))
    };
    if field("LinkStatusActive") != Some("TRUE") {
        return (Wifi::NotJoined, Address::Missing);
    }
    let ips: Vec<&str> = summary
        .lines()
        .skip_while(|l| !l.contains("Addresses : <array>"))
        .skip(1)
        .take_while(|l| l.trim() != "}")
        .filter_map(|l| l.split(" : ").nth(1))
        .collect();
    let address = match ips.iter().find(|ip| !ip.starts_with("169.254.")) {
        Some(ip) => Address::Assigned {
            ip: ip.to_string(),
            lease_until: field("LeaseExpirationTime")
                .and_then(|t| t.split(' ').nth(1))
                .and_then(|t| t.get(..5))
                .map(str::to_string),
        },
        None if ips.is_empty() => Address::Missing,
        None => Address::SelfAssigned,
    };
    (Wifi::Joined, address)
}

/// The interface internet traffic leaves by: the wifi device normally,
/// "utun…" behind a VPN, None when there is no way out. Asks about a real
/// address because VPNs often leave the "default" route untouched.
pub fn internet_route() -> Option<String> {
    run("/sbin/route", &["-n", "get", "1.1.1.1"], LOCAL)?
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface: ").map(str::to_string))
}

/// Wifi signal strength. macOS takes several seconds to answer.
pub fn signal_dbm() -> Option<i32> {
    let args = ["SPAirPortDataType", "-json", "-detailLevel", "basic"];
    let out = run("/usr/sbin/system_profiler", &args, Duration::from_secs(12))?;
    parse_signal(&serde_json::from_str(&out).ok()?)
}

fn parse_signal(profile: &Value) -> Option<i32> {
    let interfaces = profile["SPAirPortDataType"][0]["spairport_airport_interfaces"].as_array()?;
    interfaces.iter().find_map(|i| {
        i["spairport_current_network_information"]["spairport_signal_noise"]
            .as_str()?
            .split(' ')
            .next()?
            .parse()
            .ok()
    })
}

// ---- The internet ----

fn curl(url: &str, timeout: u32, extra: &[&str]) -> Option<(String, Value)> {
    let timeout_arg = timeout.to_string();
    // -q ignores ~/.curlrc; the marker separates the page from curl's report.
    let mut args = vec!["-q", "-s", "--max-time", &timeout_arg, "-w", "\n%{json}"];
    args.extend(extra);
    args.push(url);
    let out = run(
        "/usr/bin/curl",
        &args,
        Duration::from_secs(u64::from(timeout) + 3),
    )?;
    let (body, report) = out.rsplit_once('\n')?;
    Some((body.to_string(), serde_json::from_str(report).ok()?))
}

fn number(report: &Value, key: &str) -> f64 {
    report[key].as_f64().unwrap_or_default()
}

fn to_fetch(report: &Value) -> Fetch {
    match report["exitcode"].as_i64() {
        Some(0) => Fetch::Answered {
            status: report["http_code"].as_u64().unwrap_or_default() as u16,
            seconds: number(report, "time_total"),
        },
        // Wrong or untrusted certificate.
        Some(51 | 60) => Fetch::Intercepted,
        Some(35) => Fetch::Cut,
        Some(6) => Fetch::NameNotFound,
        Some(28) => Fetch::Failed("no answer in time".into()),
        _ => Fetch::Failed("connection dropped".into()),
    }
}

fn fetch(url: &str) -> Fetch {
    match curl(url, FETCH_TIMEOUT, &[]) {
        Some((_, report)) => to_fetch(&report),
        None => Fetch::Failed("no answer in time".into()),
    }
}

/// Where Claude lives, for a closer look at its certificate.
pub fn claude_host() -> (String, u16) {
    let url = url("CLAUDE", CLAUDE_URL);
    let host = url
        .split("://")
        .nth(1)
        .unwrap_or(&url)
        .split('/')
        .next()
        .unwrap_or_default();
    match host.split_once(':') {
        Some((name, port)) => (name.into(), port.parse().unwrap_or(443)),
        None => (host.into(), 443),
    }
}

/// One tiny request to Claude, on a new connection. Also returns the
/// certificates that came with it.
pub fn claude() -> (Fetch, String) {
    match curl(&url("CLAUDE", CLAUDE_URL), FETCH_TIMEOUT, &[]) {
        Some((_, report)) => {
            let certs = report["certs"].as_str().unwrap_or_default().to_string();
            (to_fetch(&report), certs)
        }
        None => (Fetch::Failed("no answer in time".into()), String::new()),
    }
}

pub fn other_site() -> Fetch {
    fetch(&url("OTHER", OTHER_SITE_URL))
}

/// Loads Apple's test page. Its headers also tell the real time, over plain
/// http, so that works even when secure connections don't.
pub fn portal() -> (Portal, Option<i64>) {
    let headers = ["-D", "-"];
    match curl(&url("PORTAL", PORTAL_TEST_URL), FETCH_TIMEOUT, &headers) {
        Some((page, report)) => (to_portal(&page, &report), mac::clock_error(&page)),
        None => (Portal::Unknown("no answer in time".into()), None),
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
            // Only a web address: it comes from the network and gets opened.
            url: report["redirect_url"]
                .as_str()
                .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                .map(str::to_string),
        },
        Fetch::Failed(why) => Portal::Unknown(why),
        Fetch::NameNotFound => Portal::Unknown("couldn't look up the name".into()),
        Fetch::Cut | Fetch::Skipped => Portal::Unknown("connection dropped".into()),
    }
}

const NAMES: [&str; 3] = ["api.anthropic.com", "www.apple.com", "example.com"];

/// Looks up a few site names and says how many of them were found within
/// 8 seconds. Several, because macOS remembers recently used ones.
pub fn dns() -> (usize, usize) {
    let (tx, rx) = mpsc::channel();
    for host in NAMES {
        let tx = tx.clone();
        // Lookups can't be cancelled, so a stuck one is simply left behind.
        thread::spawn(move || tx.send((host, 443).to_socket_addrs().is_ok()));
    }
    drop(tx);
    let deadline = Instant::now() + Duration::from_secs(8);
    let mut found = 0;
    while let Ok(ok) = rx.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
        found += usize::from(ok);
    }
    (found, NAMES.len())
}

/// The second value is true when this Mac itself refused to send, which is
/// what a firewall or a VPN's kill switch does.
pub fn ping() -> (Option<Ping>, bool) {
    let host = std::env::var("INFLIGHT_PING_HOST").unwrap_or_else(|_| "1.1.1.1".into());
    let args = ["-n", "-c", "3", "-i", "1", "-t", "6", &host];
    match run_full("/sbin/ping", &args, Duration::from_secs(8)) {
        Some(out) => (parse_ping(&out.stdout), refused_to_send(&out.stderr)),
        None => (None, false),
    }
}

fn refused_to_send(stderr: &str) -> bool {
    stderr.contains("sendto: No route to host")
        || stderr.contains("sendto: Operation not permitted")
}

fn parse_ping(out: &str) -> Option<Ping> {
    let loss = out.lines().find(|l| l.contains("packet loss"))?;
    let loss_percent = loss
        .split(", ")
        .find_map(|p| p.split_once('%'))?
        .0
        .parse()
        .ok()?;
    let avg_ms = out
        .lines()
        .find_map(|l| l.strip_prefix("round-trip")?.split(" = ").nth(1))
        .and_then(|times| times.split('/').nth(1)?.parse().ok());
    Some(Ping {
        loss_percent,
        avg_ms,
    })
}

/// Moves 100 kB down and 50 kB up, at the same time since they use opposite
/// directions. A transfer cut off by the timeout counts for what it moved.
pub fn speed() -> Speed {
    let payload = "0".repeat(UPLOAD_BYTES);
    let measure = |url: String, extra: &[&str], size_key: &str| {
        curl(&url, SPEED_TIMEOUT, extra).and_then(|(_, r)| kbps(&r, size_key))
    };
    thread::scope(|s| {
        let down = s.spawn(|| {
            let extra = ["-o", "/dev/null"];
            measure(url("DOWNLOAD", DOWNLOAD_URL), &extra, "size_download")
        });
        let extra = ["-o", "/dev/null", "-d", &payload];
        let up = measure(url("UPLOAD", UPLOAD_URL), &extra, "size_upload");
        Speed {
            down: down.join().ok().flatten(),
            up,
        }
    })
}

fn kbps(report: &Value, size_key: &str) -> Option<f64> {
    // An error page says nothing about speed; 0 means cut off before a reply.
    if !matches!(report["http_code"].as_u64(), Some(0 | 200)) {
        return None;
    }
    let seconds = number(report, "time_total") - number(report, "time_pretransfer");
    let bytes = number(report, size_key);
    (bytes > 0.0 && seconds > 0.0).then(|| bytes / 1000.0 / seconds)
}

/// What Claude's own status page says, e.g. "All Systems Operational".
pub fn claude_status() -> Option<String> {
    let (body, _) = curl(&url("STATUS", STATUS_URL), 10, &[])?;
    let page: Value = serde_json::from_str(&body).ok()?;
    page["status"]["description"].as_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Real output, trimmed, with made-up addresses and dates.
    const SUMMARY: &str = "<dictionary> {
  IPv4 : <array> {
    0 : <dictionary> {
      Addresses : <array> {
        0 : 10.0.0.23
      }
      ConfigMethod : DHCP
      DHCP : <dictionary> {
        LeaseExpirationTime : 01/02/2026 18:38:45
        LeaseStartTime : 01/02/2026 18:08:45
        State : BOUND
      }
      Router : 10.0.0.1
    }
  }
  InterfaceType : WiFi
  LinkStatusActive : TRUE
  SSID : <redacted>
}";

    #[test]
    fn reads_address_and_lease() {
        let expected = Address::Assigned {
            ip: "10.0.0.23".into(),
            lease_until: Some("18:38".into()),
        };
        assert_eq!(parse_summary(SUMMARY), (Wifi::Joined, expected));
    }

    #[test]
    fn spots_missing_lease_and_missing_network() {
        let made_up = SUMMARY.replace("10.0.0.23", "169.254.10.20");
        assert_eq!(
            parse_summary(&made_up),
            (Wifi::Joined, Address::SelfAssigned)
        );
        let joined = "<dictionary> {\n  LinkStatusActive : TRUE\n}";
        assert_eq!(parse_summary(joined), (Wifi::Joined, Address::Missing));
        assert_eq!(parse_summary("").0, Wifi::NotJoined);
        let inactive = SUMMARY.replace("Active : TRUE", "Active : FALSE");
        assert_eq!(parse_summary(&inactive).0, Wifi::NotJoined);
    }

    #[test]
    fn finds_wifi_device() {
        let ports = "\nHardware Port: Thunderbolt Bridge\nDevice: bridge0\n\nHardware Port: Wi-Fi\nDevice: en0\n";
        assert_eq!(parse_wifi_device(ports).as_deref(), Some("en0"));
        assert_eq!(
            parse_wifi_device("Hardware Port: Ethernet\nDevice: en4\n"),
            None
        );
    }

    #[test]
    fn reads_ping_summary() {
        let good = "4 packets transmitted, 3 packets received, 25.0% packet loss\nround-trip min/avg/max/stddev = 608.545/883.251/1050.134/180.458 ms";
        assert_eq!(
            parse_ping(good),
            Some(Ping {
                loss_percent: 25.0,
                avg_ms: Some(883.251)
            })
        );
        let dead = "3 packets transmitted, 0 packets received, 100.0% packet loss";
        assert_eq!(
            parse_ping(dead),
            Some(Ping {
                loss_percent: 100.0,
                avg_ms: None
            })
        );
    }

    #[test]
    fn tells_login_page_from_open_internet() {
        let ok = json!({"exitcode": 0, "http_code": 200, "time_total": 1.4});
        let success = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";
        assert_eq!(to_portal(success, &ok), Portal::Clear { seconds: 1.4 });
        assert_eq!(
            to_portal("<h1>Welcome aboard</h1>", &ok),
            Portal::LoginRequired { url: None }
        );
        let redirect = json!({"exitcode": 0, "http_code": 302, "redirect_url": "https://portal.example/login"});
        assert_eq!(
            to_portal("", &redirect),
            Portal::LoginRequired {
                url: Some("https://portal.example/login".into())
            }
        );
        let odd = json!({"exitcode": 0, "http_code": 302, "redirect_url": "file:///etc/hosts"});
        assert_eq!(to_portal("", &odd), Portal::LoginRequired { url: None });
        let timeout = json!({"exitcode": 28, "http_code": 0});
        assert!(matches!(to_portal("", &timeout), Portal::Unknown(_)));
    }

    #[test]
    fn tells_refused_from_lost() {
        assert!(refused_to_send("ping: sendto: No route to host\n"));
        assert!(!refused_to_send(""));
    }

    #[test]
    fn untrusted_certificate_is_interception() {
        assert_eq!(
            to_fetch(&json!({"exitcode": 60, "http_code": 0})),
            Fetch::Intercepted
        );
    }

    #[test]
    fn speed_ignores_connection_setup() {
        let r = json!({"http_code": 200, "size_download": 100_000, "time_total": 4.0, "time_pretransfer": 2.0});
        assert_eq!(kbps(&r, "size_download"), Some(50.0));
        let refused = json!({"http_code": 429, "size_download": 100, "time_total": 4.0, "time_pretransfer": 2.0});
        assert_eq!(kbps(&refused, "size_download"), None);
    }

    #[test]
    fn reads_signal() {
        let p = json!({"SPAirPortDataType": [{"spairport_airport_interfaces": [
            {"_name": "awdl0"},
            {"spairport_current_network_information": {"spairport_signal_noise": "-87 dBm / -101 dBm"}}
        ]}]});
        assert_eq!(parse_signal(&p), Some(-87));
    }
}

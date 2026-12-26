//! Things on this Mac that can get in the way: VPNs, Low Data Mode, the
//! clock and certificate checking. All read-only.

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::Value;

use crate::probe::{LOCAL, run, run_full};
use crate::verdict::{CertProblem, Tailscale, Vpn};

const TAILSCALE: &str = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";

// ---- VPNs ----

pub fn vpn(route: Option<&str>) -> Vpn {
    let processes = run("/bin/ps", &["-axo", "comm"], LOCAL).unwrap_or_default();
    let dns = run("/usr/sbin/scutil", &["--dns"], LOCAL).unwrap_or_default();
    Vpn {
        tunnel: route.is_some_and(is_tunnel),
        expressvpn: processes.lines().any(|p| p.ends_with("/expressvpnd")),
        tailscale: tailscale(),
        dns_through_tailscale: first_nameserver(&dns) == Some("100.100.100.100"),
    }
}

pub fn is_tunnel(interface: &str) -> bool {
    ["utun", "ipsec", "ppp", "tun"]
        .iter()
        .any(|t| interface.starts_with(t))
}

fn first_nameserver(dns: &str) -> Option<&str> {
    dns.lines()
        .find_map(|l| l.trim().strip_prefix("nameserver[0] : "))
}

fn tailscale() -> Tailscale {
    if !std::path::Path::new(TAILSCALE).exists() {
        return Tailscale::NotInstalled;
    }
    run(TAILSCALE, &["status", "--json", "--peers=false"], LOCAL)
        .and_then(|out| serde_json::from_str(&out).ok())
        .map_or(Tailscale::Off, |status| parse_tailscale(&status))
}

fn parse_tailscale(status: &Value) -> Tailscale {
    if status["BackendState"] != "Running" {
        Tailscale::Off
    } else if status["ExitNodeStatus"].is_object() {
        Tailscale::OnForEverything
    } else {
        Tailscale::On
    }
}

// ---- Low Data Mode ----

/// The per-network switch in wifi settings that makes macOS hold back
/// background traffic. The system calls such a network "constrained".
pub fn low_data_mode(device: &str) -> Option<bool> {
    run("/sbin/ifconfig", &["-v", device], LOCAL).map(|out| parse_low_data(&out))
}

fn parse_low_data(ifconfig: &str) -> bool {
    ifconfig
        .lines()
        .find_map(|l| l.trim().strip_prefix("xflags="))
        .is_some_and(|flags| flags.split(['<', ',', '>']).any(|f| f == "CONSTRAINED"))
}

// ---- Clock ----

/// How many seconds this Mac's clock is ahead of the web server that sent
/// these headers. A copy kept by Apple's servers carries its age.
pub fn clock_error(headers: &str) -> Option<i64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    Some(now - server_time(headers)?)
}

fn server_time(headers: &str) -> Option<i64> {
    let header = |name: &str| {
        headers.lines().find_map(|l| {
            let (key, value) = l.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        })
    };
    let age: i64 = header("Age").and_then(|a| a.parse().ok()).unwrap_or(0);
    Some(
        httpdate::parse_http_date(header("Date")?)
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_secs() as i64
            + age,
    )
}

// ---- Certificates ----

/// Does macOS itself accept these certificates? Browsers and most apps rely
/// on it, while curl has its own list, so the two can disagree. None if
/// macOS gave no clear answer. Sends no traffic (-L).
fn macos_trusts(certs: &str, host: &str) -> Option<bool> {
    let pem = pem_blocks(certs);
    if pem.is_empty() {
        return None;
    }
    let path: PathBuf = std::env::temp_dir().join(format!("inflight-{}.pem", std::process::id()));
    std::fs::write(&path, pem).ok()?;
    let file = path.to_string_lossy().into_owned();
    let args = ["verify-cert", "-L", "-c", &file, "-p", "ssl", "-n", host];
    let out = run_full("/usr/bin/security", &args, Duration::from_secs(8));
    std::fs::remove_file(&path).ok();
    out.map(|o| o.success)
}

fn pem_blocks(text: &str) -> String {
    const END: &str = "-----END CERTIFICATE-----";
    text.split("-----BEGIN CERTIFICATE-----")
        .skip(1)
        .filter_map(|b| b.split_once(END))
        .map(|(body, _)| format!("-----BEGIN CERTIFICATE-----{body}{END}\n"))
        .collect()
}

/// Claude answered curl: would the browser have been happy too?
pub fn check_good_certificate(certs: &str, host: &str) -> Option<CertProblem> {
    (!macos_trusts(certs, host)?).then_some(CertProblem::MacConfused)
}

/// A secure connection was rejected: find out whose fault it is.
pub fn explain_bad_certificate(host: &str, port: u16, clock_error: Option<i64>) -> CertProblem {
    if let Some(seconds) = clock_error.filter(|s| s.abs() > 600) {
        return CertProblem::WrongClock {
            minutes: seconds / 60,
        };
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
    let out = run("/usr/bin/openssl", &args, Duration::from_secs(15)).unwrap_or_default();
    match macos_trusts(&out, host) {
        Some(true) => CertProblem::MacConfused,
        _ => CertProblem::Swapped {
            issuer: issuer_name(&out),
        },
    }
}

/// Who signed the certificate, in a form fit for people.
fn issuer_name(s_client: &str) -> Option<String> {
    let issuer = s_client
        .lines()
        .find_map(|l| l.trim().strip_prefix("issuer="))?;
    let part = |key: &str| issuer.split('/').find_map(|p| p.strip_prefix(key));
    part("O=").or_else(|| part("CN=")).map(|name| {
        // It comes from the network: keep terminal control codes out.
        name.chars().filter(|c| !c.is_control()).take(60).collect()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_tailscale_state() {
        assert_eq!(
            parse_tailscale(&json!({"BackendState": "Stopped"})),
            Tailscale::Off
        );
        assert_eq!(
            parse_tailscale(&json!({"BackendState": "Running"})),
            Tailscale::On
        );
        let exit = json!({"BackendState": "Running", "ExitNodeStatus": {"Online": true}});
        assert_eq!(parse_tailscale(&exit), Tailscale::OnForEverything);
    }

    #[test]
    fn reads_low_data_mode() {
        let on = "en0: flags=8863<UP> mtu 1500 index 14 constrained\n\txflags=4000200<CONSTRAINED,INBAND_WAKE_PKT>\n";
        assert!(parse_low_data(on));
        assert!(!parse_low_data(
            "en0: flags=8863<UP> mtu 1500\n\txflags=4000000<INBAND_WAKE_PKT>\n"
        ));
    }

    /// The shape of a real answer from Apple: a day-old copy, so Date alone would be wrong.
    #[test]
    fn server_time_counts_the_age_of_the_copy() {
        let headers = "HTTP/1.1 200 OK\r\nDate: Thu, 01 Jan 2026 00:00:00 GMT\r\nAge: 114215\r\n";
        // 2 Jan 2026, 07:43:35 UTC
        assert_eq!(server_time(headers), Some(1_767_339_815));
        let fresh = headers.replace("Age: 114215\r\n", "");
        assert_eq!(
            server_time(headers).unwrap() - server_time(&fresh).unwrap(),
            114_215
        );
    }

    #[test]
    fn extracts_certificates_and_issuer() {
        let out = "junk\nissuer=/C=FR/O=Cabin Wifi/CN=proxy\n-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\njunk";
        assert_eq!(
            pem_blocks(out),
            "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n"
        );
        assert_eq!(issuer_name(out).as_deref(), Some("Cabin Wifi"));
        assert_eq!(
            issuer_name("issuer=/CN=portal\n").as_deref(),
            Some("portal")
        );
    }

    #[test]
    fn finds_dns_owner_and_tunnels() {
        assert_eq!(
            first_nameserver("resolver #1\n  nameserver[0] : 100.100.100.100\n"),
            Some("100.100.100.100")
        );
        assert!(is_tunnel("utun4"));
        assert!(!is_tunnel("en0"));
    }
}

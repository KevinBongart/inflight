//! What this Mac knows without using the internet: its wifi, address and
//! route, VPNs and Low Data Mode. All read-only, and sends no traffic.

use std::path::Path;
use std::time::Duration;

use serde_json::Value;

use crate::command::{LOCAL, run};
use crate::report::{Address, Tailscale, Vpn, Wifi};

const TAILSCALE: &str = "/Applications/Tailscale.app/Contents/MacOS/Tailscale";
/// Tailscale's own name server, the same on every Mac.
const TAILSCALE_DNS: &str = "100.100.100.100";

fn stdout(program: &str, args: &[&str]) -> Option<String> {
    run(program, args, LOCAL).map(|o| o.stdout)
}

// ---- Wifi and address ----

/// "en0" on most Macs.
pub fn wifi_device() -> Option<String> {
    parse_wifi_device(&stdout(
        "/usr/sbin/networksetup",
        &["-listallhardwareports"],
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
    let power = stdout("/usr/sbin/networksetup", &["-getairportpower", device]);
    if power.is_some_and(|p| p.trim().ends_with(": Off")) {
        return (Wifi::Off, Address::Missing);
    }
    let summary = stdout("/usr/sbin/ipconfig", &["getsummary", device]);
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
    let address = match ips.iter().find(|ip| !is_self_assigned(ip)) {
        Some(ip) => Address::Assigned {
            ip: (*ip).to_string(),
            lease_until: field("LeaseExpirationTime").and_then(time_of_day),
        },
        None if ips.is_empty() => Address::Missing,
        None => Address::SelfAssigned,
    };
    (Wifi::Joined, address)
}

/// Addresses a Mac gives itself, which reach nothing beyond the local network.
fn is_self_assigned(ip: &str) -> bool {
    ip.starts_with("169.254.") || ip.to_ascii_lowercase().starts_with("fe80:")
}

/// "01/02/2026 18:38:45" to "18:38".
fn time_of_day(date: &str) -> Option<String> {
    date.split(' ').nth(1)?.get(..5).map(str::to_string)
}

/// The interface internet traffic leaves by: the wifi device normally,
/// "utun…" behind a VPN, None when there is no way out. Asks about a real
/// address because VPNs often leave the "default" route untouched.
pub fn internet_route() -> Option<String> {
    parse_route(&stdout("/sbin/route", &["-n", "get", "1.1.1.1"])?)
}

fn parse_route(route: &str) -> Option<String> {
    route
        .lines()
        .find_map(|l| l.trim().strip_prefix("interface: ").map(str::to_string))
}

/// Wifi signal strength. macOS takes several seconds to answer.
pub fn signal_dbm() -> Option<i32> {
    if let Ok(simulated) = std::env::var("INFLIGHT_SIGNAL") {
        return simulated.parse().ok();
    }
    let args = ["SPAirPortDataType", "-json", "-detailLevel", "basic"];
    let out = run("/usr/sbin/system_profiler", &args, Duration::from_secs(12))?;
    parse_signal(&serde_json::from_str(&out.stdout).ok()?)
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

// ---- VPNs ----

pub fn vpn(route: Option<&str>) -> Vpn {
    let processes = stdout("/bin/ps", &["-axo", "comm"]).unwrap_or_default();
    let dns = stdout("/usr/sbin/scutil", &["--dns"]).unwrap_or_default();
    Vpn {
        tunnel: route.is_some_and(is_tunnel),
        expressvpn: runs_expressvpn(&processes),
        tailscale: tailscale(),
        dns_through_tailscale: first_nameserver(&dns) == Some(TAILSCALE_DNS),
    }
}

pub fn is_tunnel(interface: &str) -> bool {
    ["utun", "ipsec", "ppp", "tun"]
        .iter()
        .any(|t| interface.starts_with(t))
}

fn runs_expressvpn(processes: &str) -> bool {
    processes.lines().any(|p| p.ends_with("/expressvpnd"))
}

fn first_nameserver(dns: &str) -> Option<&str> {
    dns.lines()
        .find_map(|l| l.trim().strip_prefix("nameserver[0] : "))
}

fn tailscale() -> Tailscale {
    if !Path::new(TAILSCALE).exists() {
        return Tailscale::NotInstalled;
    }
    stdout(TAILSCALE, &["status", "--json", "--peers=false"])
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
    stdout("/sbin/ifconfig", &["-v", device]).map(|out| parse_low_data(&out))
}

fn parse_low_data(ifconfig: &str) -> bool {
    ifconfig
        .lines()
        .find_map(|l| l.trim().strip_prefix("xflags="))
        .is_some_and(|flags| flags.split(['<', ',', '>']).any(|f| f == "CONSTRAINED"))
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
    fn address_without_a_lease_time_still_counts() {
        for odd in ["LeaseExpirationTime : soon", "LeaseExpirationTime : a é"] {
            let summary = SUMMARY.replace("LeaseExpirationTime : 01/02/2026 18:38:45", odd);
            let (_, address) = parse_summary(&summary);
            assert!(
                matches!(
                    address,
                    Address::Assigned {
                        lease_until: None,
                        ..
                    }
                ),
                "{odd}"
            );
        }
    }

    #[test]
    fn spots_addresses_the_mac_made_up() {
        for made_up in ["169.254.10.20", "fe80::1c2d:3e4f", "FE80::1"] {
            let summary = SUMMARY.replace("10.0.0.23", made_up);
            let expected = (Wifi::Joined, Address::SelfAssigned);
            assert_eq!(parse_summary(&summary), expected, "{made_up}");
        }
    }

    #[test]
    fn a_real_address_wins_over_a_made_up_one() {
        let both = SUMMARY.replace("0 : 10.0", "0 : 169.254.1.1\n        1 : 10.0");
        let (_, address) = parse_summary(&both);
        assert!(matches!(address, Address::Assigned { ip, .. } if ip == "10.0.0.23"));
    }

    #[test]
    fn spots_missing_address_and_missing_network() {
        let joined = "<dictionary> {\n  LinkStatusActive : TRUE\n}";
        assert_eq!(parse_summary(joined), (Wifi::Joined, Address::Missing));
        let nothing = (Wifi::NotJoined, Address::Missing);
        assert_eq!(parse_summary(""), nothing);
        let inactive = SUMMARY.replace("Active : TRUE", "Active : FALSE");
        assert_eq!(parse_summary(&inactive), nothing);
    }

    #[test]
    fn no_wifi_hardware() {
        assert_eq!(wifi_and_address(None), (Wifi::NoHardware, Address::Missing));
    }

    #[test]
    fn finds_wifi_device() {
        let ports = "\nHardware Port: Thunderbolt Bridge\nDevice: bridge0\n\nHardware Port: Wi-Fi\nDevice: en0\n";
        assert_eq!(parse_wifi_device(ports).as_deref(), Some("en0"));
        for none in [
            "",
            "Hardware Port: Ethernet\nDevice: en4\n",
            "Hardware Port: Wi-Fi",
        ] {
            assert_eq!(parse_wifi_device(none), None, "{none}");
        }
    }

    #[test]
    fn finds_the_way_out() {
        let route =
            "   route to: 1.1.1.1\ndestination: default\n  interface: utun4\n      flags: <UP>\n";
        assert_eq!(parse_route(route).as_deref(), Some("utun4"));
        assert_eq!(parse_route("route: writing to routing socket"), None);
    }

    #[test]
    fn reads_signal() {
        let profile = |signal: Value| {
            json!({"SPAirPortDataType": [{"spairport_airport_interfaces": [
                {"_name": "awdl0"},
                {"spairport_current_network_information": {"spairport_signal_noise": signal}}
            ]}]})
        };
        assert_eq!(
            parse_signal(&profile("-87 dBm / -101 dBm".into())),
            Some(-87)
        );
        for odd in [Value::Null, "".into(), "weak".into(), 12.into()] {
            assert_eq!(parse_signal(&profile(odd)), None);
        }
        assert_eq!(parse_signal(&json!({})), None);
    }

    #[test]
    fn recognises_tunnels() {
        for tunnel in ["utun4", "ipsec0", "ppp0", "tun1"] {
            assert!(is_tunnel(tunnel), "{tunnel}");
        }
        for direct in ["en0", "bridge0", "lo0", ""] {
            assert!(!is_tunnel(direct), "{direct}");
        }
    }

    #[test]
    fn finds_expressvpn_service() {
        let path = "/Library/Application Support/com.expressvpn.ExpressVPN/expressvpnd";
        assert!(runs_expressvpn(&format!("/sbin/launchd\n{path}\n")));
        assert!(!runs_expressvpn("/sbin/launchd\n/tmp/notexpressvpnd\n"));
    }

    #[test]
    fn finds_first_name_server() {
        let dns = "resolver #1\n  nameserver[0] : 100.100.100.100\n  nameserver[1] : 1.1.1.1\n";
        assert_eq!(first_nameserver(dns), Some(TAILSCALE_DNS));
        assert_eq!(first_nameserver("No DNS configuration available"), None);
    }

    #[test]
    fn reads_tailscale_state() {
        let cases = [
            (json!({}), Tailscale::Off),
            (json!({"BackendState": "Stopped"}), Tailscale::Off),
            (json!({"BackendState": "NeedsLogin"}), Tailscale::Off),
            (json!({"BackendState": "Running"}), Tailscale::On),
            (
                json!({"BackendState": "Running", "ExitNodeStatus": null}),
                Tailscale::On,
            ),
            (
                json!({"BackendState": "Running", "ExitNodeStatus": {"Online": true}}),
                Tailscale::OnForEverything,
            ),
        ];
        for (status, expected) in cases {
            assert_eq!(parse_tailscale(&status), expected, "{status}");
        }
    }

    #[test]
    fn reads_low_data_mode() {
        let on = "en0: flags=8863<UP> mtu 1500 index 14 constrained\n\txflags=4000200<CONSTRAINED,INBAND_WAKE_PKT>\n";
        assert!(parse_low_data(on));
        for off in [
            "en0: flags=8863<UP> mtu 1500\n\txflags=4000000<INBAND_WAKE_PKT>\n",
            "\txflags=4000000<NOT_CONSTRAINED>\n",
            "",
        ] {
            assert!(!parse_low_data(off), "{off}");
        }
    }
}

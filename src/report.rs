//! What the checks found. Plain data, shared by the code that measures
//! (`mac`, `web`, `certificates`), judges (`verdict`) and prints (`show`).

use std::fmt;

/// Result of one small web request.
#[derive(Debug, Clone, PartialEq)]
pub enum Fetch {
    /// Got an HTTP answer.
    Answered { status: u16, seconds: f64 },
    /// The site's certificate was rejected, which is what login pages cause.
    Intercepted,
    /// Connected, then hung up on while setting up the secure connection.
    Cut,
    /// The site's name couldn't be turned into an address (DNS).
    NameNotFound,
    /// No answer; the text says why.
    Failed(String),
    /// Not worth the traffic this time.
    Skipped,
}

impl Fetch {
    /// The site answered and is willing to serve us.
    pub fn ok(&self) -> bool {
        matches!(self, Fetch::Answered { status, .. } if *status < 500 && *status != 403)
    }

    pub fn timed_out() -> Self {
        Fetch::Failed("no answer in time".into())
    }
}

pub fn successes(fetches: &[Fetch]) -> usize {
    fetches.iter().filter(|f| f.ok()).count()
}

/// The typical time of the requests that worked.
pub fn median_seconds(fetches: &[Fetch]) -> Option<f64> {
    let mut times: Vec<f64> = fetches
        .iter()
        .filter_map(|f| match f {
            Fetch::Answered { seconds, .. } if f.ok() => Some(*seconds),
            _ => None,
        })
        .collect();
    times.sort_by(f64::total_cmp);
    let upper = times.get(times.len() / 2)?;
    let lower = times.get((times.len() - 1) / 2)?;
    Some(f64::midpoint(*lower, *upper))
}

#[derive(Debug, Clone, PartialEq)]
pub enum Portal {
    /// Apple's test page came back untouched: nothing is in the way.
    Clear { seconds: f64 },
    /// Something else came back: we are being sent to a login page.
    LoginRequired { url: Option<String> },
    /// The test page did not load, so we cannot tell.
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    Assigned {
        ip: String,
        /// Time of day, such as "18:38".
        lease_until: Option<String>,
    },
    /// 169.254.x.x: the Mac made up an address because nobody gave it one.
    SelfAssigned,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wifi {
    NoHardware,
    Off,
    NotJoined,
    Joined,
}

/// How many site names could be looked up (DNS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Names {
    pub found: usize,
    pub asked: usize,
}

impl Names {
    pub fn some_missing(self) -> bool {
        self.found < self.asked
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Ping {
    Answered {
        loss_percent: f64,
        avg_ms: Option<f64>,
    },
    /// Some networks block ping, so on its own this proves nothing.
    NoReply,
    /// This Mac itself refused to send, which is what a firewall or a VPN's
    /// kill switch does.
    Refused,
}

/// Kilobytes per second in each direction, when measurable.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Speed {
    pub down: Option<f64>,
    pub up: Option<f64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tailscale {
    NotInstalled,
    Off,
    /// Only reaches your own machines; the internet goes out normally.
    On,
    /// Using an exit node: all traffic goes through it.
    OnForEverything,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vpn {
    /// Internet traffic really goes through a VPN right now.
    pub tunnel: bool,
    /// ExpressVPN's background service is running, connected or not.
    pub expressvpn: bool,
    pub tailscale: Tailscale,
    pub dns_through_tailscale: bool,
}

/// An app that may own the tunnel, or block traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnApp {
    Tailscale,
    ExpressVpn,
    Unknown,
}

impl fmt::Display for VpnApp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            VpnApp::Tailscale => "Tailscale",
            VpnApp::ExpressVpn => "ExpressVPN",
            VpnApp::Unknown => "a VPN",
        })
    }
}

impl Vpn {
    /// The likeliest owner of the tunnel, or of a block.
    pub fn culprit(self) -> VpnApp {
        if self.tailscale == Tailscale::OnForEverything {
            VpnApp::Tailscale
        } else if self.expressvpn {
            VpnApp::ExpressVpn
        } else {
            VpnApp::Unknown
        }
    }
}

/// Why secure connections are being rejected.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertProblem {
    /// Certificates look expired because this Mac has the wrong time.
    WrongClock { minutes: i64 },
    /// The network answers in the site's place, with its own certificate.
    Swapped { issuer: Option<String> },
    /// Rejected a moment ago, but genuine when looked at again.
    Passing,
    /// The certificate is fine, but this Mac says it isn't.
    MacConfused,
}

/// Everything one round of checks found.
#[derive(Debug, Clone)]
pub struct Report {
    pub vpn: Vpn,
    /// This Mac refused to send anything, although it has a way out.
    pub blocked_on_mac: bool,
    pub cert_problem: Option<CertProblem>,
    pub wifi: Wifi,
    pub address: Address,
    pub portal: Portal,
    pub names: Names,
    pub ping: Ping,
    /// A secure page unrelated to Claude, to tell "internet down" from
    /// "Claude down".
    pub other_site: Fetch,
    /// Every try at reaching Claude.
    pub claude: Vec<Fetch>,
    pub speed: Speed,
    pub signal_dbm: Option<i32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answered(status: u16, seconds: f64) -> Fetch {
        Fetch::Answered { status, seconds }
    }

    #[test]
    fn only_a_willing_answer_counts_as_success() {
        for status in [200, 204, 302, 401, 404, 429] {
            assert!(answered(status, 1.0).ok(), "{status}");
        }
        for status in [403, 500, 503, 529] {
            assert!(!answered(status, 1.0).ok(), "{status}");
        }
        for fetch in [
            Fetch::Intercepted,
            Fetch::Cut,
            Fetch::NameNotFound,
            Fetch::Skipped,
            Fetch::timed_out(),
        ] {
            assert!(!fetch.ok(), "{fetch:?}");
        }
    }

    #[test]
    fn median_of_odd_even_and_no_requests() {
        assert_eq!(median_seconds(&[]), None);
        assert_eq!(median_seconds(&[Fetch::Cut]), None);
        assert_eq!(median_seconds(&[answered(200, 3.0)]), Some(3.0));
        let two = [answered(200, 7.0), answered(200, 3.0)];
        assert_eq!(median_seconds(&two), Some(5.0));
        let three = [
            answered(200, 9.0),
            answered(200, 1.0),
            answered(200, 2.0),
            answered(500, 99.0),
        ];
        assert_eq!(median_seconds(&three), Some(2.0));
    }

    #[test]
    fn names_the_likeliest_vpn() {
        let vpn = |expressvpn, tailscale| Vpn {
            tunnel: true,
            expressvpn,
            tailscale,
            dns_through_tailscale: false,
        };
        let culprit = |e, t| vpn(e, t).culprit().to_string();
        assert_eq!(culprit(true, Tailscale::OnForEverything), "Tailscale");
        assert_eq!(culprit(true, Tailscale::On), "ExpressVPN");
        assert_eq!(culprit(false, Tailscale::On), "a VPN");
    }
}

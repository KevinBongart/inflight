//! Turns raw measurements into one plain answer. No I/O here, so every
//! situation can be unit-tested without a broken network.

use std::time::Duration;

/// Result of one small web request.
#[derive(Debug, Clone, PartialEq)]
pub enum Fetch {
    /// Got an HTTP answer.
    Answered { status: u16, seconds: f64 },
    /// The secure connection was tampered with, which is what login pages do.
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
    fn ok(&self) -> bool {
        matches!(self, Fetch::Answered { status, .. } if *status < 500 && *status != 403)
    }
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

#[derive(Debug, Clone, PartialEq)]
pub enum Address {
    Assigned {
        ip: String,
        lease_until: Option<String>,
    },
    /// 169.254.x.x: the Mac made up an address because nobody gave it one.
    SelfAssigned,
    Missing,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Wifi {
    NoHardware,
    Off,
    NotJoined,
    Joined,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Ping {
    pub loss_percent: f64,
    pub avg_ms: Option<f64>,
}

/// Kilobytes per second in each direction, when measurable.
#[derive(Debug, Clone, Default, PartialEq)]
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

#[derive(Debug, Clone, PartialEq)]
pub struct Vpn {
    /// Internet traffic really goes through a VPN right now.
    pub tunnel: bool,
    /// ExpressVPN's background service is running, connected or not.
    pub expressvpn: bool,
    pub tailscale: Tailscale,
    pub dns_through_tailscale: bool,
}

impl Vpn {
    /// The likeliest owner of the tunnel, or of a block.
    pub fn culprit(&self) -> &'static str {
        match self {
            Vpn {
                tailscale: Tailscale::OnForEverything,
                ..
            } => "Tailscale",
            Vpn {
                expressvpn: true, ..
            } => "ExpressVPN",
            _ => "a VPN",
        }
    }

    fn how_to_disable(&self) -> &'static str {
        match self.culprit() {
            "Tailscale" => "Click Tailscale in the menu bar and disconnect.",
            "ExpressVPN" => {
                "Open ExpressVPN and disconnect. If that isn't enough, turn off Network Lock in its settings, then quit it."
            }
            _ => "Turn off any VPN or firewall app you have running.",
        }
    }
}

/// Why secure connections are being rejected.
#[derive(Debug, Clone, PartialEq)]
pub enum CertProblem {
    /// Certificates look expired because this Mac has the wrong time.
    WrongClock { minutes: i64 },
    /// The network answers in the site's place, with its own certificate.
    Swapped { issuer: Option<String> },
    /// The certificate is fine, but this Mac says it isn't.
    MacConfused,
}

#[derive(Debug, Clone)]
pub struct Report {
    pub vpn: Vpn,
    /// This Mac refused to send anything, although it has a way out.
    pub blocked_on_mac: bool,
    pub cert_problem: Option<CertProblem>,
    pub wifi: Wifi,
    pub address: Address,
    pub portal: Portal,
    /// Site names found, out of site names looked up.
    pub names: (usize, usize),
    pub ping: Option<Ping>,
    /// A secure page unrelated to Claude, to tell "internet down" from "Claude down".
    pub other_site: Fetch,
    pub claude: Vec<Fetch>,
    pub speed: Speed,
    pub signal_dbm: Option<i32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Yes,
    Struggling,
    No,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    KeepGoing,
    Wait,
    OpenPortal,
    JoinWifi,
    Reconnect,
    WaitForClaude,
    DisableVpn,
    FixClock,
    Reboot,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub level: Level,
    pub action: Action,
    pub headline: String,
    pub advice: String,
}

/// A fresh connection needs about four round trips, so even a healthy
/// satellite link takes 3 seconds or so. Beyond this it is properly slow.
const SLOW_SECONDS: f64 = 6.0;
/// Claude Code uploads the whole conversation with every message, often
/// hundreds of kB, so a slow upload looks exactly like a hang.
const SLOW_UPLOAD_KBPS: f64 = 15.0;
/// Pings lost before we call it patchy: two of the three.
const HEAVY_LOSS_PERCENT: f64 = 60.0;
/// How long to blame the satellite before suggesting a reconnect.
pub const PATIENCE: Duration = Duration::from_secs(5 * 60);

pub const WEAK_SIGNAL_DBM: i32 = -80;

pub fn median_seconds(fetches: &[Fetch]) -> Option<f64> {
    let mut times: Vec<f64> = fetches
        .iter()
        .filter_map(|f| match f {
            Fetch::Answered { seconds, .. } if f.ok() => Some(*seconds),
            _ => None,
        })
        .collect();
    times.sort_by(f64::total_cmp);
    times.get(times.len() / 2).copied()
}

pub fn successes(fetches: &[Fetch]) -> usize {
    fetches.iter().filter(|f| f.ok()).count()
}

/// `down_for` is how long Claude has been unreachable, when we have been watching.
pub fn judge(r: &Report, down_for: Option<Duration>) -> Verdict {
    let ok = successes(&r.claude);
    // Reaching Claude is the best evidence there is: it wins over any
    // oddity in the layers below.
    if ok > 0 {
        return judge_reachable(r, ok);
    }
    judge_unreachable(r, down_for)
}

fn verdict(level: Level, action: Action, headline: &str, advice: &str) -> Verdict {
    Verdict {
        level,
        action,
        headline: headline.into(),
        advice: advice.into(),
    }
}

/// Judges a successful quick request to Claude, when nothing else was checked.
pub fn judge_quick(claude: &[Fetch]) -> Verdict {
    match median_seconds(claude) {
        Some(s) if s > SLOW_SECONDS => very_slow(s),
        _ => works(),
    }
}

fn works() -> Verdict {
    verdict(
        Level::Yes,
        Action::KeepGoing,
        "Claude should work",
        "If it seems stuck for more than 2 minutes, press Esc and tell it to continue.",
    )
}

fn very_slow(seconds: f64) -> Verdict {
    verdict(
        Level::Struggling,
        Action::Wait,
        "Claude works, but very slowly",
        &format!("A tiny request takes {seconds:.0} seconds. {PATIENT}"),
    )
}

const PATIENT: &str = "Be patient and don't reconnect. If nothing moves for 3 minutes, press Esc and tell it to continue.";

fn judge_reachable(r: &Report, ok: usize) -> Verdict {
    if r.cert_problem == Some(CertProblem::MacConfused) {
        return mac_confused(
            Level::Struggling,
            "Claude answers, but your Mac rejects valid certificates",
        );
    }
    let total = r.claude.len();
    let seconds = median_seconds(&r.claude).unwrap_or_default();
    let slow_upload = r.speed.up.is_some_and(|kbps| kbps < SLOW_UPLOAD_KBPS);

    let (headline, reason) = if ok < total {
        (
            "Claude works on and off",
            format!("Only {ok} of {total} tries got through."),
        )
    } else if seconds > SLOW_SECONDS {
        (
            "Claude works, but very slowly",
            format!("A tiny request takes {seconds:.0} seconds."),
        )
    } else if r.names.0 < r.names.1 {
        (
            "Claude works, but the network is patchy",
            "Looking up site names (DNS) keeps failing, so Claude may stall now and then."
                .to_string(),
        )
    } else if r
        .ping
        .as_ref()
        .is_some_and(|p| p.loss_percent >= HEAVY_LOSS_PERCENT && p.loss_percent < 100.0)
    {
        (
            "Claude works, but the network is patchy",
            "A lot of traffic gets lost on the way, so Claude may stall now and then.".to_string(),
        )
    } else if slow_upload {
        (
            "Claude works, but sending is very slow",
            "Long conversations will take a while to send.".to_string(),
        )
    } else {
        return works();
    };
    let mut advice = format!("{reason} {PATIENT}");
    if r.vpn.tunnel {
        advice.push_str(&format!(
            " You're going through {}, which slows things down. {}",
            r.vpn.culprit(),
            r.vpn.how_to_disable()
        ));
    }
    if r.names.0 < r.names.1 && r.vpn.dns_through_tailscale {
        advice.push_str(" Tailscale is handling name lookups: try disconnecting it.");
    }
    if r.signal_dbm.is_some_and(|dbm| dbm < WEAK_SIGNAL_DBM) {
        advice.push_str(
            " Your wifi signal is weak too: moving the laptop away from metal or bags may help.",
        );
    }
    verdict(Level::Struggling, Action::Wait, headline, &advice)
}

fn mac_confused(level: Level, headline: &str) -> Verdict {
    verdict(
        level,
        Action::Reboot,
        headline,
        "The wifi and the sites are fine; your Mac's own certificate check is stuck. Reboot the Mac: this is the one case where it really helps.",
    )
}

fn judge_certificates(problem: &CertProblem) -> Verdict {
    match problem {
        CertProblem::WrongClock { minutes } => verdict(
            Level::No,
            Action::FixClock,
            &format!(
                "Your Mac's clock is off by {} minutes, so certificates look invalid",
                minutes.abs()
            ),
            "In System Settings, General, Date & Time, turn \"set time automatically\" off and on, or set it by hand.",
        ),
        CertProblem::Swapped { issuer } => {
            let by = issuer
                .as_ref()
                .map(|i| format!(" (signed by \"{i}\")"))
                .unwrap_or_default();
            verdict(
                Level::No,
                Action::OpenPortal,
                &format!("The wifi is answering in place of secure sites{by}"),
                "Usually your login or pass has lapsed. Run `inflight portal` and log in again; if no login page shows up, turn wifi off and on. Don't click past certificate warnings.",
            )
        }
        CertProblem::MacConfused => {
            mac_confused(Level::No, "Your Mac is rejecting valid certificates")
        }
    }
}

fn judge_unreachable(r: &Report, down_for: Option<Duration>) -> Verdict {
    if r.blocked_on_mac {
        return verdict(
            Level::No,
            Action::DisableVpn,
            &format!(
                "Something on this Mac blocks the internet, probably {}",
                r.vpn.culprit()
            ),
            &format!("The wifi isn't the problem. {}", r.vpn.how_to_disable()),
        );
    }
    if matches!(r.portal, Portal::LoginRequired { .. }) {
        let vpn_first = if r.vpn.tunnel {
            format!(
                "Your VPN can hide the login page. {} Then run",
                r.vpn.how_to_disable()
            )
        } else {
            "Run".to_string()
        };
        return verdict(
            Level::No,
            Action::OpenPortal,
            "The wifi wants you to log in again",
            &format!(
                "{vpn_first} `inflight portal` to open the login page, and sign in with the pass you already paid for."
            ),
        );
    }
    if let Some(problem) = &r.cert_problem {
        return judge_certificates(problem);
    }
    let nothing_works = !r.other_site.ok() && !matches!(r.portal, Portal::Clear { .. });
    if r.vpn.tunnel && nothing_works {
        return verdict(
            Level::No,
            Action::DisableVpn,
            &format!("Nothing gets through {}", r.vpn.culprit()),
            &format!(
                "Try without it before blaming the wifi. {}",
                r.vpn.how_to_disable()
            ),
        );
    }

    let internet_works = r.other_site.ok() || matches!(r.portal, Portal::Clear { .. });
    if internet_works && r.claude.iter().all(|f| *f == Fetch::NameNotFound) {
        return verdict(
            Level::No,
            Action::Wait,
            "The internet works, but your Mac can't find Claude's address",
            "macOS remembers a failed lookup for a while, even once it would work again. It usually clears within a minute or two, so check again then. To clear it now, run: sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder",
        );
    }

    if r.other_site.ok() {
        let refused = r
            .claude
            .iter()
            .any(|f| matches!(f, Fetch::Answered { status: 403, .. }));
        return if refused {
            verdict(
                Level::No,
                Action::WaitForClaude,
                "Claude is refusing this connection",
                "The internet works, but Claude rejects requests from this network. Reconnecting won't help; a VPN might.",
            )
        } else {
            verdict(
                Level::No,
                Action::WaitForClaude,
                "The internet works, but Claude can't be reached",
                "Either Claude is having trouble or this network blocks it. Wait a few minutes; reconnecting or rebooting won't help.",
            )
        };
    }

    if r.claude.iter().all(|f| *f == Fetch::Cut) {
        return verdict(
            Level::No,
            Action::Wait,
            "The wifi hangs up on secure connections",
            "This often passes by itself. Wait a few minutes; if it doesn't, run `inflight portal` in case your pass needs a new login.",
        );
    }

    // Some sign of life beyond the plane: leave the connection alone.
    if matches!(r.portal, Portal::Clear { .. }) {
        return verdict(
            Level::No,
            Action::Wait,
            "The connection is barely alive",
            "You're logged in and some traffic gets through, but not enough for Claude. Wait a few minutes and don't reconnect.",
        );
    }
    if r.ping.as_ref().is_some_and(|p| p.loss_percent < 100.0) {
        return verdict(
            Level::No,
            Action::Wait,
            "The connection is barely alive",
            "Pings get through, but web pages don't. Wait a few minutes. If it stays like this, run `inflight portal` in case you need to log in again.",
        );
    }

    match (&r.wifi, &r.address) {
        (Wifi::NoHardware, _) => {
            return verdict(
                Level::No,
                Action::JoinWifi,
                "This Mac has no wifi and no internet",
                "Connect to a network first.",
            );
        }
        (Wifi::Off, _) => {
            return verdict(
                Level::No,
                Action::JoinWifi,
                "Wifi is turned off",
                "Turn it on from the menu bar and join the onboard network.",
            );
        }
        (Wifi::NotJoined, _) => {
            return verdict(
                Level::No,
                Action::JoinWifi,
                "You're not on any wifi network",
                "Pick the onboard network from the wifi menu.",
            );
        }
        (Wifi::Joined, Address::SelfAssigned | Address::Missing) => {
            return verdict(
                Level::No,
                Action::Reconnect,
                "The wifi hasn't given your Mac an address",
                "Turn wifi off, wait 10 seconds and turn it on again. If that fails twice, reboot the Mac.",
            );
        }
        (Wifi::Joined, Address::Assigned { .. }) => {}
    }

    match down_for {
        Some(d) if d >= PATIENCE => verdict(
            Level::No,
            Action::Reconnect,
            "No internet for a while now",
            "Turn wifi off and on once, then run `inflight portal` in case you need to log in again. If that changes nothing, it's the plane: rebooting won't help.",
        ),
        _ => verdict(
            Level::No,
            Action::Wait,
            "You're on the wifi, but it has no internet right now",
            "It's most likely the plane's satellite link. Wait 5 minutes (`inflight watch` tells you when it's back). If it's still down, turn wifi off and on, then run `inflight portal`.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answered(seconds: f64) -> Fetch {
        Fetch::Answered {
            status: 200,
            seconds,
        }
    }

    fn failed() -> Fetch {
        Fetch::Failed("timed out".into())
    }

    fn healthy() -> Report {
        Report {
            vpn: Vpn {
                tunnel: false,
                expressvpn: true,
                tailscale: Tailscale::Off,
                dns_through_tailscale: false,
            },
            blocked_on_mac: false,
            cert_problem: None,
            wifi: Wifi::Joined,
            address: Address::Assigned {
                ip: "10.0.0.23".into(),
                lease_until: None,
            },
            portal: Portal::Clear { seconds: 1.4 },
            names: (3, 3),
            ping: Some(Ping {
                loss_percent: 0.0,
                avg_ms: Some(700.0),
            }),
            other_site: answered(2.0),
            claude: vec![answered(3.2), answered(3.5), answered(3.1)],
            speed: Speed {
                down: Some(200.0),
                up: Some(60.0),
            },
            signal_dbm: Some(-60),
        }
    }

    /// On the wifi with an address, but nothing gets out.
    fn dead() -> Report {
        Report {
            portal: Portal::Unknown("timed out".into()),
            ping: Some(Ping {
                loss_percent: 100.0,
                avg_ms: None,
            }),
            other_site: failed(),
            claude: vec![failed(), failed(), failed()],
            speed: Speed::default(),
            ..healthy()
        }
    }

    fn outcome(r: &Report) -> (Level, Action) {
        let v = judge(r, None);
        (v.level, v.action)
    }

    #[test]
    fn normal_satellite_latency_is_fine() {
        assert_eq!(outcome(&healthy()), (Level::Yes, Action::KeepGoing));
    }

    #[test]
    fn lost_or_slow_requests_mean_be_patient() {
        let flaky = Report {
            claude: vec![answered(3.0), failed(), answered(3.0)],
            ..healthy()
        };
        assert_eq!(outcome(&flaky), (Level::Struggling, Action::Wait));
        let slow = Report {
            claude: vec![answered(9.0), answered(11.0), answered(3.0)],
            ..healthy()
        };
        assert_eq!(outcome(&slow), (Level::Struggling, Action::Wait));
        let upload = Report {
            speed: Speed {
                down: Some(200.0),
                up: Some(4.0),
            },
            ..healthy()
        };
        assert_eq!(outcome(&upload), (Level::Struggling, Action::Wait));
    }

    #[test]
    fn patchy_network_is_not_a_plain_yes() {
        let names = Report {
            names: (1, 3),
            ..healthy()
        };
        assert_eq!(outcome(&names), (Level::Struggling, Action::Wait));
        let ping = Some(Ping {
            loss_percent: 60.0,
            avg_ms: Some(905.0),
        });
        assert_eq!(
            outcome(&Report { ping, ..healthy() }),
            (Level::Struggling, Action::Wait)
        );
    }

    #[test]
    fn unmeasured_speed_does_not_change_the_answer() {
        let r = Report {
            speed: Speed::default(),
            signal_dbm: None,
            ..healthy()
        };
        assert_eq!(outcome(&r), (Level::Yes, Action::KeepGoing));
    }

    #[test]
    fn working_claude_wins_over_odd_lower_layers() {
        let r = Report {
            wifi: Wifi::Off,
            address: Address::Missing,
            ping: Some(Ping {
                loss_percent: 100.0,
                avg_ms: None,
            }),
            ..healthy()
        };
        assert_eq!(outcome(&r), (Level::Yes, Action::KeepGoing));
    }

    fn tunnelled() -> Vpn {
        Vpn {
            tunnel: true,
            ..healthy().vpn
        }
    }

    #[test]
    fn login_page() {
        let r = Report {
            portal: Portal::LoginRequired { url: None },
            ..dead()
        };
        assert_eq!(outcome(&r), (Level::No, Action::OpenPortal));
        let v = judge(
            &Report {
                vpn: tunnelled(),
                ..r
            },
            None,
        );
        assert!(v.advice.starts_with("Your VPN can hide"));
    }

    #[test]
    fn certificate_problems_each_get_their_own_fix() {
        let with = |p| Report {
            cert_problem: Some(p),
            claude: vec![Fetch::Intercepted],
            ..dead()
        };
        let swapped = CertProblem::Swapped {
            issuer: Some("Cabin Wifi".into()),
        };
        assert_eq!(outcome(&with(swapped)), (Level::No, Action::OpenPortal));
        assert_eq!(
            outcome(&with(CertProblem::WrongClock { minutes: -90 })),
            (Level::No, Action::FixClock)
        );
        assert_eq!(
            outcome(&with(CertProblem::MacConfused)),
            (Level::No, Action::Reboot)
        );
        let browser_only = Report {
            cert_problem: Some(CertProblem::MacConfused),
            ..healthy()
        };
        assert_eq!(outcome(&browser_only), (Level::Struggling, Action::Reboot));
    }

    #[test]
    fn hung_up_connections_mean_wait() {
        let r = Report {
            claude: vec![Fetch::Cut, Fetch::Cut],
            other_site: Fetch::Cut,
            ..dead()
        };
        let v = judge(&r, None);
        assert_eq!(v.action, Action::Wait);
        assert!(v.headline.contains("hangs up"));
    }

    #[test]
    fn missing_claude_address_is_not_blamed_on_claude() {
        let r = Report {
            claude: vec![Fetch::NameNotFound; 2],
            ..healthy()
        };
        assert_eq!(outcome(&r), (Level::No, Action::Wait));
    }

    #[test]
    fn vpn_problems() {
        let blocked = Report {
            blocked_on_mac: true,
            ..dead()
        };
        let v = judge(&blocked, None);
        assert_eq!(v.action, Action::DisableVpn);
        assert!(v.headline.contains("ExpressVPN"));
        assert_eq!(
            outcome(&Report {
                vpn: tunnelled(),
                ..dead()
            }),
            (Level::No, Action::DisableVpn)
        );
        // A VPN that works is not a problem.
        assert_eq!(
            outcome(&Report {
                vpn: tunnelled(),
                ..healthy()
            }),
            (Level::Yes, Action::KeepGoing)
        );
    }

    #[test]
    fn wifi_and_address_problems() {
        let off = Report {
            wifi: Wifi::Off,
            address: Address::Missing,
            ..dead()
        };
        assert_eq!(outcome(&off), (Level::No, Action::JoinWifi));
        let unjoined = Report {
            wifi: Wifi::NotJoined,
            address: Address::Missing,
            ..dead()
        };
        assert_eq!(outcome(&unjoined), (Level::No, Action::JoinWifi));
        let no_lease = Report {
            address: Address::SelfAssigned,
            ..dead()
        };
        assert_eq!(outcome(&no_lease), (Level::No, Action::Reconnect));
    }

    #[test]
    fn claude_down_while_internet_is_up() {
        let error = Fetch::Answered {
            status: 529,
            seconds: 1.0,
        };
        let r = Report {
            claude: vec![error],
            ..healthy()
        };
        assert_eq!(outcome(&r), (Level::No, Action::WaitForClaude));
        let refused = Fetch::Answered {
            status: 403,
            seconds: 1.0,
        };
        let v = judge(
            &Report {
                claude: vec![refused],
                ..healthy()
            },
            None,
        );
        assert!(v.headline.contains("refusing"));
    }

    #[test]
    fn trickle_says_do_not_reconnect() {
        let r = Report {
            ping: Some(Ping {
                loss_percent: 60.0,
                avg_ms: Some(1500.0),
            }),
            ..dead()
        };
        let v = judge(&r, Some(PATIENCE * 2));
        assert_eq!((v.level, v.action), (Level::No, Action::Wait));
    }

    #[test]
    fn dead_internet_escalates_from_wait_to_reconnect() {
        assert_eq!(outcome(&dead()), (Level::No, Action::Wait));
        assert_eq!(judge(&dead(), Some(PATIENCE)).action, Action::Reconnect);
    }
}

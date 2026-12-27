//! Turns the checks into one plain answer. No I/O here, so every situation
//! can be unit-tested without a broken network.
//!
//! Reaching Claude decides the answer. When it can't be reached, the causes
//! are tried in order in [`judge_unreachable`]; to add one, write a function
//! that returns a verdict when it applies, and give it its place there.

use std::time::Duration;

use crate::report::{
    Address, CertProblem, Fetch, Ping, Portal, Report, Vpn, Wifi, median_seconds, successes,
};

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

/// `down_for` is how long Claude has been unreachable, when we have been watching.
pub fn judge(r: &Report, down_for: Option<Duration>) -> Verdict {
    // Reaching Claude is the best evidence there is: it wins over any
    // oddity in the layers below.
    match successes(&r.claude) {
        0 => judge_unreachable(r, down_for),
        ok => judge_reachable(r, ok),
    }
}

/// Judges a successful quick request to Claude, when nothing else was checked.
pub fn judge_quick(claude: &Fetch) -> Verdict {
    match median_seconds(std::slice::from_ref(claude)) {
        Some(s) if s > SLOW_SECONDS => struggling(
            "Claude works, but very slowly",
            &format!("{} {PATIENT}", slow_reason(s)),
        ),
        _ => works(),
    }
}

fn verdict(level: Level, action: Action, headline: &str, advice: &str) -> Verdict {
    Verdict {
        level,
        action,
        headline: headline.into(),
        advice: advice.into(),
    }
}

fn no(action: Action, headline: &str, advice: &str) -> Verdict {
    verdict(Level::No, action, headline, advice)
}

fn struggling(headline: &str, advice: &str) -> Verdict {
    verdict(Level::Struggling, Action::Wait, headline, advice)
}

fn how_to_disable(vpn: &Vpn) -> String {
    let disconnect = match &vpn.carrier {
        Some(name) => format!("Disconnect {name}."),
        None if vpn.tunnel => "Disconnect your VPN.".into(),
        None => "Turn off any VPN or firewall app you have running.".into(),
    };
    format!(
        "{disconnect} If that isn't enough, turn off the VPN app's kill switch (ExpressVPN calls it Network Lock), then quit the app."
    )
}

// ---- Claude answers ----

const PATIENT: &str = "Be patient and don't reconnect. If nothing moves for 3 minutes, press Esc and tell it to continue.";

fn works() -> Verdict {
    verdict(
        Level::Yes,
        Action::KeepGoing,
        "Claude should work",
        "If it seems stuck for more than 2 minutes, press Esc and tell it to continue.",
    )
}

fn slow_reason(seconds: f64) -> String {
    format!("A tiny request takes {seconds:.0} seconds.")
}

fn judge_reachable(r: &Report, ok: usize) -> Verdict {
    if r.cert_problem == Some(CertProblem::MacConfused) {
        return mac_confused(
            Level::Struggling,
            "Claude answers, but your Mac rejects valid SSL certificates",
        );
    }
    let Some((headline, reason)) = weakness(r, ok) else {
        return works();
    };
    let mut advice = vec![reason, PATIENT.to_string()];
    if r.vpn.tunnel {
        advice.push(format!(
            "You're going through {}, which slows things down. {}",
            r.vpn.name(),
            how_to_disable(&r.vpn)
        ));
    } else if r.names.some_missing() && r.vpn.dns_tunnel {
        advice.push("Your DNS goes through a VPN: try disconnecting it.".into());
    }
    if r.signal_dbm.is_some_and(|dbm| dbm < WEAK_SIGNAL_DBM) {
        advice.push(
            "Your wifi signal is weak too: moving the laptop away from metal or bags may help."
                .into(),
        );
    }
    struggling(headline, &advice.join(" "))
}

/// What's wrong with a connection that does reach Claude, worst first.
fn weakness(r: &Report, ok: usize) -> Option<(&'static str, String)> {
    let total = r.claude.len();
    let seconds = median_seconds(&r.claude).unwrap_or_default();
    let patchy = "Claude works, but the network is patchy";
    if ok < total {
        Some((
            "Claude works on and off",
            format!("Only {ok} of {total} tries got through."),
        ))
    } else if seconds > SLOW_SECONDS {
        Some(("Claude works, but very slowly", slow_reason(seconds)))
    } else if r.names.some_missing() {
        Some((
            patchy,
            "Some DNS lookups fail, so Claude may stall now and then.".into(),
        ))
    } else if matches!(r.ping, Ping::Answered { loss_percent, .. } if loss_percent >= HEAVY_LOSS_PERCENT)
    {
        Some((
            patchy,
            "A lot of traffic gets lost on the way, so Claude may stall now and then.".into(),
        ))
    } else if r.speed.up.is_some_and(|kbps| kbps < SLOW_UPLOAD_KBPS) {
        Some((
            "Claude works, but sending is very slow",
            "Long conversations will take a while to send.".into(),
        ))
    } else {
        None
    }
}

// ---- Claude doesn't answer ----

/// Tries each cause in turn. The order matters: causes with a sure sign and
/// a fix come first, and "it's the plane" is what remains.
fn judge_unreachable(r: &Report, down_for: Option<Duration>) -> Verdict {
    blocked_on_this_mac(r)
        .or_else(|| login_required(r))
        .or_else(|| r.cert_problem.as_ref().map(judge_certificates))
        .or_else(|| stuck_in_vpn(r))
        .or_else(|| claude_name_not_found(r))
        .or_else(|| only_claude_is_down(r))
        .or_else(|| secure_connections_cut(r))
        .or_else(|| barely_alive(r))
        .or_else(|| not_on_the_network(r))
        .unwrap_or_else(|| no_internet(down_for))
}

fn blocked_on_this_mac(r: &Report) -> Option<Verdict> {
    let culprit = if r.vpn.tunnel {
        r.vpn.name()
    } else {
        "a VPN or firewall"
    };
    r.blocked_on_mac.then(|| {
        no(
            Action::DisableVpn,
            &format!("Something on this Mac blocks the internet, probably {culprit}"),
            &format!("The wifi isn't the problem. {}", how_to_disable(&r.vpn)),
        )
    })
}

fn login_required(r: &Report) -> Option<Verdict> {
    if !matches!(r.portal, Portal::LoginRequired { .. }) {
        return None;
    }
    let run = if r.vpn.tunnel {
        format!(
            "Your VPN can hide the login page. {} Then run",
            how_to_disable(&r.vpn)
        )
    } else {
        "Run".to_string()
    };
    Some(no(
        Action::OpenPortal,
        "The wifi wants you to log in again",
        &format!(
            "{run} `inflight portal` to open the login page, and sign in with the pass you already paid for."
        ),
    ))
}

fn judge_certificates(problem: &CertProblem) -> Verdict {
    match problem {
        CertProblem::WrongClock { minutes } => no(
            Action::FixClock,
            &format!(
                "Your Mac's clock is off by {} minutes, so SSL certificates look invalid",
                minutes.abs()
            ),
            "In System Settings, General, Date & Time, turn \"set time automatically\" off and on, or set it by hand.",
        ),
        CertProblem::Swapped { issuer } => {
            let by = issuer
                .as_ref()
                .map(|i| format!(" (signed by \"{i}\")"))
                .unwrap_or_default();
            no(
                Action::OpenPortal,
                &format!("The wifi is answering in place of secure sites{by}"),
                "Usually your login or pass has lapsed. Run `inflight portal` and log in again; if no login page shows up, turn wifi off and on. Don't click past certificate warnings.",
            )
        }
        CertProblem::Passing => no(
            Action::Wait,
            "The wifi briefly answered in place of secure sites",
            "It has already stopped, so check again in a minute. If it keeps coming back, run `inflight portal` in case your login or pass has lapsed. Rebooting won't help.",
        ),
        CertProblem::MacConfused => {
            mac_confused(Level::No, "Your Mac is rejecting valid SSL certificates")
        }
    }
}

fn mac_confused(level: Level, headline: &str) -> Verdict {
    verdict(
        level,
        Action::Reboot,
        headline,
        "The wifi and the sites are fine; your Mac's own certificate check is stuck. Reboot the Mac: this is the one case where it really helps.",
    )
}

/// Some ordinary web page loads.
fn internet_works(r: &Report) -> bool {
    r.other_site.ok() || matches!(r.portal, Portal::Clear { .. })
}

fn stuck_in_vpn(r: &Report) -> Option<Verdict> {
    (r.vpn.tunnel && !internet_works(r)).then(|| {
        no(
            Action::DisableVpn,
            &format!("Nothing gets through {}", r.vpn.name()),
            &format!(
                "Try without it before blaming the wifi. {}",
                how_to_disable(&r.vpn)
            ),
        )
    })
}

fn claude_name_not_found(r: &Report) -> Option<Verdict> {
    let never_found = r.claude.iter().all(|f| *f == Fetch::NameNotFound);
    (internet_works(r) && never_found).then(|| {
        no(
            Action::Wait,
            "The internet works, but your Mac can't find Claude's address",
            "macOS remembers a failed DNS lookup for a while, even once it would work again. It usually clears within a minute or two, so check again then. To clear it now, run: sudo dscacheutil -flushcache; sudo killall -HUP mDNSResponder",
        )
    })
}

fn only_claude_is_down(r: &Report) -> Option<Verdict> {
    if !r.other_site.ok() {
        return None;
    }
    let refused = r
        .claude
        .iter()
        .any(|f| matches!(f, Fetch::Answered { status: 403, .. }));
    let (headline, advice) = if refused {
        (
            "Claude is refusing this connection",
            "The internet works, but Claude rejects requests from this network. Reconnecting won't help; a VPN might.",
        )
    } else {
        (
            "The internet works, but Claude can't be reached",
            "Either Claude is having trouble or this network blocks it. Wait a few minutes; reconnecting or rebooting won't help.",
        )
    };
    Some(no(Action::WaitForClaude, headline, advice))
}

fn secure_connections_cut(r: &Report) -> Option<Verdict> {
    r.claude.iter().all(|f| *f == Fetch::Cut).then(|| {
        no(
            Action::Wait,
            "The wifi hangs up on secure connections",
            "This often passes by itself. Wait a few minutes; if it doesn't, run `inflight portal` in case your pass needs a new login.",
        )
    })
}

/// Some sign of life beyond the plane: leave the connection alone.
fn barely_alive(r: &Report) -> Option<Verdict> {
    let advice = if matches!(r.portal, Portal::Clear { .. }) {
        "You're logged in and some traffic gets through, but not enough for Claude. Wait a few minutes and don't reconnect."
    } else if matches!(r.ping, Ping::Answered { .. }) {
        "Pings get through, but web pages don't. Wait a few minutes. If it stays like this, run `inflight portal` in case you need to log in again."
    } else {
        return None;
    };
    Some(no(Action::Wait, "The connection is barely alive", advice))
}

fn not_on_the_network(r: &Report) -> Option<Verdict> {
    let (action, headline, advice) = match (r.wifi, &r.address) {
        (Wifi::NoHardware, _) => (
            Action::JoinWifi,
            "This Mac has no wifi and no internet",
            "Connect to a network first.",
        ),
        (Wifi::Off, _) => (
            Action::JoinWifi,
            "Wifi is turned off",
            "Turn it on from the menu bar and join the onboard network.",
        ),
        (Wifi::NotJoined, _) => (
            Action::JoinWifi,
            "You're not on any wifi network",
            "Pick the onboard network from the wifi menu.",
        ),
        (Wifi::Joined, Address::SelfAssigned | Address::Missing) => (
            Action::Reconnect,
            "The wifi hasn't given your Mac an address",
            "Turn wifi off, wait 10 seconds and turn it on again. If that fails twice, reboot the Mac.",
        ),
        (Wifi::Joined, Address::Assigned { .. }) => return None,
    };
    Some(no(action, headline, advice))
}

fn no_internet(down_for: Option<Duration>) -> Verdict {
    if down_for.is_some_and(|d| d >= PATIENCE) {
        no(
            Action::Reconnect,
            "No internet for a while now",
            "Turn wifi off and on once, then run `inflight portal` in case you need to log in again. If that changes nothing, it's the plane: rebooting won't help.",
        )
    } else {
        no(
            Action::Wait,
            "You're on the wifi, but it has no internet right now",
            "It's most likely the plane's satellite link. Wait 5 minutes (`inflight watch` tells you when it's back). If it's still down, turn wifi off and on, then run `inflight portal`.",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{Names, Speed};

    fn answered(seconds: f64) -> Fetch {
        error(200, seconds)
    }

    fn error(status: u16, seconds: f64) -> Fetch {
        Fetch::Answered { status, seconds }
    }

    fn healthy() -> Report {
        Report {
            vpn: Vpn::default(),
            blocked_on_mac: false,
            cert_problem: None,
            wifi: Wifi::Joined,
            address: assigned(),
            portal: Portal::Clear { seconds: 1.4 },
            names: Names { found: 3, asked: 3 },
            ping: Ping::Answered {
                loss_percent: 0.0,
                avg_ms: Some(700.0),
            },
            other_site: answered(2.0),
            claude: vec![answered(3.2), answered(3.5)],
            speed: Speed {
                down: Some(200.0),
                up: Some(60.0),
            },
            signal_dbm: Some(-60),
        }
    }

    fn assigned() -> Address {
        Address::Assigned {
            ip: "10.0.0.23".into(),
            lease_until: None,
        }
    }

    /// On the wifi with an address, but nothing gets out.
    fn dead() -> Report {
        Report {
            portal: Portal::Unknown("timed out".into()),
            ping: Ping::NoReply,
            other_site: Fetch::timed_out(),
            claude: vec![Fetch::timed_out(); 2],
            speed: Speed::default(),
            ..healthy()
        }
    }

    fn tunnelled() -> Vpn {
        Vpn {
            tunnel: true,
            carrier: Some("Office".into()),
            ..Vpn::default()
        }
    }

    #[track_caller]
    fn expect(r: &Report, level: Level, action: Action, words: &str) -> Verdict {
        let v = judge(r, None);
        assert_eq!((v.level, v.action), (level, action), "{v:?}");
        let text = format!("{} {}", v.headline, v.advice);
        assert!(text.contains(words), "{words:?} not in {text:?}");
        v
    }

    // ---- Claude answers ----

    #[test]
    fn normal_satellite_latency_is_fine() {
        expect(&healthy(), Level::Yes, Action::KeepGoing, "should work");
    }

    #[test]
    fn lost_or_slow_requests_mean_be_patient() {
        let flaky = Report {
            claude: vec![answered(3.0), Fetch::timed_out(), answered(3.0)],
            ..healthy()
        };
        expect(&flaky, Level::Struggling, Action::Wait, "Only 2 of 3 tries");
        let slow = Report {
            claude: vec![answered(9.0), answered(11.0)],
            ..healthy()
        };
        expect(&slow, Level::Struggling, Action::Wait, "takes 10 seconds");
        let upload = Report {
            speed: Speed {
                down: Some(200.0),
                up: Some(4.0),
            },
            ..healthy()
        };
        expect(
            &upload,
            Level::Struggling,
            Action::Wait,
            "sending is very slow",
        );
    }

    #[test]
    fn one_slow_try_is_averaged_with_a_quick_one() {
        let r = Report {
            claude: vec![answered(3.0), answered(7.0)],
            ..healthy()
        };
        expect(&r, Level::Yes, Action::KeepGoing, "should work");
    }

    #[test]
    fn patchy_network_is_not_a_plain_yes() {
        let names = Report {
            names: Names { found: 1, asked: 3 },
            ..healthy()
        };
        expect(&names, Level::Struggling, Action::Wait, "DNS");
        let with_loss = |loss_percent| Report {
            ping: Ping::Answered {
                loss_percent,
                avg_ms: Some(905.0),
            },
            ..healthy()
        };
        expect(
            &with_loss(66.7),
            Level::Struggling,
            Action::Wait,
            "gets lost",
        );
        expect(&with_loss(33.3), Level::Yes, Action::KeepGoing, "");
    }

    #[test]
    fn unmeasured_extras_do_not_change_the_answer() {
        let r = Report {
            speed: Speed::default(),
            signal_dbm: None,
            ..healthy()
        };
        expect(&r, Level::Yes, Action::KeepGoing, "");
    }

    #[test]
    fn working_claude_wins_over_odd_lower_layers() {
        let r = Report {
            claude: healthy().claude,
            wifi: Wifi::Off,
            address: Address::Missing,
            blocked_on_mac: true,
            portal: Portal::LoginRequired { url: None },
            vpn: tunnelled(),
            ..dead()
        };
        expect(&r, Level::Yes, Action::KeepGoing, "");
    }

    #[test]
    fn struggling_mentions_what_makes_it_worse() {
        let r = Report {
            claude: vec![answered(9.0)],
            names: Names { found: 1, asked: 3 },
            vpn: tunnelled(),
            signal_dbm: Some(-88),
            ..healthy()
        };
        let v = expect(&r, Level::Struggling, Action::Wait, "through Office");
        assert!(v.advice.contains("signal is weak"));
        let only_dns = Report {
            vpn: Vpn {
                dns_tunnel: true,
                ..Vpn::default()
            },
            ..r
        };
        let v = judge(&only_dns, None);
        assert!(v.advice.contains("DNS goes through a VPN"), "{v:?}");
        let bare = Report {
            claude: vec![answered(9.0)],
            ..healthy()
        };
        let v = judge(&bare, None);
        for extra in ["VPN", "signal"] {
            assert!(!v.advice.contains(extra), "{extra}");
        }
    }

    #[test]
    fn quick_check_only_looks_at_time() {
        assert_eq!(judge_quick(&answered(3.0)).level, Level::Yes);
        let slow = judge_quick(&answered(12.0));
        assert_eq!(slow.level, Level::Struggling);
        assert!(slow.advice.contains("12 seconds"));
    }

    // ---- Claude doesn't answer ----

    #[test]
    fn login_page() {
        let r = Report {
            portal: Portal::LoginRequired { url: None },
            ..dead()
        };
        expect(&r, Level::No, Action::OpenPortal, "Run `inflight portal`");
        let behind_vpn = Report {
            vpn: tunnelled(),
            ..r
        };
        expect(
            &behind_vpn,
            Level::No,
            Action::OpenPortal,
            "Your VPN can hide",
        );
    }

    #[test]
    fn certificate_problems_each_get_their_own_fix() {
        let with = |p| Report {
            cert_problem: Some(p),
            claude: vec![Fetch::Intercepted],
            ..dead()
        };
        let swapped = |issuer: Option<&str>| {
            with(CertProblem::Swapped {
                issuer: issuer.map(str::to_string),
            })
        };
        let by = "signed by \"Cabin Wifi\"";
        expect(
            &swapped(Some("Cabin Wifi")),
            Level::No,
            Action::OpenPortal,
            by,
        );
        let v = expect(&swapped(None), Level::No, Action::OpenPortal, "");
        assert!(!v.headline.contains("signed by"));
        let clock = with(CertProblem::WrongClock { minutes: -90 });
        expect(&clock, Level::No, Action::FixClock, "off by 90 minutes");
        let confused = with(CertProblem::MacConfused);
        expect(&confused, Level::No, Action::Reboot, "Reboot the Mac");
        let passing = with(CertProblem::Passing);
        expect(&passing, Level::No, Action::Wait, "Rebooting won't help");
    }

    #[test]
    fn certificates_when_claude_answers() {
        let with = |p, claude| Report {
            cert_problem: Some(p),
            claude,
            ..healthy()
        };
        let browser_only = with(CertProblem::MacConfused, healthy().claude);
        expect(&browser_only, Level::Struggling, Action::Reboot, "");
        // Swapped for the first try, genuine for the second: no reboot.
        let tries = vec![Fetch::Intercepted, answered(3.0)];
        let passing = with(CertProblem::Passing, tries);
        expect(&passing, Level::Struggling, Action::Wait, "on and off");
    }

    #[test]
    fn hung_up_connections_mean_wait() {
        let r = Report {
            claude: vec![Fetch::Cut, Fetch::Cut],
            other_site: Fetch::Cut,
            ..dead()
        };
        expect(&r, Level::No, Action::Wait, "hangs up");
    }

    #[test]
    fn missing_claude_address_is_not_blamed_on_claude() {
        let r = Report {
            claude: vec![Fetch::NameNotFound; 2],
            ..healthy()
        };
        expect(&r, Level::No, Action::Wait, "can't find Claude's address");
        let nothing_found = Report {
            claude: vec![Fetch::NameNotFound; 2],
            ..dead()
        };
        expect(
            &nothing_found,
            Level::No,
            Action::Wait,
            "no internet right now",
        );
    }

    #[test]
    fn vpn_problems() {
        let blocked = Report {
            blocked_on_mac: true,
            ..dead()
        };
        expect(
            &blocked,
            Level::No,
            Action::DisableVpn,
            "probably a VPN or firewall",
        );
        let stuck = Report {
            vpn: tunnelled(),
            ..dead()
        };
        expect(
            &stuck,
            Level::No,
            Action::DisableVpn,
            "Nothing gets through",
        );
        // A VPN that works is not a problem.
        let fine = Report {
            vpn: tunnelled(),
            ..healthy()
        };
        expect(&fine, Level::Yes, Action::KeepGoing, "");
    }

    #[test]
    fn vpn_advice_uses_the_name_when_known() {
        let with = |tunnel, carrier: Option<&str>| Report {
            vpn: Vpn {
                tunnel,
                carrier: carrier.map(str::to_string),
                ..Vpn::default()
            },
            blocked_on_mac: !tunnel,
            ..dead()
        };
        let cases = [
            (with(true, Some("Office")), "Disconnect Office."),
            (with(true, None), "Disconnect your VPN."),
            (with(false, None), "any VPN or firewall app"),
        ];
        for (report, words) in cases {
            let v = expect(&report, Level::No, Action::DisableVpn, words);
            assert!(v.advice.contains("Network Lock"), "{v:?}");
        }
    }

    #[test]
    fn wifi_and_address_problems() {
        let with = |wifi, address| Report {
            wifi,
            address,
            ..dead()
        };
        let cases = [
            (with(Wifi::NoHardware, Address::Missing), Action::JoinWifi),
            (with(Wifi::Off, Address::Missing), Action::JoinWifi),
            (with(Wifi::NotJoined, Address::Missing), Action::JoinWifi),
            (with(Wifi::Joined, Address::Missing), Action::Reconnect),
            (with(Wifi::Joined, Address::SelfAssigned), Action::Reconnect),
        ];
        for (report, action) in cases {
            expect(&report, Level::No, action, "");
        }
    }

    #[test]
    fn claude_down_while_internet_is_up() {
        let with = |status| Report {
            claude: vec![error(status, 1.0)],
            ..healthy()
        };
        let wait = Action::WaitForClaude;
        expect(&with(529), Level::No, wait, "can't be reached");
        expect(&with(403), Level::No, wait, "refusing");
    }

    #[test]
    fn any_sign_of_life_says_do_not_reconnect() {
        let ping = Report {
            ping: Ping::Answered {
                loss_percent: 66.7,
                avg_ms: Some(1500.0),
            },
            ..dead()
        };
        let page = Report {
            portal: Portal::Clear { seconds: 9.0 },
            ..dead()
        };
        for report in [ping, page] {
            let v = judge(&report, Some(PATIENCE * 2));
            assert_eq!((v.level, v.action), (Level::No, Action::Wait));
            assert!(v.headline.contains("barely alive"));
        }
    }

    #[test]
    fn dead_internet_escalates_from_wait_to_reconnect() {
        let after = |d| judge(&dead(), d).action;
        assert_eq!(after(None), Action::Wait);
        assert_eq!(
            after(Some(PATIENCE.saturating_sub(Duration::from_secs(1)))),
            Action::Wait
        );
        assert_eq!(after(Some(PATIENCE)), Action::Reconnect);
    }

    // ---- Every combination ----

    /// Calls `visit` with thousands of reports, including unlikely ones.
    fn every_situation(mut visit: impl FnMut(&Report)) {
        let certs = [
            None,
            Some(CertProblem::WrongClock { minutes: 90 }),
            Some(CertProblem::Swapped { issuer: None }),
            Some(CertProblem::Passing),
            Some(CertProblem::MacConfused),
        ];
        let portals = [
            Portal::Clear { seconds: 1.0 },
            Portal::LoginRequired { url: None },
            Portal::Unknown("x".into()),
        ];
        let tries = [
            vec![answered(3.0), answered(3.0)],
            vec![answered(20.0), answered(20.0)],
            vec![Fetch::timed_out(), answered(3.0)],
            vec![Fetch::timed_out(); 2],
            vec![Fetch::Intercepted; 2],
            vec![Fetch::Cut; 2],
            vec![Fetch::NameNotFound; 2],
            vec![error(403, 1.0); 2],
            vec![error(529, 1.0); 2],
        ];
        let networks = [
            (Wifi::NoHardware, Address::Missing),
            (Wifi::Off, Address::Missing),
            (Wifi::NotJoined, Address::Missing),
            (Wifi::Joined, Address::SelfAssigned),
            (Wifi::Joined, assigned()),
        ];
        let pings = [
            Ping::Refused,
            Ping::NoReply,
            Ping::Answered {
                loss_percent: 66.7,
                avg_ms: None,
            },
        ];
        for cert_problem in &certs {
            for portal in &portals {
                for claude in &tries {
                    for (wifi, address) in &networks {
                        for ping in pings {
                            for tunnel in [false, true] {
                                for other_site in [answered(2.0), Fetch::timed_out()] {
                                    visit(&Report {
                                        cert_problem: cert_problem.clone(),
                                        portal: portal.clone(),
                                        claude: claude.clone(),
                                        wifi: *wifi,
                                        address: address.clone(),
                                        blocked_on_mac: ping == Ping::Refused,
                                        ping,
                                        vpn: Vpn {
                                            tunnel,
                                            ..healthy().vpn
                                        },
                                        other_site,
                                        ..healthy()
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn no_means_claude_did_not_answer_and_nothing_else() {
        every_situation(|r| {
            let level = judge(r, None).level;
            assert_eq!(level == Level::No, successes(&r.claude) == 0, "{r:?}");
        });
    }

    #[test]
    fn reboot_is_only_for_a_confused_mac() {
        every_situation(|r| {
            if judge(r, Some(PATIENCE)).action == Action::Reboot {
                assert_eq!(r.cert_problem, Some(CertProblem::MacConfused), "{r:?}");
            }
        });
    }

    #[test]
    fn never_reconnect_while_something_gets_through() {
        every_situation(|r| {
            if judge(r, Some(PATIENCE)).action == Action::Reconnect {
                assert!(!internet_works(r), "{r:?}");
                assert!(!matches!(r.ping, Ping::Answered { .. }), "{r:?}");
            }
        });
    }

    #[test]
    fn every_answer_reads_as_sentences() {
        every_situation(|r| {
            let v = judge(r, None);
            assert!(
                !v.headline.is_empty() && !v.headline.ends_with('.'),
                "{v:?}"
            );
            assert!(!v.advice.contains("  "), "{v:?}");
            assert!(
                v.advice.ends_with('.') || v.advice.ends_with("mDNSResponder"),
                "{v:?}"
            );
        });
    }
}

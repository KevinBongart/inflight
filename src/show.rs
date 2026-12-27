//! Everything the tool prints. Nothing relies on color or symbols alone, and
//! `--plain` replaces both with words, for screen readers.

use std::fmt::Write as _;
use std::io::{self, Write};

use anstyle::{AnsiColor, Style};

use crate::mac;
use crate::report::{
    Address, CertProblem, Fetch, Names, Ping, Portal, Speed, Vpn, Wifi, median_seconds, successes,
};
use crate::verdict::{Level, Verdict, WEAK_SIGNAL_DBM};

/// How good or bad one result is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    Good,
    Meh,
    Bad,
    Info,
}

impl Mark {
    fn symbol(self) -> &'static str {
        match self {
            Mark::Good => "✓",
            Mark::Meh => "!",
            Mark::Bad => "✗",
            Mark::Info => "·",
        }
    }

    fn word(self) -> &'static str {
        match self {
            Mark::Good => "OK",
            Mark::Meh => "Warning",
            Mark::Bad => "Problem",
            Mark::Info => "Note",
        }
    }

    fn style(self) -> Style {
        match self {
            Mark::Good => AnsiColor::Green.on_default(),
            Mark::Meh => AnsiColor::Yellow.on_default(),
            Mark::Bad => AnsiColor::Red.on_default(),
            Mark::Info => Style::new(),
        }
    }
}

/// One result, such as "✓ Wifi  joined a network".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub mark: Mark,
    pub name: &'static str,
    pub detail: String,
}

fn line(mark: Mark, name: &'static str, detail: impl Into<String>) -> Line {
    Line {
        mark,
        name,
        detail: detail.into(),
    }
}

// ---- Screen ----

/// Where results go. Removes control codes from everything it prints, since
/// some of the text comes from the network.
pub struct Screen<W> {
    out: W,
    plain: bool,
}

impl<W: Write> Screen<W> {
    pub fn new(out: W, plain: bool) -> Self {
        Screen { out, plain }
    }

    pub fn text(&mut self, text: &str) -> io::Result<()> {
        writeln!(self.out, "{}", printable(text))?;
        self.out.flush()
    }

    pub fn gap(&mut self) -> io::Result<()> {
        writeln!(self.out)
    }

    pub fn line(&mut self, line: &Line) -> io::Result<()> {
        let Line { mark, name, detail } = line;
        let detail = printable(detail);
        if self.plain {
            writeln!(self.out, "{name}: {}, {detail}", mark.word())?;
        } else {
            let (style, symbol) = (mark.style(), mark.symbol());
            writeln!(self.out, "  {style}{symbol}{style:#} {name:<13} {detail}")?;
        }
        self.out.flush()
    }

    /// The answer, after an optional `prefix` such as the time.
    pub fn headline(&mut self, prefix: &str, verdict: &Verdict, suffix: &str) -> io::Result<()> {
        let (word, color) = match verdict.level {
            Level::Yes => ("YES", AnsiColor::Green),
            Level::Struggling => ("SORT OF", AnsiColor::Yellow),
            Level::No => ("NO", AnsiColor::Red),
        };
        let headline = printable(&verdict.headline);
        if self.plain {
            writeln!(self.out, "{prefix}{word}: {headline}{suffix}")?;
        } else {
            let style = color.on_default().bold();
            writeln!(
                self.out,
                "{prefix}{style}{word}{style:#}  {headline}{suffix}"
            )?;
        }
        self.out.flush()
    }

    pub fn bell(&mut self) -> io::Result<()> {
        self.out.write_all(b"\x07")
    }
}

/// Keeps out codes that could recolor, erase or reorder what's on screen.
fn printable(text: &str) -> String {
    let invisible = |c: char| matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}');
    text.chars()
        .filter(|&c| !c.is_control() && !invisible(c))
        .collect()
}

// ---- Results in words ----

pub fn wifi(wifi: Wifi) -> Line {
    let (mark, detail) = match wifi {
        Wifi::Joined => (Mark::Good, "joined a network"),
        Wifi::NotJoined => (Mark::Bad, "on, but not joined to any network"),
        Wifi::Off => (Mark::Bad, "turned off"),
        Wifi::NoHardware => (Mark::Bad, "no wifi on this Mac"),
    };
    line(mark, "Wifi", detail)
}

pub fn address(address: &Address) -> Line {
    let (mark, detail) = match address {
        Address::Assigned { ip, lease_until } => {
            let until = lease_until
                .as_ref()
                .map(|t| format!(", renews by {t}"))
                .unwrap_or_default();
            (Mark::Good, format!("{ip}{until} (DHCP)"))
        }
        Address::SelfAssigned => (
            Mark::Bad,
            "the network didn't give one (no DHCP lease)".into(),
        ),
        Address::Missing => (Mark::Bad, "none (no DHCP lease)".into()),
    };
    line(mark, "Address", detail)
}

pub fn low_data(on: bool) -> Line {
    if on {
        line(
            Mark::Good,
            "Low Data Mode",
            "on, so macOS holds back background traffic",
        )
    } else {
        line(
            Mark::Info,
            "Low Data Mode",
            "off; turning it on in this wifi's settings leaves more room for Claude",
        )
    }
}

/// Only worth a line when traffic doesn't simply leave through the wifi. A
/// tunnel is covered by [`vpn`].
pub fn way_out(route: Option<&str>, wifi_device: Option<&str>) -> Option<Line> {
    match route {
        None => Some(line(Mark::Bad, "Way out", "no route to the internet")),
        Some(r) if mac::is_tunnel(r) || route == wifi_device => None,
        Some(r) => Some(line(
            Mark::Info,
            "Way out",
            format!("not through the wifi, but through {r}"),
        )),
    }
}

pub fn vpn(vpn: &Vpn) -> Line {
    let connected = vpn.connected.join(", ");
    let (mark, detail) = match (vpn.tunnel, &vpn.carrier) {
        (true, None) if !connected.is_empty() => (
            Mark::Meh,
            format!("your internet traffic goes through a VPN (connected: {connected})"),
        ),
        (true, _) => (
            Mark::Meh,
            format!("your internet traffic goes through {}", vpn.name()),
        ),
        (false, _) if connected.is_empty() => (Mark::Good, "not in use".into()),
        (false, _) => (
            Mark::Good,
            format!("{connected} connected, but your internet traffic doesn't go through it"),
        ),
    };
    line(mark, "VPN", detail)
}

pub fn portal(portal: &Portal) -> Line {
    let (mark, detail) = match portal {
        Portal::Clear { seconds } => (
            Mark::Good,
            format!("no public wifi login page is blocking you ({seconds:.1}s)"),
        ),
        Portal::LoginRequired { url } => {
            let at = url.as_ref().map(|u| format!(": {u}")).unwrap_or_default();
            (Mark::Bad, format!("you need to log in{at}"))
        }
        Portal::Unknown(why) => (Mark::Meh, format!("can't tell, {why}")),
    };
    line(mark, "Login page", detail)
}

pub fn names(names: Names) -> Line {
    let Names { found, asked } = names;
    let mark = match found {
        0 => Mark::Bad,
        _ if names.some_missing() => Mark::Meh,
        _ => Mark::Good,
    };
    let detail = if mark == Mark::Good {
        "ok".into()
    } else {
        format!("{found}/{asked} ok")
    };
    line(mark, "DNS", detail)
}

pub fn ping(ping: Ping, blocked_on_mac: bool) -> Line {
    let (mark, detail) = match ping {
        _ if blocked_on_mac => (
            Mark::Bad,
            "this Mac refuses to send it: a VPN or firewall is blocking".into(),
        ),
        Ping::Answered {
            loss_percent,
            avg_ms,
        } => {
            let time = avg_ms.map(|ms| format!("{ms:.0} ms, ")).unwrap_or_default();
            let mark = if loss_percent > 0.0 {
                Mark::Meh
            } else {
                Mark::Good
            };
            (mark, format!("{time}{loss_percent:.0}% lost"))
        }
        Ping::NoReply | Ping::Refused => (Mark::Meh, "no reply (some networks block it)".into()),
    };
    line(mark, "Ping", detail)
}

fn describe(fetch: &Fetch) -> String {
    match fetch {
        Fetch::Answered { status, seconds } if *status >= 400 => {
            format!("error {status} after {seconds:.1}s")
        }
        Fetch::Answered { seconds, .. } => format!("answered in {seconds:.1}s"),
        Fetch::Intercepted => "SSL certificate rejected".into(),
        Fetch::Failed(why) => why.clone(),
        Fetch::Cut => "the SSL connection was cut".into(),
        Fetch::NameNotFound => "DNS lookup failed".into(),
        Fetch::Skipped => "not checked".into(),
    }
}

pub fn other_site(site: &str, fetch: &Fetch) -> Line {
    let mark = if fetch.ok() { Mark::Good } else { Mark::Bad };
    line(mark, "Web page", format!("{site}: {}", describe(fetch)))
}

pub fn claude(claude: &[Fetch]) -> Line {
    let (ok, total) = (successes(claude), claude.len());
    let mark = match ok {
        0 => Mark::Bad,
        n if n < total => Mark::Meh,
        _ => Mark::Good,
    };
    let detail = match median_seconds(claude) {
        Some(s) => format!("answered {ok} of {total} tries, typically in {s:.1}s"),
        None => describe(claude.first().unwrap_or(&Fetch::Skipped)),
    };
    line(mark, "Claude", detail)
}

/// Says nothing when no certificate was seen.
pub fn ssl(problem: Option<&CertProblem>, reached: bool) -> Option<Line> {
    let (mark, detail) = match problem {
        Some(CertProblem::WrongClock { minutes }) => (
            Mark::Bad,
            format!(
                "certificates rejected: this Mac's clock is off by {} minutes",
                minutes.abs()
            ),
        ),
        Some(CertProblem::Swapped { issuer }) => (
            Mark::Bad,
            format!(
                "certificates replaced by the network (signed by \"{}\")",
                issuer.as_deref().unwrap_or("unknown")
            ),
        ),
        Some(CertProblem::Passing) => (
            Mark::Meh,
            "certificates replaced by the network for a moment, genuine again now".into(),
        ),
        Some(CertProblem::MacConfused) => (
            Mark::Bad,
            "certificates are valid, but this Mac rejects them".into(),
        ),
        None if reached => (Mark::Good, "certificates are genuine".into()),
        None => return None,
    };
    Some(line(mark, "SSL", detail))
}

pub fn speed(speed: Speed) -> Line {
    if speed == Speed::default() {
        return line(Mark::Info, "Speed", "couldn't be measured");
    }
    let show = |v: Option<f64>| v.map_or("unknown".into(), |k| format!("{k:.0} kB/s"));
    let detail = format!("{} down, {} up", show(speed.down), show(speed.up));
    line(Mark::Info, "Speed", detail)
}

const SIGNAL: &str = "Wifi signal";

pub fn signal(dbm: Option<i32>) -> Line {
    match dbm {
        Some(d) if d < WEAK_SIGNAL_DBM => line(Mark::Meh, SIGNAL, format!("weak ({d} dBm)")),
        Some(d) => line(Mark::Good, SIGNAL, format!("good enough ({d} dBm)")),
        None => line(Mark::Info, SIGNAL, "unknown"),
    }
}

/// " (3.2s)", or nothing when no try worked.
pub fn typical_time(claude: &[Fetch]) -> String {
    let mut text = String::new();
    if let Some(seconds) = median_seconds(claude) {
        // Writing to a String can't fail.
        let _ = write!(text, " ({seconds:.1}s)");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::Action;

    fn printed(plain: bool, print: impl FnOnce(&mut Screen<&mut Vec<u8>>)) -> String {
        let mut out = Vec::new();
        print(&mut Screen::new(&mut out, plain));
        String::from_utf8(out).unwrap()
    }

    fn verdict(level: Level, headline: &str) -> Verdict {
        Verdict {
            level,
            action: Action::Wait,
            headline: headline.into(),
            advice: String::new(),
        }
    }

    // ---- Screen ----

    #[test]
    fn plain_uses_words_without_symbols_or_color() {
        for (mark, word) in [
            (Mark::Good, "OK"),
            (Mark::Meh, "Warning"),
            (Mark::Bad, "Problem"),
            (Mark::Info, "Note"),
        ] {
            let out = printed(true, |s| s.line(&line(mark, "Wifi", "text")).unwrap());
            assert_eq!(out, format!("Wifi: {word}, text\n"));
        }
        let out = printed(true, |s| {
            s.headline("", &verdict(Level::No, "Wifi is off"), "")
                .unwrap();
        });
        assert_eq!(out, "NO: Wifi is off\n");
    }

    #[test]
    fn symbols_differ_and_not_only_by_color() {
        let marks = [Mark::Good, Mark::Meh, Mark::Bad, Mark::Info];
        for a in marks {
            for b in marks {
                assert_eq!(a == b, a.symbol() == b.symbol());
                assert_eq!(a == b, a.word() == b.word());
            }
        }
    }

    #[test]
    fn colors_are_switched_off_again() {
        let out = printed(false, |s| {
            s.line(&line(Mark::Bad, "Wifi", "off")).unwrap();
            s.headline("12:00  ", &verdict(Level::Yes, "Fine"), " (3.0s)")
                .unwrap();
        });
        assert_eq!(
            out,
            "  \u{1b}[31m✗\u{1b}[0m Wifi          off\n12:00  \u{1b}[1m\u{1b}[32mYES\u{1b}[0m  Fine (3.0s)\n"
        );
    }

    #[test]
    fn text_from_the_network_cannot_control_the_terminal() {
        let evil = "a\u{1b}[2Jb\u{7}c\r\nd\u{9b}e\u{202e}f\u{200b}g";
        let out = printed(true, |s| {
            s.line(&line(Mark::Bad, "X", evil)).unwrap();
            s.headline("", &verdict(Level::No, evil), "").unwrap();
            s.text(evil).unwrap();
        });
        assert_eq!(out.lines().count(), 3, "{out:?}");
        assert!(!out.contains(['\u{1b}', '\u{7}', '\r', '\u{9b}', '\u{202e}', '\u{200b}']));
        assert!(out.contains("a[2Jbcdefg"));
    }

    #[test]
    fn ordinary_accents_survive() {
        assert_eq!(printable("Café à bord ✈ 日本"), "Café à bord ✈ 日本");
    }

    // ---- Results in words ----

    #[track_caller]
    fn expect(line: &Line, mark: Mark, words: &str) {
        assert_eq!(line.mark, mark, "{line:?}");
        assert!(line.detail.contains(words), "{words:?} not in {line:?}");
    }

    #[test]
    fn describes_wifi_and_address() {
        expect(&wifi(Wifi::Joined), Mark::Good, "joined");
        for bad in [Wifi::NotJoined, Wifi::Off, Wifi::NoHardware] {
            expect(&wifi(bad), Mark::Bad, "");
        }
        let assigned = |lease: Option<&str>| {
            address(&Address::Assigned {
                ip: "10.0.0.2".into(),
                lease_until: lease.map(str::to_string),
            })
        };
        assert_eq!(assigned(None).detail, "10.0.0.2 (DHCP)");
        assert_eq!(
            assigned(Some("18:38")).detail,
            "10.0.0.2, renews by 18:38 (DHCP)"
        );
        expect(&address(&Address::SelfAssigned), Mark::Bad, "didn't give");
        expect(&address(&Address::Missing), Mark::Bad, "none");
    }

    #[test]
    fn describes_the_way_out_only_when_unusual() {
        assert_eq!(way_out(Some("en0"), Some("en0")), None);
        assert_eq!(way_out(Some("utun3"), Some("en0")), None);
        expect(&way_out(None, Some("en0")).unwrap(), Mark::Bad, "no route");
        for device in [Some("en0"), None] {
            expect(&way_out(Some("en7"), device).unwrap(), Mark::Info, "en7");
        }
    }

    #[test]
    fn describes_vpns() {
        let with = |tunnel, carrier: Option<&str>, connected: &[&str]| {
            vpn(&Vpn {
                tunnel,
                carrier: carrier.map(str::to_string),
                connected: connected.iter().map(ToString::to_string).collect(),
                dns_tunnel: false,
            })
        };
        expect(&with(false, None, &[]), Mark::Good, "not in use");
        let private = with(false, None, &["Mesh"]);
        expect(&private, Mark::Good, "Mesh connected, but");
        // Some apps don't tell macOS about their VPN.
        expect(&with(true, None, &[]), Mark::Meh, "through a VPN");
        let unsure = with(true, None, &["Mesh"]);
        expect(&unsure, Mark::Meh, "through a VPN (connected: Mesh)");
        let known = with(true, Some("Office"), &["Mesh", "Office"]);
        assert_eq!(known.detail, "your internet traffic goes through Office");
    }

    #[test]
    fn describes_low_data_mode() {
        expect(&low_data(true), Mark::Good, "on, so");
        expect(&low_data(false), Mark::Info, "off;");
    }

    #[test]
    fn describes_login_page() {
        expect(
            &portal(&Portal::Clear { seconds: 1.42 }),
            Mark::Good,
            "no public wifi login page is blocking you (1.4s)",
        );
        let login = |url: Option<&str>| {
            portal(&Portal::LoginRequired {
                url: url.map(str::to_string),
            })
        };
        assert_eq!(login(None).detail, "you need to log in");
        expect(
            &login(Some("http://a.b/")),
            Mark::Bad,
            "log in: http://a.b/",
        );
        expect(&portal(&Portal::Unknown("x".into())), Mark::Meh, "tell, x");
    }

    #[test]
    fn describes_names_and_ping() {
        expect(&names(Names { found: 0, asked: 3 }), Mark::Bad, "0/3 ok");
        expect(&names(Names { found: 1, asked: 3 }), Mark::Meh, "1/3 ok");
        expect(&names(Names { found: 3, asked: 3 }), Mark::Good, "ok");
        let answered = |loss_percent, avg_ms| Ping::Answered {
            loss_percent,
            avg_ms,
        };
        let good = ping(answered(0.0, Some(700.4)), false);
        expect(&good, Mark::Good, "700 ms, 0% lost");
        assert_eq!(ping(answered(33.3, None), false).detail, "33% lost");
        expect(&ping(answered(33.3, None), false), Mark::Meh, "");
        expect(&ping(Ping::NoReply, false), Mark::Meh, "no reply");
        expect(&ping(Ping::Refused, false), Mark::Meh, "no reply");
        expect(&ping(Ping::Refused, true), Mark::Bad, "refuses");
    }

    #[test]
    fn describes_claude() {
        let ok = Fetch::Answered {
            status: 200,
            seconds: 3.0,
        };
        let busy = Fetch::Answered {
            status: 529,
            seconds: 1.0,
        };
        expect(&claude(&[ok.clone(), ok.clone()]), Mark::Good, "2 of 2");
        expect(&claude(&[ok.clone(), Fetch::Cut]), Mark::Meh, "1 of 2");
        expect(&claude(&[busy, Fetch::Cut]), Mark::Bad, "error 529");
        expect(&claude(&[]), Mark::Bad, "not checked");
        assert_eq!(typical_time(&[ok]), " (3.0s)");
        assert_eq!(typical_time(&[Fetch::Cut]), "");
    }

    #[test]
    fn describes_failures_of_another_site() {
        let cases = [
            (Fetch::Intercepted, "certificate rejected"),
            (Fetch::Cut, "was cut"),
            (Fetch::NameNotFound, "DNS lookup failed"),
            (Fetch::timed_out(), "no answer in time"),
        ];
        for (fetch, words) in cases {
            expect(&other_site("a.example", &fetch), Mark::Bad, words);
        }
        let fine = Fetch::Answered {
            status: 301,
            seconds: 1.0,
        };
        let shown = other_site("a.example", &fine);
        assert_eq!(shown.detail, "a.example: answered in 1.0s");
        assert_eq!(shown.mark, Mark::Good);
    }

    #[test]
    fn describes_ssl() {
        assert_eq!(ssl(None, false), None);
        expect(&ssl(None, true).unwrap(), Mark::Good, "genuine");
        let show = |p| ssl(Some(&p), false).unwrap();
        let clock = CertProblem::WrongClock { minutes: -5 };
        expect(&show(clock), Mark::Bad, "off by 5 minutes");
        let swapped = CertProblem::Swapped { issuer: None };
        expect(&show(swapped), Mark::Bad, "\"unknown\"");
        expect(&show(CertProblem::Passing), Mark::Meh, "genuine again");
        expect(&show(CertProblem::MacConfused), Mark::Bad, "this Mac");
    }

    #[test]
    fn describes_speed_and_signal() {
        let half = Speed {
            down: Some(120.4),
            up: None,
        };
        assert_eq!(speed(half).detail, "120 kB/s down, unknown up");
        expect(&speed(Speed::default()), Mark::Info, "couldn't");
        expect(&signal(Some(-81)), Mark::Meh, "weak");
        expect(&signal(Some(-80)), Mark::Good, "good enough");
        expect(&signal(None), Mark::Info, "unknown");
    }
}

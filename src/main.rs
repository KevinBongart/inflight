//! inflight: will Claude work on this wifi right now, and if not, what to do?

mod mac;
mod probe;
mod verdict;

use std::io::{IsTerminal, Write};
use std::process::{Command, ExitCode};
use std::thread;
use std::time::{Duration, Instant};

use anstyle::{AnsiColor, Style};
use clap::{Parser, Subcommand};

use verdict::{
    Address, CertProblem, Fetch, Level, Portal, Report, Speed, Tailscale, Verdict, Vpn, Wifi,
};

/// Will Claude work on this wifi right now, and if not, what should I do?
///
/// Exit code: 0 if Claude should work, 1 if it is struggling, 2 if it won't work.
#[derive(Parser)]
#[command(version)]
struct Cli {
    /// Also measure speed, which uses about 150 kB
    #[arg(long)]
    speed: bool,

    #[command(subcommand)]
    command: Option<Mode>,
}

#[derive(Subcommand)]
enum Mode {
    /// Keep checking, one line at a time, and beep when things change
    Watch,
    /// Open the wifi's login page in your browser
    Portal,
}

/// Watching is one tiny request a minute while things work. While they don't,
/// it looks again sooner, then less and less often.
const PAUSE_WORKING: Duration = Duration::from_secs(60);
const PAUSES_DOWN: [Duration; 3] = [
    Duration::from_secs(30),
    Duration::from_secs(60),
    Duration::from_secs(120),
];

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        None => check(cli.speed),
        Some(Mode::Watch) => watch(),
        Some(Mode::Portal) => open_portal(),
    }
}

// ---- Output ----

fn paint(text: &str, style: Style) -> String {
    if std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
        format!("{style}{text}{style:#}")
    } else {
        text.to_string()
    }
}

#[derive(Clone, Copy)]
enum Mark {
    Good,
    Meh,
    Bad,
    Info,
}

fn line(mark: Mark, name: &str, detail: &str) {
    let (symbol, color) = match mark {
        Mark::Good => ("✓", AnsiColor::Green),
        Mark::Meh => ("!", AnsiColor::Yellow),
        Mark::Bad => ("✗", AnsiColor::Red),
        Mark::Info => ("·", AnsiColor::BrightBlack),
    };
    println!(
        "  {} {name:<13} {detail}",
        paint(symbol, color.on_default())
    );
    std::io::stdout().flush().ok();
}

fn headline(v: &Verdict) -> String {
    let (word, color) = match v.level {
        Level::Yes => ("YES", AnsiColor::Green),
        Level::Struggling => ("SORT OF", AnsiColor::Yellow),
        Level::No => ("NO", AnsiColor::Red),
    };
    format!("{}  {}", paint(word, color.on_default().bold()), v.headline)
}

fn exit_code(level: Level) -> ExitCode {
    ExitCode::from(match level {
        Level::Yes => 0,
        Level::Struggling => 1,
        Level::No => 2,
    })
}

// ---- Modes ----

fn check(speed: bool) -> ExitCode {
    println!("Checking, this takes up to a minute on a bad connection…\n");
    let report = gather(true, speed);
    let v = verdict::judge(&report, None);
    println!("\n{}\n{}", headline(&v), v.advice);
    if v.action == verdict::Action::WaitForClaude
        && let Some(status) = probe::claude_status()
    {
        println!("Claude's status page says: {status}");
    }
    exit_code(v.level)
}

/// Runs the checks and, if `verbose`, prints results from the closest layer
/// to the farthest. Sends as little as it can: three tiny checks at once,
/// then a second try at Claude, then extras only if something is wrong.
fn gather(verbose: bool, with_speed: bool) -> Report {
    let device = probe::wifi_device();
    let route = probe::internet_route();
    let (host, port) = probe::claude_host();

    thread::scope(|s| {
        let signal = verbose.then(|| s.spawn(probe::signal_dbm));
        let vpn = s.spawn(|| mac::vpn(route.as_deref()));
        let portal = s.spawn(probe::portal);
        let dns = s.spawn(probe::dns);
        let ping = s.spawn(probe::ping);
        let first_try = s.spawn(probe::claude);

        let (wifi, address) = probe::wifi_and_address(device.as_deref());
        let vpn = vpn.join().expect("the VPN check doesn't panic");
        if verbose {
            show_wifi(&wifi);
            show_address(&address);
            show_low_data(device.as_deref().and_then(mac::low_data_mode));
            show_route(route.as_deref(), device.as_deref());
            show_vpn(&vpn);
        }
        let (portal, clock_error) = portal
            .join()
            .unwrap_or((Portal::Unknown("check crashed".into()), None));
        let names = dns.join().unwrap_or((0, 1));
        let (ping, refused) = ping.join().unwrap_or((None, false));
        // Without a way out, refusing to send is normal.
        let blocked_on_mac = refused && route.is_some();
        if verbose {
            show_portal(&portal);
            show_dns(names.0, names.1);
            show_ping(ping.as_ref(), blocked_on_mac);
        }

        let (first, certs) = first_try
            .join()
            .unwrap_or((Fetch::Failed("check crashed".into()), String::new()));
        let first_ok = verdict::successes(std::slice::from_ref(&first)) == 1;
        let other_site = (!first_ok).then(|| s.spawn(probe::other_site));
        let (second, _) = probe::claude();
        let claude = vec![first, second];
        let other_site = match other_site {
            Some(h) => h.join().unwrap_or(Fetch::Failed("check crashed".into())),
            None => Fetch::Skipped,
        };
        if verbose {
            if other_site != Fetch::Skipped {
                show_fetch("Tiny web page", &other_site);
            }
            show_claude(&claude);
        }

        let cert_problem =
            if claude.contains(&Fetch::Intercepted) || other_site == Fetch::Intercepted {
                Some(mac::explain_bad_certificate(&host, port, clock_error))
            } else {
                mac::check_good_certificate(&certs, &host)
            };
        let speed = if with_speed {
            probe::speed()
        } else {
            Speed::default()
        };
        let signal_dbm = signal.and_then(|h| h.join().ok().flatten());
        if verbose {
            show_certificates(cert_problem.as_ref(), verdict::successes(&claude) > 0);
            if with_speed {
                show_speed(&speed);
            }
            show_signal(signal_dbm);
        }
        Report {
            vpn,
            blocked_on_mac,
            cert_problem,
            wifi,
            address,
            portal,
            names,
            ping,
            other_site,
            claude,
            speed,
            signal_dbm,
        }
    })
}

fn show_low_data(on: Option<bool>) {
    match on {
        Some(true) => line(
            Mark::Good,
            "Low Data Mode",
            "on, so macOS holds back background traffic",
        ),
        Some(false) => line(
            Mark::Info,
            "Low Data Mode",
            "off; turning it on in this wifi's settings leaves more room for Claude",
        ),
        None => {}
    }
}

fn show_vpn(vpn: &Vpn) {
    let tailscale = match vpn.tailscale {
        Tailscale::NotInstalled => None,
        Tailscale::Off => Some("Tailscale is off"),
        Tailscale::On => Some("Tailscale is on, only for your own machines"),
        Tailscale::OnForEverything => Some("Tailscale carries all your traffic"),
    };
    let express = vpn.expressvpn.then(|| {
        if vpn.tunnel && vpn.culprit() == "ExpressVPN" {
            "ExpressVPN looks connected"
        } else {
            "ExpressVPN is not connected"
        }
    });
    let other = (vpn.tunnel && vpn.culprit() == "a VPN").then_some("a VPN carries your traffic");
    let parts: Vec<&str> = [express, tailscale, other].into_iter().flatten().collect();
    let mark = if vpn.tunnel { Mark::Meh } else { Mark::Good };
    line(
        mark,
        "VPN",
        &if parts.is_empty() {
            "none".to_string()
        } else {
            parts.join(", ")
        },
    );
}

fn show_certificates(problem: Option<&CertProblem>, reached: bool) {
    match problem {
        Some(CertProblem::WrongClock { minutes }) => {
            line(
                Mark::Bad,
                "Certificates",
                &format!(
                    "rejected: this Mac's clock is off by {} minutes",
                    minutes.abs()
                ),
            );
        }
        Some(CertProblem::Swapped { issuer }) => {
            let by = issuer.as_deref().unwrap_or("unknown");
            line(
                Mark::Bad,
                "Certificates",
                &format!("replaced by the network (signed by \"{by}\")"),
            );
        }
        Some(CertProblem::MacConfused) => line(
            Mark::Bad,
            "Certificates",
            "valid, but this Mac rejects them",
        ),
        None if reached => line(Mark::Good, "Certificates", "genuine"),
        None => {}
    }
}

fn show_wifi(wifi: &Wifi) {
    match wifi {
        Wifi::Joined => line(Mark::Good, "Wifi", "joined a network"),
        Wifi::NotJoined => line(Mark::Bad, "Wifi", "on, but not joined to any network"),
        Wifi::Off => line(Mark::Bad, "Wifi", "turned off"),
        Wifi::NoHardware => line(Mark::Bad, "Wifi", "no wifi on this Mac"),
    }
}

fn show_address(address: &Address) {
    match address {
        Address::Assigned { ip, lease_until } => {
            let until = lease_until
                .as_ref()
                .map(|t| format!(", renews by {t}"))
                .unwrap_or_default();
            line(Mark::Good, "Address", &format!("{ip}{until} (DHCP)"));
        }
        Address::SelfAssigned => line(
            Mark::Bad,
            "Address",
            "the network didn't give one (no DHCP lease)",
        ),
        Address::Missing => line(Mark::Bad, "Address", "none (no DHCP lease)"),
    }
}

fn show_route(route: Option<&str>, wifi_device: Option<&str>) {
    match route {
        None => line(Mark::Bad, "Way out", "no route to the internet"),
        Some(r) if mac::is_tunnel(r) => {}
        Some(r) if Some(r) != wifi_device => {
            line(
                Mark::Info,
                "Way out",
                &format!("not through the wifi, but through {r}"),
            );
        }
        Some(_) => {}
    }
}

fn show_portal(portal: &Portal) {
    match portal {
        Portal::Clear { seconds } => line(
            Mark::Good,
            "Login page",
            &format!("not in the way ({seconds:.1}s)"),
        ),
        Portal::LoginRequired { url } => {
            let at = url.as_ref().map(|u| format!(": {u}")).unwrap_or_default();
            line(Mark::Bad, "Login page", &format!("you need to log in{at}"));
        }
        Portal::Unknown(why) => line(Mark::Meh, "Login page", &format!("can't tell, {why}")),
    }
}

fn show_dns(found: usize, asked: usize) {
    match found {
        0 => line(Mark::Bad, "Name lookup", "site names can't be found (DNS)"),
        n if n < asked => line(
            Mark::Meh,
            "Name lookup",
            &format!("found {n} of {asked} site names (DNS)"),
        ),
        _ => line(Mark::Good, "Name lookup", "works (DNS)"),
    }
}

fn show_ping(ping: Option<&verdict::Ping>, blocked_on_mac: bool) {
    match ping {
        _ if blocked_on_mac => line(
            Mark::Bad,
            "Ping",
            "this Mac refuses to send it: a VPN or firewall is blocking",
        ),
        Some(p) if p.loss_percent < 100.0 => {
            let mark = if p.loss_percent > 0.0 {
                Mark::Meh
            } else {
                Mark::Good
            };
            let ms = p.avg_ms.unwrap_or_default();
            line(
                mark,
                "Ping",
                &format!("{ms:.0} ms, {:.0}% lost", p.loss_percent),
            );
        }
        // Some networks block ping, so on its own this proves nothing.
        _ => line(Mark::Meh, "Ping", "no reply (some networks block it)"),
    }
}

fn describe(fetch: &Fetch) -> String {
    match fetch {
        Fetch::Answered { status, seconds } if *status >= 400 => {
            format!("error {status} after {seconds:.1}s")
        }
        Fetch::Answered { seconds, .. } => format!("loads in {seconds:.1}s"),
        Fetch::Intercepted => "certificate rejected".into(),
        Fetch::Failed(why) => why.clone(),
        Fetch::Cut => "the secure connection was hung up on".into(),
        Fetch::NameNotFound => "couldn't look up the name (DNS)".into(),
        Fetch::Skipped => "not checked".into(),
    }
}

fn show_fetch(name: &str, fetch: &Fetch) {
    let mark = if verdict::successes(std::slice::from_ref(fetch)) == 1 {
        Mark::Good
    } else {
        Mark::Bad
    };
    line(mark, name, &describe(fetch));
}

fn show_claude(claude: &[Fetch]) {
    let ok = verdict::successes(claude);
    let mark = match ok {
        0 => Mark::Bad,
        n if n < claude.len() => Mark::Meh,
        _ => Mark::Good,
    };
    let detail = match (verdict::median_seconds(claude), claude.first()) {
        (Some(s), _) => format!(
            "answered {ok} of {} tries, typically in {s:.1}s",
            claude.len()
        ),
        (None, Some(first)) => describe(first),
        (None, None) => "not checked".into(),
    };
    line(mark, "Claude", &detail);
}

fn show_speed(speed: &Speed) {
    let show = |v: Option<f64>| v.map_or("unknown".to_string(), |k| format!("{k:.0} kB/s"));
    if speed.down.is_some() || speed.up.is_some() {
        line(
            Mark::Info,
            "Speed",
            &format!("{} down, {} up", show(speed.down), show(speed.up)),
        );
    } else {
        line(Mark::Info, "Speed", "not measured");
    }
}

fn show_signal(dbm: Option<i32>) {
    match dbm {
        Some(d) if d < verdict::WEAK_SIGNAL_DBM => {
            line(Mark::Meh, "Signal", &format!("weak ({d} dBm)"))
        }
        Some(d) => line(Mark::Good, "Signal", &format!("good enough ({d} dBm)")),
        None => line(Mark::Info, "Signal", "unknown"),
    }
}

fn watch() -> ExitCode {
    println!("Watching gently until you press Ctrl-C.\n");
    let mut previous: Option<Verdict> = None;
    let mut down_since: Option<Instant> = None;
    let mut failures = 0;
    loop {
        // One tiny request; the full set of checks only runs if it fails.
        let (quick, _) = probe::claude();
        let (v, tries) = if verdict::successes(std::slice::from_ref(&quick)) == 1 {
            let tries = vec![quick];
            (verdict::judge_quick(&tries), tries)
        } else {
            let mut report = gather(false, false);
            report.claude.push(quick);
            let down_for = down_since.map(|t| t.elapsed());
            (verdict::judge(&report, down_for), report.claude)
        };
        if verdict::successes(&tries) > 0 {
            down_since = None;
            failures = 0;
        } else {
            down_since.get_or_insert_with(Instant::now);
            failures += 1;
        }
        let changed = previous.as_ref().is_some_and(|p| p.level != v.level);
        let bell = if changed && std::io::stdout().is_terminal() {
            "\x07"
        } else {
            ""
        };
        let time = verdict::median_seconds(&tries)
            .map(|s| format!(" ({s:.1}s)"))
            .unwrap_or_default();
        println!("{bell}{}  {}{time}", clock(), headline(&v));
        if previous.as_ref().map(|p| &p.advice) != Some(&v.advice) {
            println!("          {}", v.advice);
        }
        std::io::stdout().flush().ok();
        previous = Some(v);
        thread::sleep(match failures {
            0 => PAUSE_WORKING,
            n => PAUSES_DOWN[(n - 1).min(PAUSES_DOWN.len() - 1)],
        });
    }
}

fn clock() -> String {
    Command::new("/bin/date")
        .arg("+%H:%M:%S")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn open_portal() -> ExitCode {
    println!("Looking for the login page…");
    let url = match probe::portal().0 {
        Portal::Clear { .. } => {
            println!("No login needed: the internet is already open to you.");
            return ExitCode::SUCCESS;
        }
        Portal::LoginRequired { url } => url,
        Portal::Unknown(why) => {
            println!("Can't tell if there is one ({why}). Opening the test page anyway.");
            None
        }
    };
    // Loading this page over plain http makes the network show its login page.
    let url = url.unwrap_or_else(|| probe::PORTAL_TEST_URL.to_string());
    println!("Opening {url}");
    match Command::new("/usr/bin/open").arg(&url).status() {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        _ => {
            println!("Couldn't open your browser. Paste that address into it yourself.");
            ExitCode::FAILURE
        }
    }
}

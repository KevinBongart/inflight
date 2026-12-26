//! inflight: will Claude work on this wifi right now, and if not, what to do?

mod probe;
mod verdict;

use std::io::{IsTerminal, Write};
use std::process::{Command, ExitCode};
use std::thread;
use std::time::{Duration, Instant};

use anstyle::{AnsiColor, Style};
use clap::{Parser, Subcommand};

use verdict::{Address, Fetch, Level, Portal, Report, Speed, Verdict, Wifi};

/// Will Claude work on this wifi right now, and if not, what should I do?
///
/// Exit code: 0 if Claude should work, 1 if it is struggling, 2 if it won't work.
#[derive(Parser)]
#[command(version)]
struct Cli {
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

const WATCH_PAUSE: Duration = Duration::from_secs(15);

fn main() -> ExitCode {
    match Cli::parse().command {
        None => check(),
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

fn check() -> ExitCode {
    println!("Checking, this takes up to 45 seconds on a bad connection…\n");
    let report = gather(3, true);
    let v = verdict::judge(&report, None);
    println!("\n{}\n{}", headline(&v), v.advice);
    if v.action == verdict::Action::WaitForClaude
        && let Some(status) = probe::claude_status()
    {
        println!("Claude's status page says: {status}");
    }
    exit_code(v.level)
}

/// Runs every check at once and, if `verbose`, prints results from the
/// closest layer to the farthest. Watching skips the slow extras.
fn gather(claude_tries: u64, verbose: bool) -> Report {
    let device = probe::wifi_device();
    let (wifi, address) = probe::wifi_and_address(device.as_deref());
    let route = probe::default_route();

    thread::scope(|s| {
        let signal = verbose.then(|| s.spawn(probe::signal_dbm));
        let portal = s.spawn(probe::portal);
        let dns = s.spawn(probe::dns);
        let ping = s.spawn(probe::ping);
        let other_site = s.spawn(probe::other_site);
        let claude = s.spawn(move || probe::claude(claude_tries));

        if verbose {
            show_wifi(&wifi);
            show_address(&address);
            show_route(route.as_deref(), device.as_deref());
        }
        let portal = portal
            .join()
            .unwrap_or(Portal::Unknown("check crashed".into()));
        if verbose {
            show_portal(&portal);
        }
        let (found, asked) = dns.join().unwrap_or((0, 1));
        if verbose {
            show_dns(found, asked);
        }
        let ping = ping.join().ok().flatten();
        if verbose {
            show_ping(ping.as_ref());
        }
        let other_site = other_site
            .join()
            .unwrap_or(Fetch::Failed("check crashed".into()));
        if verbose {
            show_fetch("Tiny web page", &other_site);
        }
        let claude = claude.join().unwrap_or_default();
        if verbose {
            show_claude(&claude);
        }
        // Last and alone, so it doesn't slow the other checks down.
        let speed = if verbose && verdict::successes(&claude) > 0 {
            probe::speed()
        } else {
            Speed::default()
        };
        let signal_dbm = signal.and_then(|h| h.join().ok().flatten());
        if verbose {
            show_speed(&speed);
            show_signal(signal_dbm);
        }
        Report {
            wifi,
            address,
            portal,
            names: (found, asked),
            ping,
            other_site,
            claude,
            speed,
            signal_dbm,
        }
    })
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
        Some(r) if r.starts_with("utun") => {
            line(
                Mark::Info,
                "Way out",
                "through a VPN; try turning it off if things are bad",
            );
        }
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

fn show_ping(ping: Option<&verdict::Ping>) {
    match ping {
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
        Fetch::Intercepted => "blocked by a login page".into(),
        Fetch::Failed(why) => why.clone(),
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
    println!("Watching until you press Ctrl-C.\n");
    let mut previous: Option<Verdict> = None;
    let mut down_since: Option<Instant> = None;
    loop {
        let report = gather(2, false);
        if verdict::successes(&report.claude) > 0 {
            down_since = None;
        } else {
            down_since.get_or_insert_with(Instant::now);
        }
        let v = verdict::judge(&report, down_since.map(|t| t.elapsed()));
        let changed = previous.as_ref().is_some_and(|p| p.level != v.level);
        let bell = if changed && std::io::stdout().is_terminal() {
            "\x07"
        } else {
            ""
        };
        let time = verdict::median_seconds(&report.claude)
            .map(|s| format!(" ({s:.1}s)"))
            .unwrap_or_default();
        println!("{bell}{}  {}{time}", clock(), headline(&v));
        if previous.as_ref().map(|p| &p.advice) != Some(&v.advice) {
            println!("          {}", v.advice);
        }
        std::io::stdout().flush().ok();
        previous = Some(v);
        thread::sleep(WATCH_PAUSE);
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
    let url = match probe::portal() {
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

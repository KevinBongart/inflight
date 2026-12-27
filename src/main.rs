//! inflight: will Claude work on this wifi right now, and if not, what to do?
//!
//! `check` runs one round of checks: `mac` looks at this computer, `web` at
//! the network and `certificates` at secure connections. They fill in a
//! `report`, which `verdict` turns into one answer. `show` prints it all.

mod certificates;
mod check;
mod command;
mod mac;
mod report;
mod show;
mod verdict;
mod watch;
mod web;

use std::io::{self, Write};
use std::process::{Command, ExitCode};

use anstream::{AutoStream, ColorChoice};
use clap::{Parser, Subcommand};

use check::Extras;
use report::Portal;
use show::Screen;
use verdict::{Action, Level};

/// Will Claude work on this wifi right now, and if not, what should I do?
///
/// Exit code: 0 if Claude should work, 1 if it is struggling, 2 if it won't
/// work, 64 if the command was mistyped.
#[derive(Debug, Parser)]
#[command(version, args_conflicts_with_subcommands = true)]
struct Cli {
    /// Also measure speed, which uses about 150 kB
    #[arg(long)]
    speed: bool,

    /// Use words instead of symbols and color, for screen readers
    #[arg(long, global = true)]
    plain: bool,

    #[command(subcommand)]
    command: Option<Mode>,
}

#[derive(Debug, Subcommand)]
enum Mode {
    /// Keep checking, one line at a time, and beep when things change
    Watch,
    /// Open the wifi's login page in your browser
    Portal,
}

/// The usual code for a mistyped command. clap's own is 2, which here means
/// that Claude won't work.
const EXIT_USAGE: u8 = 64;
/// The usual code for output that couldn't be written.
const EXIT_OUTPUT: u8 = 74;

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(message) => {
            let mistyped = message.use_stderr();
            message.print().ok();
            return ExitCode::from(if mistyped { EXIT_USAGE } else { 0 });
        }
    };
    // Knows when not to use color: NO_COLOR, simple terminals, files, pipes.
    let out = if cli.plain {
        AutoStream::new(io::stdout(), ColorChoice::Never)
    } else {
        AutoStream::auto(io::stdout())
    };
    let mut screen = Screen::new(out, cli.plain);
    let result = match cli.command {
        None => check_once(&mut screen, cli.speed),
        Some(Mode::Watch) => watch::watch(&mut screen).map(|never| match never {}),
        Some(Mode::Portal) => open_portal(&mut screen),
    };
    // Fails when nobody reads the output any more, as in `inflight | head -1`.
    // There is nobody to tell, so leave quietly.
    result.unwrap_or(ExitCode::from(EXIT_OUTPUT))
}

fn check_once<W: Write>(screen: &mut Screen<W>, speed: bool) -> io::Result<ExitCode> {
    screen.text("Checking your connection. This can take up to a minute.")?;
    screen.gap()?;
    let extras = Extras {
        signal: true,
        speed,
    };
    let report = check::run(extras, &mut |line| screen.line(&line))?;
    let verdict = verdict::judge(&report, None);
    screen.gap()?;
    screen.headline("", &verdict, "")?;
    screen.text(&verdict.advice)?;
    if verdict.action == Action::WaitForClaude
        && let Some(status) = web::claude_status()
    {
        screen.text(&format!("Claude's status page says: {status}"))?;
    }
    Ok(exit_code(verdict.level))
}

fn exit_code(level: Level) -> ExitCode {
    ExitCode::from(match level {
        Level::Yes => 0,
        Level::Struggling => 1,
        Level::No => 2,
    })
}

fn open_portal<W: Write>(screen: &mut Screen<W>) -> io::Result<ExitCode> {
    screen.text("Looking for the wifi's login page.")?;
    let portal = web::portal().portal;
    if let Portal::Unknown(why) = &portal {
        screen.text(&format!(
            "Can't tell if there is one ({why}). Opening the test page anyway."
        ))?;
    }
    let Some(url) = page_to_open(portal) else {
        screen.text("No login needed: the internet is already open to you.")?;
        return Ok(ExitCode::SUCCESS);
    };
    screen.text(&format!("Opening {url}"))?;
    match Command::new("/usr/bin/open").arg(&url).status() {
        Ok(status) if status.success() => Ok(ExitCode::SUCCESS),
        _ => {
            screen.text("Couldn't open your browser. Paste that address into it yourself.")?;
            Ok(ExitCode::FAILURE)
        }
    }
}

/// None when there is no need to log in.
fn page_to_open(portal: Portal) -> Option<String> {
    match portal {
        Portal::Clear { .. } => None,
        Portal::LoginRequired { url: Some(url) } => Some(url),
        // Loading this page over plain http makes the network show its login
        // page.
        Portal::LoginRequired { url: None } | Portal::Unknown(_) => {
            Some(web::PORTAL_TEST_URL.to_string())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn command_line_is_well_formed() {
        Cli::command().debug_assert();
    }

    #[test]
    fn speed_only_goes_with_a_single_check() {
        assert!(Cli::try_parse_from(["inflight", "--speed"]).is_ok());
        assert!(Cli::try_parse_from(["inflight", "--speed", "watch"]).is_err());
    }

    #[test]
    fn plain_goes_with_everything() {
        for args in [
            vec!["inflight", "--plain"],
            vec!["inflight", "watch", "--plain"],
            vec!["inflight", "portal", "--plain"],
        ] {
            assert!(Cli::try_parse_from(&args).unwrap().plain, "{args:?}");
        }
    }

    #[test]
    fn opens_the_login_page_or_makes_the_network_show_it() {
        assert_eq!(page_to_open(Portal::Clear { seconds: 1.0 }), None);
        let known = Some("https://portal.example/".to_string());
        let login = Portal::LoginRequired { url: known.clone() };
        assert_eq!(page_to_open(login), known);
        let test_page = Some(web::PORTAL_TEST_URL.to_string());
        let hidden = Portal::LoginRequired { url: None };
        assert_eq!(page_to_open(hidden), test_page);
        assert_eq!(page_to_open(Portal::Unknown("x".into())), test_page);
    }
}

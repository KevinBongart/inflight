//! One round of checks, from this Mac outwards.

use std::io;
use std::thread::{self, ScopedJoinHandle};

use crate::report::{CertProblem, Fetch, Names, Ping, Portal, Report, Speed, successes};
use crate::show::{self, Line};
use crate::web::{self, ClaudeTry, PortalCheck};
use crate::{certificates, mac};

/// Checks that are not worth their cost every time.
#[derive(Debug, Clone, Copy, Default)]
pub struct Extras {
    /// Slow, and only explains things.
    pub signal: bool,
    /// Uses 150 kB.
    pub speed: bool,
}

/// Runs the checks and hands each result to `show` as soon as it is known,
/// from the closest layer to the farthest.
///
/// Sends as little as it can: three tiny checks at once, then a second try at
/// Claude, then more only if something is wrong.
pub fn run(extras: Extras, show: &mut dyn FnMut(Line) -> io::Result<()>) -> io::Result<Report> {
    let mut show_all = |lines: Vec<Line>| lines.into_iter().try_for_each(&mut *show);
    let device = mac::wifi_device();
    let device = device.as_deref();
    let route = mac::internet_route();
    let route = route.as_deref();

    thread::scope(|s| {
        let signal = extras.signal.then(|| s.spawn(mac::signal_dbm));
        let portal = s.spawn(web::portal);
        let names = s.spawn(web::names);
        let ping = s.spawn(web::ping);
        let first_try = s.spawn(web::claude);

        let vpn = mac::vpn(route);
        let (wifi, address) = mac::wifi_and_address(device);
        show_all(vec![show::wifi(wifi), show::address(&address)])?;
        show_all(
            [
                device.and_then(mac::low_data_mode).map(show::low_data),
                show::way_out(route, device),
                Some(show::vpn(&vpn)),
            ]
            .into_iter()
            .flatten()
            .collect(),
        )?;

        let PortalCheck {
            portal,
            clock_error,
        } = join_or(portal, || PortalCheck {
            portal: Portal::Unknown(CRASHED.into()),
            clock_error: None,
        });
        let names = join_or(names, || Names { found: 0, asked: 1 });
        let ping = join_or(ping, || Ping::NoReply);
        // Without a way out, refusing to send is normal.
        let blocked_on_mac = ping == Ping::Refused && route.is_some();
        show_all(vec![
            show::portal(&portal),
            show::names(names),
            show::ping(ping, blocked_on_mac),
        ])?;

        let first = join_or(first_try, || ClaudeTry {
            fetch: Fetch::Failed(CRASHED.into()),
            certs: String::new(),
        });
        let other_site = (!first.fetch.ok()).then(|| s.spawn(web::other_site));
        let claude = vec![first.fetch, web::claude().fetch];
        let other_site = other_site.map_or(Fetch::Skipped, |h| {
            join_or(h, || Fetch::Failed(CRASHED.into()))
        });
        if other_site != Fetch::Skipped {
            show_all(vec![show::other_site(&web::other_site_name(), &other_site)])?;
        }
        show_all(vec![show::claude(&claude)])?;

        let cert_problem = find_cert_problem(&claude, &other_site, &first.certs, clock_error);
        let reached = successes(&claude) > 0;
        show_all(
            show::ssl(cert_problem.as_ref(), reached)
                .into_iter()
                .collect(),
        )?;
        let speed = if extras.speed {
            let speed = web::speed();
            show_all(vec![show::speed(speed)])?;
            speed
        } else {
            Speed::default()
        };
        let signal_dbm = signal.and_then(|h| join_or(h, || None));
        if extras.signal {
            show_all(vec![show::signal(signal_dbm)])?;
        }
        Ok(Report {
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
        })
    })
}

const CRASHED: &str = "check crashed";

/// A bug in one check shouldn't take the others down with it.
fn join_or<T>(handle: ScopedJoinHandle<'_, T>, fallback: impl FnOnce() -> T) -> T {
    handle.join().unwrap_or_else(|_| fallback())
}

fn find_cert_problem(
    claude: &[Fetch],
    other_site: &Fetch,
    certs: &str,
    clock_error: Option<i64>,
) -> Option<CertProblem> {
    let (host, port) = web::claude_host();
    if claude.contains(&Fetch::Intercepted) || *other_site == Fetch::Intercepted {
        Some(certificates::explain_rejected(&host, port, clock_error))
    } else {
        certificates::check_accepted(certs, &host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_crashed_check_gives_its_fallback() {
        thread::scope(|s| {
            let fine = s.spawn(|| 1);
            assert_eq!(join_or(fine, || 2), 1);
            let crashed = s.spawn(|| -> i32 { std::panic::resume_unwind(Box::new("bug")) });
            assert_eq!(join_or(crashed, || 2), 2);
        });
    }
}

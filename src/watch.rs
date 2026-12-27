//! `inflight watch`: keeps an eye on Claude, gently.

use std::convert::Infallible;
use std::io::{self, IsTerminal, Write};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use crate::check::{self, Extras};
use crate::report::successes;
use crate::show::{Screen, typical_time};
use crate::verdict::{self, Verdict};
use crate::web;

/// While Claude works, one tiny request a minute.
const PAUSE_WORKING: Duration = Duration::from_secs(60);
/// While it doesn't, look again sooner, then less and less often.
const PAUSES_DOWN: [Duration; 3] = [
    Duration::from_secs(30),
    Duration::from_secs(60),
    Duration::from_secs(120),
];

/// Only returns when it can't print any more.
pub fn watch<W: Write>(screen: &mut Screen<W>) -> io::Result<Infallible> {
    screen.text("Checking Claude about once a minute. Press Ctrl-C to stop.")?;
    screen.gap()?;
    let can_beep = io::stdout().is_terminal();
    let mut previous: Option<Verdict> = None;
    let mut outage = Outage::default();
    loop {
        // One tiny request; the full set of checks only runs if it fails.
        let quick = web::claude().fetch;
        let (verdict, tries) = if quick.ok() {
            (verdict::judge_quick(&quick), vec![quick])
        } else {
            let mut report = check::run(Extras::default(), &mut |_| Ok(()))?;
            report.claude.push(quick);
            let down_for = outage.duration(Instant::now());
            (verdict::judge(&report, down_for), report.claude)
        };
        outage.record(successes(&tries) > 0, Instant::now());

        let news = News::between(previous.as_ref(), &verdict);
        if news.answer && can_beep {
            screen.bell()?;
        }
        screen.headline(&format!("{}  ", clock()), &verdict, &typical_time(&tries))?;
        if news.advice {
            screen.text(&format!("          {}", verdict.advice))?;
        }
        previous = Some(verdict);
        thread::sleep(outage.pause());
    }
}

/// How long Claude has been unreachable.
#[derive(Debug, Default)]
struct Outage {
    since: Option<Instant>,
    failures: usize,
}

impl Outage {
    fn record(&mut self, reached: bool, now: Instant) {
        if reached {
            *self = Outage::default();
        } else {
            self.since.get_or_insert(now);
            self.failures += 1;
        }
    }

    fn duration(&self, now: Instant) -> Option<Duration> {
        self.since.map(|since| now.duration_since(since))
    }

    fn pause(&self) -> Duration {
        match self.failures {
            0 => PAUSE_WORKING,
            n => PAUSES_DOWN[(n - 1).min(PAUSES_DOWN.len() - 1)],
        }
    }
}

/// What differs from the last time we looked.
#[derive(Debug, PartialEq, Eq)]
struct News {
    /// Worth a beep. The first answer isn't: whoever started this is looking.
    answer: bool,
    /// Worth printing again.
    advice: bool,
}

impl News {
    fn between(previous: Option<&Verdict>, current: &Verdict) -> Self {
        News {
            answer: previous.is_some_and(|p| p.level != current.level),
            advice: previous.is_none_or(|p| p.advice != current.advice),
        }
    }
}

/// The local time. Asks `date`, because Rust's standard library doesn't know
/// time zones.
fn clock() -> String {
    Command::new("/bin/date")
        .arg("+%H:%M:%S")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verdict::{Action, Level};

    #[test]
    fn looks_less_and_less_often_until_it_works_again() {
        let mut outage = Outage::default();
        let mut pauses = vec![outage.pause().as_secs()];
        for _ in 0..5 {
            outage.record(false, Instant::now());
            pauses.push(outage.pause().as_secs());
        }
        outage.record(true, Instant::now());
        pauses.push(outage.pause().as_secs());
        assert_eq!(pauses, [60, 30, 60, 120, 120, 120, 60]);
    }

    #[test]
    fn an_outage_counts_from_its_first_failure() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut outage = Outage::default();
        assert_eq!(outage.duration(start), None);
        outage.record(false, at(0));
        outage.record(false, at(30));
        assert_eq!(outage.duration(at(90)), Some(Duration::from_secs(90)));
        outage.record(true, at(100));
        assert_eq!(outage.duration(at(110)), None);
    }

    #[test]
    fn beeps_only_when_the_answer_changes() {
        let verdict = |level, advice: &str| Verdict {
            level,
            action: Action::Wait,
            headline: String::new(),
            advice: advice.into(),
        };
        let news = |previous: Option<&Verdict>, current: &Verdict| {
            let n = News::between(previous, current);
            (n.answer, n.advice)
        };
        let yes = verdict(Level::Yes, "a");
        assert_eq!(news(None, &yes), (false, true));
        assert_eq!(news(Some(&yes), &yes), (false, false));
        assert_eq!(news(Some(&yes), &verdict(Level::No, "b")), (true, true));
        assert_eq!(news(Some(&yes), &verdict(Level::Yes, "b")), (false, true));
    }

    #[test]
    fn clock_shows_hours_minutes_and_seconds() {
        let now = clock();
        assert_eq!(now.len(), 8, "{now}");
        assert_eq!(now.matches(':').count(), 2, "{now}");
    }
}

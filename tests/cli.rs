//! Runs the real command against small servers on this Mac that act like a
//! healthy or broken network. Sends nothing to the internet.

#![allow(clippy::unwrap_used)]

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use tiny_http::{Header, Response, Server};

const APPLE_PAGE: &str = "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>";

// ---- A pretend network ----

/// What the pretend server sends for one address.
#[derive(Clone)]
struct Page {
    status: u16,
    body: String,
    headers: Vec<(&'static str, String)>,
}

fn page(status: u16, body: &str) -> Page {
    Page {
        status,
        body: body.into(),
        headers: vec![],
    }
}

impl Page {
    fn header(mut self, name: &'static str, value: &str) -> Self {
        self.headers.push((name, value.into()));
        self
    }
}

struct Network {
    settings: Vec<(&'static str, String)>,
    claude_requests: Arc<AtomicUsize>,
}

/// `claude` gives the page for the first, second… request.
fn network(portal: Page, claude: impl Fn(usize) -> Page + Send + 'static) -> Network {
    let server = Server::http("127.0.0.1:0").unwrap();
    let base = format!("http://{}", server.server_addr());
    let claude_requests = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&claude_requests);
    thread::spawn(move || {
        for request in server.incoming_requests() {
            let page = match request.url() {
                "/portal" => portal.clone(),
                "/claude" => claude(counter.fetch_add(1, Ordering::SeqCst)),
                "/status" => page(
                    200,
                    r#"{"status":{"description":"Major \u001b[31mOutage"}}"#,
                ),
                _ => page(200, "ok"),
            };
            let mut response = Response::from_string(page.body).with_status_code(page.status);
            for (name, value) in page.headers {
                response.add_header(Header::from_bytes(name, value).unwrap());
            }
            request.respond(response).ok();
        }
    });
    let mut settings = vec![
        ("INFLIGHT_PING_HOST", "127.0.0.1".to_string()),
        ("INFLIGHT_NAMES", "localhost".to_string()),
        ("INFLIGHT_SIGNAL", "-60".to_string()),
    ];
    for (name, path) in [
        ("INFLIGHT_PORTAL_URL", "portal"),
        ("INFLIGHT_CLAUDE_URL", "claude"),
        ("INFLIGHT_OTHER_URL", "other"),
        ("INFLIGHT_STATUS_URL", "status"),
        ("INFLIGHT_DOWNLOAD_URL", "down"),
        ("INFLIGHT_UPLOAD_URL", "up"),
    ] {
        settings.push((name, format!("{base}/{path}")));
    }
    Network {
        settings,
        claude_requests,
    }
}

fn healthy() -> Network {
    network(page(200, APPLE_PAGE), |_| page(200, "ok"))
}

impl Network {
    fn with(mut self, name: &'static str, value: &str) -> Self {
        self.settings.push((name, value.into()));
        self
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_inflight"));
        command.args(args).envs(self.settings.iter().cloned());
        for ambient in ["NO_COLOR", "CLICOLOR", "CLICOLOR_FORCE"] {
            if !self.settings.iter().any(|(name, _)| *name == ambient) {
                command.env_remove(ambient);
            }
        }
        command
    }

    fn run(&self, args: &[&str]) -> Ran {
        Ran::from(self.command(args).output().unwrap())
    }
}

#[derive(Debug)]
struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl From<Output> for Ran {
    fn from(output: Output) -> Self {
        Ran {
            code: output.status.code(),
            stdout: String::from_utf8(output.stdout).unwrap(),
            stderr: String::from_utf8(output.stderr).unwrap(),
        }
    }
}

impl Ran {
    #[track_caller]
    fn expect(&self, code: i32, words: &[&str]) {
        assert_eq!(self.code, Some(code), "{self:#?}");
        for word in words {
            assert!(self.stdout.contains(word), "{word:?} not in {self:#?}");
        }
        assert_eq!(self.stderr, "");
    }
}

// ---- A pretend secure site ----

/// A secure server with a certificate nobody vouches for, which is what the
/// wifi puts in place of the real site.
struct Impostor {
    server: Child,
    url: String,
}

impl Impostor {
    fn start(name: &str) -> Self {
        let folder = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
        fs::create_dir_all(&folder).unwrap();
        let (key, cert) = (folder.join("key.pem"), folder.join("cert.pem"));
        let made = Command::new("/usr/bin/openssl")
            .args([
                "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
            ])
            .args(["-subj", "/O=Cabin Wifi/CN=localhost"])
            .arg("-keyout")
            .arg(&key)
            .arg("-out")
            .arg(&cert)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");

        // Free at this moment; openssl can't pick one and tell us.
        let free = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let server = Command::new("/usr/bin/openssl")
            .args(["s_server", "-www", "-accept", &port.to_string()])
            .arg("-key")
            .arg(&key)
            .arg("-cert")
            .arg(&cert)
            .stdin(Stdio::null())
            .stdout(File::create(folder.join("log.txt")).unwrap())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let impostor = Impostor {
            server,
            url: format!("https://localhost:{port}/"),
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        while std::net::TcpStream::connect(("localhost", port)).is_err() {
            assert!(Instant::now() < deadline, "openssl didn't start");
            thread::sleep(Duration::from_millis(50));
        }
        impostor
    }
}

impl Drop for Impostor {
    fn drop(&mut self) {
        self.server.kill().ok();
        self.server.wait().ok();
    }
}

// ---- One check ----

#[test]
fn healthy_network_is_a_yes() {
    let network = healthy();
    let ran = network.run(&[]);
    ran.expect(
        0,
        &["✓ Claude", "2 of 2", "YES  Claude should work", "-60 dBm"],
    );
    assert_eq!(network.claude_requests.load(Ordering::SeqCst), 2);
    for extra in ["Web page", "Speed", "status page"] {
        assert!(!ran.stdout.contains(extra), "{ran:#?}");
    }
}

#[test]
fn login_page_is_a_no() {
    let login = page(302, "").header("Location", "http://portal.example/login?a=1");
    let ran = network(login, |_| page(503, "")).run(&[]);
    ran.expect(
        2,
        &[
            "you need to log in: http://portal.example/login?a=1",
            "NO  The wifi wants you to log in again",
            "inflight portal",
        ],
    );
}

#[test]
fn a_huge_login_page_is_not_downloaded() {
    let login = page(200, &"x".repeat(5_000_000));
    let ran = network(login, |_| page(503, "")).run(&[]);
    ran.expect(2, &["you need to log in", "log in again"]);
}

#[test]
fn claude_down_shows_its_status_page_safely() {
    let ran = network(page(200, APPLE_PAGE), |_| page(529, "")).run(&[]);
    ran.expect(
        2,
        &[
            "✗ Claude        error 529",
            "✓ Web page      127.0.0.1: answered in",
            "Claude can't be reached",
            "status page says: Major [31mOutage",
        ],
    );
}

#[test]
fn claude_refusing_is_explained() {
    let ran = network(page(200, APPLE_PAGE), |_| page(403, "")).run(&[]);
    ran.expect(2, &["Claude is refusing this connection"]);
}

#[test]
fn one_failed_try_is_a_sort_of() {
    let first_fails = |n| page(if n == 0 { 503 } else { 200 }, "");
    let ran = network(page(200, APPLE_PAGE), first_fails).run(&[]);
    ran.expect(
        1,
        &["! Claude", "SORT OF  Claude works on and off", "1 of 2"],
    );
}

#[test]
fn speed_is_measured_only_when_asked() {
    healthy().run(&["--speed"]).expect(0, &["Speed", "kB/s"]);
}

// ---- Certificates ----

#[test]
fn a_swapped_certificate_names_the_impostor() {
    let impostor = Impostor::start("swapped");
    let ran = healthy()
        .with("INFLIGHT_CLAUDE_URL", &impostor.url)
        .run(&[]);
    ran.expect(
        2,
        &[
            "SSL certificate rejected",
            "replaced by the network (signed by \"Cabin Wifi\")",
            "answering in place of secure sites",
        ],
    );
}

#[test]
fn a_wrong_clock_is_blamed_before_the_network() {
    let impostor = Impostor::start("clock");
    let long_ago = "Thu, 01 Jan 2015 00:00:00 GMT";
    let ran = network(page(200, APPLE_PAGE).header("Date", long_ago), |_| {
        page(200, "")
    })
    .with("INFLIGHT_CLAUDE_URL", &impostor.url)
    .run(&[]);
    ran.expect(2, &["Your Mac's clock is off by"]);
}

/// The login page's own clock may be wrong, which says nothing about ours.
#[test]
fn a_login_pages_clock_is_not_trusted() {
    let impostor = Impostor::start("portal-clock");
    let login =
        page(200, "<h1>Welcome aboard</h1>").header("Date", "Thu, 01 Jan 2015 00:00:00 GMT");
    let ran = network(login, |_| page(200, ""))
        .with("INFLIGHT_CLAUDE_URL", &impostor.url)
        .run(&[]);
    ran.expect(2, &["log in again", "signed by \"Cabin Wifi\""]);
    assert!(!ran.stdout.contains("clock"), "{ran:#?}");
}

// ---- Output ----

#[test]
fn plain_output_is_only_words() {
    let ran = healthy().with("CLICOLOR_FORCE", "1").run(&["--plain"]);
    ran.expect(
        0,
        &["Claude: OK, answered 2 of 2", "YES: Claude should work"],
    );
    assert!(!ran.stdout.contains(['✓', '✗', '·', '\u{1b}']), "{ran:#?}");
}

#[test]
fn color_only_when_wanted() {
    let has_color = |network: Network| network.run(&[]).stdout.contains('\u{1b}');
    assert!(!has_color(healthy()), "output to a file or pipe");
    assert!(has_color(healthy().with("CLICOLOR_FORCE", "1")));
}

#[test]
fn a_reader_that_leaves_early_is_not_a_crash() {
    let mut child = healthy()
        .command(&[])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut first = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut first)
        .unwrap();
    assert!(first.starts_with("Checking"), "{first}");
    let mut stderr = String::new();
    let mut pipe = child.stderr.take().unwrap();
    pipe.read_to_string(&mut stderr).unwrap();
    assert_eq!(stderr, "");
    assert_eq!(child.wait().unwrap().code(), Some(74));
}

// ---- Other commands ----

#[test]
fn a_typo_is_not_mistaken_for_an_answer() {
    for args in [vec!["--nope"], vec!["wach"], vec!["--speed", "watch"]] {
        let ran = healthy().run(&args);
        assert_eq!(ran.code, Some(64), "{ran:#?}");
        assert!(ran.stderr.contains("Usage"), "{ran:#?}");
    }
}

#[test]
fn help_and_version_succeed() {
    healthy()
        .run(&["--help"])
        .expect(0, &["watch", "portal", "--plain"]);
    healthy().run(&["--version"]).expect(0, &["inflight"]);
}

/// The other outcomes would open a browser, so they are unit tests.
#[test]
fn portal_does_nothing_when_already_logged_in() {
    healthy().run(&["portal"]).expect(0, &["No login needed"]);
}

/// Reads the first answer of `watch`, then stops it.
fn first_answer(network: &Network) -> String {
    let mut child = network
        .command(&["watch"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let lines = BufReader::new(child.stdout.take().unwrap()).lines();
    // A title, an empty line, the answer and its advice.
    let text: Vec<String> = lines.take(4).map(Result::unwrap).collect();
    child.kill().unwrap();
    child.wait().unwrap();
    text.join("\n")
}

#[test]
fn watch_sends_one_request_while_things_work() {
    let network = healthy();
    let text = first_answer(&network);
    assert!(text.contains("YES  Claude should work"), "{text}");
    assert_eq!(network.claude_requests.load(Ordering::SeqCst), 1);
}

#[test]
fn watch_looks_closer_when_claude_fails() {
    let network = network(page(200, APPLE_PAGE), |_| page(529, ""));
    let text = first_answer(&network);
    assert!(text.contains("Claude can't be reached"), "{text}");
    assert_eq!(network.claude_requests.load(Ordering::SeqCst), 3);
}

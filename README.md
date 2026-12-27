# inflight

Will Claude work on this wifi right now, and if not, what should I do? macOS only.

    inflight          # check once (usually 10 to 20 seconds, about a minute at worst)
    inflight --speed  # also measure speed, which uses about 150 kB
    inflight watch    # keep checking, beep when things change
    inflight portal   # open the wifi's login page

The answer is YES, SORT OF or NO, with what to do.

| Exit code | Meaning |
| --- | --- |
| 0 | Claude should work |
| 1 | It is struggling (for `portal`: the browser didn't open) |
| 2 | It won't work |
| 64 | The command was mistyped |
| 74 | The output couldn't be written |

## Install

You need a Mac and a few minutes on a good connection: do this before you
fly.

1. Install Apple's command line tools, which Rust needs to build programs. If
   you already have them, this says so.

       xcode-select --install

2. Install Rust 1.88 or later with [rustup](https://rustup.rs), then open a
   new terminal window. If you already have it, `rustup update` is enough.

       curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh

3. Download and compile inflight.

       git clone https://github.com/KevinBongart/inflight.git
       cd inflight
       cargo install --path . --locked

4. Try it.

       inflight

If the terminal says `command not found: inflight`, add `~/.cargo/bin` to your
`PATH`, which rustup normally does for you:

    echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.zshrc

To update, run `git pull` in the `inflight` folder, then the `cargo install`
command again. To remove it, run `cargo uninstall inflight`.

## What it checks

From your Mac outwards: wifi joined, address given (DHCP), Low Data Mode, VPNs
and whether something on the Mac blocks traffic, public wifi login page, DNS,
ping, Claude (two tries), SSL certificates and wifi signal. If Claude doesn't
answer, it also tries wikipedia.org, to tell "Claude is down" from "the
internet is down". It never changes your settings.

VPNs are recognised by what they do, whichever app they come from: does
internet traffic take the extra hop through one, which ones does macOS list as
connected, and does DNS go through one? An app that doesn't register its VPN
with macOS is still noticed, but shows up as "a VPN", without its name.

It is gentle: a few tiny requests, and extras only when something fails.
`watch` sends one tiny request a minute while things work, and slows down to
one check every two minutes while they don't.

When certificates are rejected it works out why:

- the Mac's clock is wrong;
- the wifi is answering in place of the real site, or did so for a moment;
- the Mac itself is confused, the one case where a reboot helps.

macOS hides the network's name from command line tools, so it can't show which
wifi you're on.

## Accessibility

Every result says in words what it means; color and symbols only repeat it.
`--plain` leaves both out ("Wifi: OK, joined a network"), which suits screen
readers. Color also goes away with `NO_COLOR`, in simple terminals, and when
the output goes to a file or another command.

## How it works

Reaching Claude decides the answer; the layers below explain why it fails.

| File | Job |
| --- | --- |
| `src/main.rs` | The command line, a single check, opening the login page |
| `src/check.rs` | One round of checks: what runs when, and what runs at once |
| `src/mac.rs` | Looks at this Mac: wifi, address, route, signal, VPNs |
| `src/web.rs` | Looks at the network: login page, DNS, ping, web page, Claude, speed |
| `src/certificates.rs` | Finds out why a secure connection was rejected |
| `src/report.rs` | What was found, as plain data |
| `src/verdict.rs` | Turns that into one answer; the rules are here |
| `src/show.rs` | Puts results into words, and prints them |
| `src/watch.rs` | `inflight watch` |
| `src/command.rs` | Runs macOS tools with a time limit |

Rules to keep when changing it:

- **Be gentle.** Any new request must be tiny, and only sent when needed.
- **Don't trust the network.** Its text goes through `Screen`, which removes
  control codes; only `http` and `https` addresses are opened; pages over
  64 kB are cut off.
- **Say "can't tell" when a check fails to run.** Wrong advice is worse than
  none, above all "reboot".
- **Use plain words**, with one clear thing to do.

## Changing it

    cargo test
    cargo clippy --all-targets
    cargo run                           # try a change without installing it
    cargo install --path . --locked     # install it; add --offline on a plane

`tests/cli.rs` runs the real command against pretend networks on this Mac. The
tests send nothing to the internet, so they work, and are safe, on a plane.

To simulate a failure yourself, set any of these:

| Setting | Replaces |
| --- | --- |
| `INFLIGHT_CLAUDE_URL` | The address used to reach Claude |
| `INFLIGHT_OTHER_URL` | The unrelated web page |
| `INFLIGHT_PORTAL_URL` | The login page test |
| `INFLIGHT_STATUS_URL` | Claude's status page |
| `INFLIGHT_DOWNLOAD_URL`, `INFLIGHT_UPLOAD_URL` | The speed test |
| `INFLIGHT_PING_HOST` | The address to ping |
| `INFLIGHT_NAMES` | The site names to look up, separated by commas |
| `INFLIGHT_SIGNAL` | The wifi signal, such as `-85` |

For example, this pretends that Claude is unreachable:

    INFLIGHT_CLAUDE_URL=http://localhost:9 inflight

## License

[MIT](LICENSE)

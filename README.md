# inflight

Will Claude work on this wifi right now, and if not, what should I do? macOS only.

    inflight          # check once (usually 10 to 20 seconds, a minute at worst)
    inflight --speed  # also measure speed, which uses about 150 kB
    inflight watch    # keep checking, beep when things change
    inflight portal   # open the wifi's login page

The answer is YES, SORT OF or NO, with what to do. Exit codes: 0, 1, 2.

It checks, from your Mac outwards: wifi joined, address given (DHCP), Low Data
Mode, VPNs (ExpressVPN, Tailscale, others) and whether something on the Mac
blocks traffic, login page in the way, name lookup (DNS), ping, Claude (two
tries), certificates and wifi signal. It never changes your settings.

It is gentle: a few tiny requests, and extras only when something fails.
`watch` sends one tiny request a minute while things work, and slows down to
one check every two minutes while they don't.

When certificates are rejected it works out why: the Mac's clock is wrong, the
wifi is answering in place of the real site, or the Mac itself is confused (the
one case where a reboot helps).

macOS hides the network's name from command line tools, so it can't show which
wifi you're on.

Reaching Claude decides the answer; the layers below explain why it fails.
The rules are in `src/verdict.rs`, the measurements in
`src/probe.rs` (network) and `src/mac.rs` (this Mac).

    cargo test
    cargo install --path . --offline    # install after a change

To simulate a failure, point a check elsewhere with `INFLIGHT_CLAUDE_URL`,
`INFLIGHT_OTHER_URL`, `INFLIGHT_PORTAL_URL`, `INFLIGHT_STATUS_URL`,
`INFLIGHT_DOWNLOAD_URL`, `INFLIGHT_UPLOAD_URL` or `INFLIGHT_PING_HOST`.

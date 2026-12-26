# inflight

Will Claude work on this wifi right now, and if not, what should I do? macOS only.

    inflight          # check once (about 10 to 45 seconds)
    inflight watch    # keep checking, beep when things change
    inflight portal   # open the wifi's login page

The answer is YES, SORT OF or NO, with what to do. Exit codes: 0, 1, 2.

It checks, from your Mac outwards: wifi joined, address given (DHCP), login page
in the way, name lookup (DNS), ping, a tiny web page, Claude itself (three tries),
speed and wifi signal. It only looks; it never changes your network settings.

macOS hides the network's name from command line tools, so it can't show which
wifi you're on.

Reaching Claude decides the answer; the layers below explain why it fails.
The rules are in `src/verdict.rs`, the measurements in `src/probe.rs`.

    cargo test
    cargo install --path . --offline    # install after a change

To simulate a failure, point a check elsewhere with `INFLIGHT_CLAUDE_URL`,
`INFLIGHT_OTHER_URL`, `INFLIGHT_PORTAL_URL`, `INFLIGHT_STATUS_URL`,
`INFLIGHT_DOWNLOAD_URL`, `INFLIGHT_UPLOAD_URL` or `INFLIGHT_PING_HOST`.

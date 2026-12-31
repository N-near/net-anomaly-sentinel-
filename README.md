# net-anomaly-sentinel

A small, read-only CLI that scans the end of a classic syslog file for SSH password failures and groups bursts by source IP.

## Architecture

- `collectors/log_file.rs`: bounded tail reading and manual `sshd` line parsing.
- `rules/ssh_bruteforce.rs`: deterministic sliding-window rule.
- `model.rs` and `notifier.rs`: domain types and human/JSON output.
- `main.rs`: thin `clap` command line; `lib.rs` connects scanning.

## Security and use

Version 1 only reads logs. Log contents are untrusted data and are never evaluated or sent to a shell. The future Ollama client will never execute commands; any future nftables action remains manually reviewed and applied.

## Terminal interface

Run `net-anomaly-sentinel` (or `cargo run`) to open the TUI, or specify a log and
options with `net-anomaly-sentinel tui [PATH] --threshold 5 --window-sec 60`.
Use `↑`/`↓` or `j`/`k` to select a finding, `e` to scan now, `r` to refresh,
`Tab` to switch to the detail panel on narrow terminals, and `Esc` or `q` to exit.
Enter command mode with `:` or `/`, type a command, and press Enter; Esc cancels.
Commands are `scan [path] [--threshold N] [--window-sec S]`, `clear`, `help`,
and `quit`. `scan` reads the selected path; `clear` only clears the visible list.
The interface scans synchronously on its refresh interval; reads stay bounded by
`--max-bytes`. Its compact one-line header falls back to plain text when it does
not fit. The larger Bloody-style art is kept in [assets/banner.txt](assets/banner.txt)
for this README and is not printed by `scan-log` or `watch-log`.
The `scan-log` and `watch-log` commands remain available for scripts and terminal
output.

```sh
cargo run -- scan-log /var/log/messages --threshold 5 --window-sec 60 --json
```

Watch for changes and print each new finding as one NDJSON object per line:

```sh
cargo run -- watch-log /var/log/messages --interval-sec 2 --threshold 5 --window-sec 60
```

`watch-log` defaults to `/var/log/messages`, a two second interval, a threshold of
5, a 60 second window, a 1 MiB tail, and unlimited iterations. Set
`--iterations K` to stop after K polls; `--iterations 1` does not sleep. Findings
are deduplicated in memory by kind and source IP for the life of the process, so
increased attempt counts do not emit another line. Rotation handling checks only
file length and inode. Ctrl+C is handled by the operating system; the CLI installs
no custom signal handler.

Try it against the fixture with `cargo run -- watch-log
tests/fixtures/messages_sample.log --iterations 1 --interval-sec 0 --threshold 5
--window-sec 60`.

## Roadmap

Add `ss` and `journalctl` collectors, an Ollama `ai_client`, validated nftables recommendations, and a Waybar notifier.

## CI

GitHub Actions runs on every push to `main`, on pull requests targeting `main`,
and manually (`workflow_dispatch`). Each run executes:

- `cargo fmt -- --check`
- `cargo clippy --locked --all-targets -- -D warnings`
- `cargo test --locked`

Results are available in the **Actions** tab.

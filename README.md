<table>
  <tr>
    <td><img src="assets/mascot.png" alt="mascot" width="96" /></td>
    <td><h1>net-anomaly-sentinel</h1></td>
  </tr>
</table>

```text
███╗  █████╗ ███╗   ██╗ ██████╗ ███╗   ███╗ █████╗ ██╗  ██╗   ▄
████╗██╔══██╗████╗  ██║██╔═══██╗████╗ ████║██╔══██╗██║  ██║  ╱│╲
██╔████╔╝██║██╔██╗ ██║██║   ██║██╔████╔██║███████║███████║   │
██║╚██╔╝ ██║██║╚██╗██║██║   ██║██║╚██╔╝██║██╔══██║██╔══██║  ╎
██║ ╚═╝  ██║██║ ╚████║╚██████╔╝██║ ╚═╝ ██║██║  ██║██║  ██║  ░
╚═╝      ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝     ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝
```

Read-only CLI and TUI that inspects syslog-style logs and flags suspicious activity
with deterministic rules (currently SSH brute force by source IP and time window).
It never executes commands, never uses `sudo`, and never modifies network or
firewall state.

## What it does

- `scan-log`: one-shot scan of the end of a log file. Reads at most `--max-bytes`
  from the tail, parses `sshd` "Failed password" lines, and applies a deterministic
  sliding-window rule per source IP.
- `watch-log`: continuous polling of the file. Emits each new finding as one NDJSON
  object per line, deduplicates in memory by `kind|source_ip`, and handles simple
  rotation (length/inode change).
- TUI (default): interactive view with a findings list, a detail panel and a
  command bar. It is a thin layer on top of `scan_log`; `scan-log` and `watch-log`
  remain available for scripts.

## Safety model

- Read-only: no command execution, no shell, no network, no `sudo`, no firewall
  changes.
- Log contents are untrusted data: they are parsed as text and never evaluated or
  passed to a shell.
- No LLM in the loop yet: a future Ollama client will only produce explanations
  and suggestions; it will never execute commands. Any future nftables suggestion
  remains validated and applied manually by the user.
- Bounded reads: `--max-bytes` limits how much of the file is read on each scan.

## Terminal interface (TUI)

Run `net-anomaly-sentinel` (or `cargo run`) to open the TUI, or pass a path and
options:

```sh
cargo run -- tui tests/fixtures/messages_sample.log --threshold 5 --window-sec 60
```

Keys:

- `↑`/`↓` or `j`/`k`: move selection.
- `e`: scan now.
- `r`: refresh.
- `Tab`: switch to the detail panel on narrow terminals.
- `:` or `/`: enter command mode; `Enter` runs, `Esc` cancels.
- `Esc` or `q`: exit and restore the terminal.

Command bar:

- `scan [path] [--threshold N] [--window-sec S]`
- `clear` — clears the visible list (does not touch the file).
- `help`
- `quit`

The TUI scans synchronously on its refresh interval; the compact one-line header
falls back to plain text when it does not fit. The larger Bloody-style art is in
assets/banner.txt for this README and is not printed by `scan-log` or `watch-log`.

## CLI usage

One-shot scan (human or JSON):

```sh
cargo run -- scan-log /var/log/messages --threshold 5 --window-sec 60 --json
```

Continuous watch (NDJSON, one object per new finding):

```sh
cargo run -- watch-log /var/log/messages --interval-sec 2 --threshold 5 --window-sec 60
```

`watch-log` defaults: `/var/log/messages`, interval 2s, threshold 5, window 60s,
tail 1 MiB, unlimited iterations. Use `--iterations K` to stop after K polls
(`--iterations 1` does not sleep). Findings are deduplicated in memory for the life
of the process; increased attempt counts do not emit another line. Rotation checks
only length and inode. Ctrl+C is handled by the OS; the CLI installs no custom
signal handler.

Try the fixture:

```sh
cargo run -- watch-log tests/fixtures/messages_sample.log --iterations 1 --interval-sec 0 --threshold 5 --window-sec 60
```

## Architecture

- `collectors/log_file.rs`: bounded tail reading and manual `sshd` line parsing.
- `rules/ssh_bruteforce.rs`: deterministic sliding-window rule.
- `model.rs`: domain types (`Finding`, etc.).
- `notifier.rs`: human and JSON output.
- `watch.rs`: polling loop, dedup, rotation detection.
- `tui.rs`: ratatui + crossterm interface and command bar.
- `main.rs`: thin `clap` CLI; `lib.rs` connects scanning, watch and TUI.

## Development

```text
cargo check
cargo fmt -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Scope and roadmap

Current scope: SSH brute force from `/var/log/messages` on Gentoo/OpenRC. `journalctl`
is not used (OpenRC), and network capture (`ss`, `/proc/net`) is out of scope for
now. Roadmap: `ss` and `/proc/net` collectors, optional Ollama client for
explanations, validated nftables suggestions (never auto-applied), and a Waybar
notifier.

## License

MIT. See LICENSE.


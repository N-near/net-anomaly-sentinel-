# net-anomaly-sentinel

A small, read-only CLI that scans the end of a classic syslog file for SSH password failures and groups bursts by source IP.

## Architecture

- `collectors/log_file.rs`: bounded tail reading and manual `sshd` line parsing.
- `rules/ssh_bruteforce.rs`: deterministic sliding-window rule.
- `model.rs` and `notifier.rs`: domain types and human/JSON output.
- `main.rs`: thin `clap` command line; `lib.rs` connects scanning.

## Security and use

Version 1 only reads logs. Log contents are untrusted data and are never evaluated or sent to a shell. The future Ollama client will never execute commands; any future nftables action remains manually reviewed and applied.

```sh
cargo run -- scan-log /var/log/messages --threshold 5 --window-sec 60 --json
```

## Roadmap

Add `ss` and `journalctl` collectors, an Ollama `ai_client`, validated nftables recommendations, and a Waybar notifier.

## CI

GitHub Actions runs on every push to `main`, on pull requests targeting `main`,
and manually (`workflow_dispatch`). Each run executes:

- `cargo fmt -- --check`
- `cargo clippy --locked --all-targets -- -D warnings`
- `cargo test --locked`

Results are available in the **Actions** tab.

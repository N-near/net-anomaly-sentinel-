use std::process::Command;

#[test]
fn scans_fixture_as_json() -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_net-anomaly-sentinel"))
        .args([
            "scan-log",
            "tests/fixtures/messages_sample.log",
            "--threshold",
            "5",
            "--window-sec",
            "60",
            "--json",
        ])
        .output()?;
    assert!(output.status.success());
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(value["findings"].as_array().map(Vec::len), Some(1));
    assert_eq!(value["findings"][0]["kind"], "ssh_bruteforce");
    assert_eq!(value["findings"][0]["attempts"], 5);
    Ok(())
}

#[test]
fn watches_fixture_once_as_ndjson() -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_net-anomaly-sentinel"))
        .args([
            "watch-log",
            "tests/fixtures/messages_sample.log",
            "--iterations",
            "1",
            "--interval-sec",
            "0",
            "--threshold",
            "5",
            "--window-sec",
            "60",
        ])
        .output()?;
    assert!(output.status.success());
    let lines = String::from_utf8(output.stdout)?;
    let values = lines
        .lines()
        .map(serde_json::from_str::<serde_json::Value>)
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(values.len(), 1);
    assert_eq!(values[0]["kind"], "ssh_bruteforce");
    assert_eq!(values[0]["attempts"], 5);
    Ok(())
}

#[test]
fn watch_does_not_repeat_findings_across_iterations() -> Result<(), Box<dyn std::error::Error>> {
    let output = Command::new(env!("CARGO_BIN_EXE_net-anomaly-sentinel"))
        .args([
            "watch-log",
            "tests/fixtures/messages_sample.log",
            "--iterations",
            "2",
            "--interval-sec",
            "0",
            "--threshold",
            "5",
            "--window-sec",
            "60",
        ])
        .output()?;
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout)?.lines().count(), 1);
    Ok(())
}

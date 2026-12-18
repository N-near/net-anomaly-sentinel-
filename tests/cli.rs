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

use crate::model::Finding;

pub fn human(findings: &[Finding]) -> String {
    if findings.is_empty() {
        return "No findings.".to_owned();
    }
    findings
        .iter()
        .map(|finding| {
            format!(
                "{}: {} {} failed attempts in {}s ({} to {}); users: {}",
                finding.kind,
                finding.source_ip,
                finding.attempts,
                finding.window_sec,
                finding.first_seen,
                finding.last_seen,
                finding.users.join(", ")
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn json(findings: &[Finding]) -> Result<String, serde_json::Error> {
    serde_json::to_string(&serde_json::json!({"findings": findings}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outputs_valid_json_object() -> Result<(), Box<dyn std::error::Error>> {
        let output = json(&[])?;
        let parsed: serde_json::Value = serde_json::from_str(&output)?;
        assert_eq!(parsed, serde_json::json!({"findings": []}));
        Ok(())
    }
}

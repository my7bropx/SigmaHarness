//! Parses real rules from the blue-team-kit Sigma packs and proves the
//! matcher agrees with each rule's intent. Paths are resolved relative to
//! this crate, so the tests assume the sibling `blue-team-kit` checkout.

use std::path::PathBuf;

use sigma_harness::{matches, parse_rule_file, LogEvent};

fn rule_path(relative: &str) -> PathBuf {
    // <crate>/../../../blue-team-kit/... = Desktop/Workcpase/blue-team-kit
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../blue-team-kit/bluelab/detections/sigma-starter-pack/rules")
        .join(relative)
}

#[test]
fn office_spawning_shell_rule_parses_and_matches() {
    let rule = parse_rule_file(rule_path("execution/win_office_spawning_shell.yml"))
        .expect("real rule should parse");

    // Word spawning cmd: the classic macro pattern the rule targets.
    let hit = LogEvent::new()
        .with("ParentImage", r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE")
        .with("Image", r"C:\Windows\System32\cmd.exe")
        .with("CommandLine", r#"cmd.exe /c whoami"#)
        .with("User", "victim");
    assert!(matches(&rule, &hit), "winword -> cmd should match");

    // Excel spawning powershell hits *different* candidates in both lists.
    let hit2 = LogEvent::new()
        .with("ParentImage", r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE")
        .with("Image", r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe");
    assert!(matches(&rule, &hit2), "excel -> powershell should match");

    // Explorer spawning cmd: benign parent, must not match.
    let miss = LogEvent::new()
        .with("ParentImage", r"C:\Windows\explorer.exe")
        .with("Image", r"C:\Windows\System32\cmd.exe");
    assert!(!matches(&rule, &miss), "explorer -> cmd should not match");

    // Word spawning a benign child, must not match either.
    let miss2 = LogEvent::new()
        .with("ParentImage", r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE")
        .with("Image", r"C:\Windows\System32\notepad.exe");
    assert!(!matches(&rule, &miss2), "winword -> notepad should not match");
}

/// `win_security_log_cleared.yml` — `selection_security or selection_other`.
/// Session 2a rejected this rule as UnsupportedCondition; now it must work.
#[test]
fn security_log_cleared_rule_ors_two_selections() {
    let rule = parse_rule_file(rule_path("defense_evasion/win_security_log_cleared.yml"))
        .expect("multi-selection rule should now parse");

    // Security log cleared (1102) hits the first selection.
    let security_clear = LogEvent::new()
        .with("Channel", "Security")
        .with("EventID", 1102i64);
    assert!(matches(&rule, &security_clear), "1102 should match");

    // System log cleared (104) hits the second.
    let system_clear = LogEvent::new()
        .with("Channel", "System")
        .with("EventID", 104i64);
    assert!(matches(&rule, &system_clear), "104 should match");

    // A normal logon event hits neither.
    let benign = LogEvent::new()
        .with("Channel", "Security")
        .with("EventID", 4624i64);
    assert!(!matches(&rule, &benign), "4624 should not match");

    // Right EventID, wrong channel: selections AND their fields internally.
    let wrong_channel = LogEvent::new()
        .with("Channel", "Security")
        .with("EventID", 104i64);
    assert!(!matches(&rule, &wrong_channel), "104 on Security should not match");
}

/// `win_lsass_access_credential_dumping.yml` — the classic exclusion:
/// `selection and not filter_known_good`.
#[test]
fn lsass_access_rule_filters_known_good_sources() {
    let rule = parse_rule_file(rule_path(
        "credential_access/win_lsass_access_credential_dumping.yml",
    ))
    .expect("exclusion rule should now parse");

    // Mimikatz-style handle access: suspicious mask, unknown source.
    let dump = LogEvent::new()
        .with("TargetImage", r"C:\Windows\System32\lsass.exe")
        .with("GrantedAccess", "0x1410")
        .with("SourceImage", r"C:\Users\victim\AppData\Local\Temp\mimikatz.exe");
    assert!(matches(&rule, &dump), "true positive should match");

    // Same access, but from Defender: filtered by `not filter_known_good`.
    let defender = LogEvent::new()
        .with("TargetImage", r"C:\Windows\System32\lsass.exe")
        .with("GrantedAccess", "0x1410")
        .with("SourceImage", r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe");
    assert!(!matches(&rule, &defender), "known-good source should be filtered");

    // Access to a non-lsass target never matches the selection at all.
    let other_target = LogEvent::new()
        .with("TargetImage", r"C:\Windows\System32\svchost.exe")
        .with("GrantedAccess", "0x1410")
        .with("SourceImage", r"C:\Users\victim\tool.exe");
    assert!(!matches(&rule, &other_target), "non-lsass target should not match");
}

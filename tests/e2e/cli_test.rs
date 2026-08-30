use assert_cmd::Command;
use predicates::prelude::*;
use tempfile::TempDir;

fn burpi_cmd() -> Command {
    Command::cargo_bin("burpi").unwrap()
}

#[test]
fn test_help_displays_description() {
    burpi_cmd()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("Open-source"));
}

#[test]
fn test_version() {
    burpi_cmd()
        .arg("--version")
        .assert()
        .success()
        .stdout(predicate::str::contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn test_proxy_help() {
    burpi_cmd()
        .args(["proxy", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("listen"));
}

#[test]
fn test_repeater_help() {
    burpi_cmd()
        .args(["repeater", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("method"));
}

#[test]
fn test_intruder_help() {
    burpi_cmd()
        .args(["intruder", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("ataque"));
}

#[test]
fn test_scan_help() {
    burpi_cmd()
        .args(["scan", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("target"));
}

#[test]
fn test_decoder_help() {
    burpi_cmd()
        .args(["decoder", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("mode"));
}

#[test]
fn test_report_help() {
    burpi_cmd()
        .args(["report", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("format"));
}

#[test]
fn test_config_help() {
    burpi_cmd()
        .args(["config", "--help"])
        .assert()
        .success()
        .stdout(predicate::str::contains("init"));
}

#[test]
fn test_decoder_url_decode() {
    burpi_cmd()
        .args(["decoder", "--mode", "url", "--input", "%3Cscript%3E"])
        .assert()
        .success()
        .stdout(predicate::str::contains("<script>"));
}

#[test]
fn test_decoder_base64_decode() {
    burpi_cmd()
        .args(["decoder", "--mode", "base64", "--input", "SGVsbG8="])
        .assert()
        .success()
        .stdout(predicate::str::contains("Hello"));
}

#[test]
fn test_decoder_hex_decode() {
    burpi_cmd()
        .args(["decoder", "--mode", "hex", "--input", "48656c6c6f"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Hello"));
}

#[test]
fn test_decoder_html_decode() {
    burpi_cmd()
        .args(["decoder", "--mode", "html", "--input", "&lt;script&gt;"])
        .assert()
        .success()
        .stdout(predicate::str::contains("<script>"));
}

#[test]
fn test_decoder_utf8_decode() {
    burpi_cmd()
        .args([
            "decoder",
            "--mode",
            "utf8",
            "--input",
            r"\u0041\u0042\u0043",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("ABC"));
}

#[test]
fn test_decoder_encode_flag() {
    burpi_cmd()
        .args([
            "decoder",
            "--mode",
            "url",
            "--encode",
            "--input",
            "hello world",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("hello%20world"));
}

#[test]
fn test_config_init() {
    let temp_dir = TempDir::new().unwrap();
    let config_path = temp_dir.path().join("burpi.toml");

    burpi_cmd()
        .args(["config", "init", "--output"])
        .arg(&config_path)
        .assert()
        .success();

    assert!(config_path.exists());

    let content = std::fs::read_to_string(&config_path).unwrap();
    assert!(content.contains("listen_addr"));
    assert!(content.contains("8080"));
}

#[test]
fn test_config_show() {
    burpi_cmd().args(["config", "show"]).assert().success();
}

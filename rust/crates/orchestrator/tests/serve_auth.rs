use std::net::TcpListener;
use std::process::Command;
use std::{env, fs};

#[test]
fn serve_rejects_missing_or_short_tokens_but_validate_needs_none() {
    let config = env::temp_dir().join(format!("avscan-serve-auth-{}.json", std::process::id()));
    fs::write(&config, "{}").unwrap();

    // Keep the address occupied so a regression cannot leave the test waiting on a live server.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let mut cli = Command::new(env!("CARGO_BIN_EXE_orchestrator"));
    cli.arg("--config")
        .arg(&config)
        .env_remove("AVSCAN_TOKEN")
        .env_remove("AVSCAN_LISTEN");

    let validate = cli.arg("validate").output().unwrap();
    let mut serve = Command::new(env!("CARGO_BIN_EXE_orchestrator"));
    serve
        .arg("--config")
        .arg(&config)
        .args(["serve", "--listen", &address])
        .env_remove("AVSCAN_TOKEN");
    let missing = serve.output().unwrap();
    let short = serve.env("AVSCAN_TOKEN", "too-short").output().unwrap();
    fs::remove_file(config).unwrap();

    assert!(validate.status.success(), "{validate:?}");
    for (output, expected) in [
        (missing, "serve requires AVSCAN_TOKEN or --token"),
        (short, "the API token must be at least 16 characters"),
    ] {
        assert!(!output.status.success());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(expected), "{stderr}");
    }
}

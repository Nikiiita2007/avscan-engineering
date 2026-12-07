use avscan_manifest::{parse_manifest, HOST_API_VERSION};
use avscan_orchestrator::supervisor::{ModuleSpec, ModuleStatus, Orchestrator, RunOptions};
use serde_json::{json, Value};
use std::fs;
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::{sleep, timeout};

const MODULE: &str = "integrity_monitor";
const WAIT: Duration = Duration::from_secs(8);

#[tokio::test]
async fn returns_command_data_and_reconciles_after_a_host_event() {
    let directory =
        std::env::temp_dir().join(format!("avscan-integrity-e2e-{}", std::process::id()));
    let root = directory.join("inputs");
    fs::create_dir_all(&root).unwrap();
    let file = root.join("tracked.txt");
    fs::write(&file, "known good").unwrap();
    let manifest = parse_manifest(
        include_str!("../../../modules/integrity_monitor/module.json"),
        HOST_API_VERSION,
    )
    .unwrap();
    let config = json!({
        "state_dir": directory.join("profile"),
        "command_roots": [root]
    });
    let spec = ModuleSpec {
        manifest,
        binary: PathBuf::from(env!("CARGO_BIN_EXE_integrity-monitor")),
        extra_args: Vec::new(),
        config_override: config.as_object().unwrap().clone(),
    };
    let orch = Orchestrator::start(vec![spec], RunOptions::default());
    let mut events = orch.subscribe();
    timeout(WAIT, async {
        while !orch
            .statuses()
            .iter()
            .any(|(id, status)| id == MODULE && *status == ModuleStatus::Running)
        {
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("module did not start");

    let args = json!({"paths": [root]});
    let run = |command: &str| {
        let reply = orch
            .command(
                MODULE,
                command.to_string(),
                args.as_object().unwrap().clone(),
            )
            .unwrap();
        async {
            let result = timeout(WAIT, reply).await.unwrap().unwrap();
            assert!(result.ok, "module command failed: {:?}", result.error);
            result.data.expect("missing command report")
        }
    };

    let baseline: Value = run("integrity.baseline").await;
    assert_eq!(baseline["state"], "captured");
    assert_eq!(baseline["files"], 1);
    assert_eq!(run("integrity.watch").await["state"], "watching");
    fs::write(&file, "changed").unwrap();
    orch.publish("host.integrity.reconcile", json!({}));
    let finding = timeout(WAIT, async {
        loop {
            let event = events.recv().await.unwrap();
            if event.source == MODULE && event.topic == "integrity_monitor.finding" {
                break event;
            }
        }
    })
    .await
    .expect("no finding after reconciliation");
    assert_eq!(finding.data["changed"], 1);
    orch.shutdown().await;
    fs::remove_dir_all(directory).unwrap();
}

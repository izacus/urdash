//! Optional live-upstream verification test.
//! Skipped unless `URBACKUP_TEST_URL`, `URBACKUP_TEST_USER`, and `URBACKUP_TEST_PASS`
//! are set in the environment (never hardcode credentials in source).

use urdash::api::{create_client_with_options, ClientOptions, ServerApiVersion, SettingsScope};

#[tokio::test]
async fn live_upstream_read_only_smoke_test() {
    let Ok(url) = std::env::var("URBACKUP_TEST_URL") else {
        return;
    };
    let Ok(user) = std::env::var("URBACKUP_TEST_USER") else {
        return;
    };
    let Ok(pass) = std::env::var("URBACKUP_TEST_PASS") else {
        return;
    };

    let client = create_client_with_options(url, ServerApiVersion::V2_5, ClientOptions::default());

    let session = client
        .login(&user, &pass)
        .await
        .expect("live UrBackup login failed");
    assert!(!session.ses.is_empty());

    let status = client
        .status(&session.ses)
        .await
        .expect("live a=status failed");
    assert!(!status.clients.is_empty(), "expected at least one client");

    let _health = client
        .status_check(&session.ses)
        .await
        .expect("live a=status_check failed");

    let (_active, activities) = client
        .progress(&session.ses)
        .await
        .expect("live a=progress failed");
    assert!(!activities.is_empty(), "expected recent activities");

    let usage = client
        .usage(&session.ses)
        .await
        .expect("live a=usage failed");
    assert!(!usage.is_empty(), "expected usage rows");
    assert!(usage.iter().any(|u| u.total_bytes > 0), "expected parsed non-zero byte counts");

    let graph = client
        .usage_graph(&session.ses, "day", None)
        .await
        .expect("live a=usagegraph failed");
    assert!(!graph.is_empty(), "expected storage graph points");

    let logs = client
        .logs(&session.ses, None)
        .await
        .expect("live a=logs failed");
    assert!(
        logs.iter().any(|l| l.action.to_lowercase().contains("incremental")),
        "expected incremental backup logs when ll=0 is requested"
    );
    if let Some(first_log) = logs.first() {
        let lines = client
            .log_detail(&session.ses, first_log.id)
            .await
            .expect("live a=logs&logid failed");
        assert!(!lines.is_empty(), "expected parsed log detail lines");
    }

    let first_client_id = status.clients[0].id;
    let backups = client
        .client_backups(&session.ses, first_client_id)
        .await
        .expect("live a=backups failed");
    if let Some(first_bkp) = backups.first() {
        let files = client
            .browse_backup(&session.ses, first_client_id, first_bkp.id, "")
            .await
            .expect("live a=backups&sa=files failed");
        assert!(!files.is_empty(), "expected root backup entries");
    }

    let settings = client
        .get_settings(&session.ses, &SettingsScope::Server)
        .await
        .expect("live a=settings failed");
    assert!(!settings.is_empty(), "expected server settings map");
}

mod common;

use common::fake_urbackup::FakeUrBackup;
use std::collections::HashMap;
use urdash::api::v2_5::UrBackupV25Client;
use urdash::api::{ApiError, RestoreTarget, SettingsScope, UrBackupApi};

#[tokio::test]
async fn full_v25_http_roundtrip_login_status_settings_save_and_expiry() {
    let fake = FakeUrBackup::spawn("hunter2").await;
    let client = UrBackupV25Client::new(&fake.base_url);

    // Wrong password fails cleanly
    let bad = client.login("admin", "wrong").await;
    assert!(matches!(bad, Err(ApiError::AuthFailed(_))));

    // Correct password succeeds via salt -> raw MD5 -> PBKDF2-SHA256 -> login
    let session = client.login("admin", "hunter2").await.unwrap();
    assert_eq!(session.ses, "live_ses_ok");

    // Expired/invalid ses returns ApiError::SessionExpired
    let expired = client.status("bad_ses").await;
    assert_eq!(expired.unwrap_err(), ApiError::SessionExpired);

    // Valid ses fetches status
    let snap = client.status(&session.ses).await.unwrap();
    assert_eq!(snap.clients.len(), 2);
    assert_eq!(snap.clients[0].name, "LiveLaptop");

    // Save settings serializes multiline exclude_files into UrBackup semicolon format
    let mut updates = HashMap::new();
    updates.insert("exclude_files".into(), "*/node_modules/*\n*.tmp".into());
    updates.insert("max_sim_backups".into(), "4".into());
    client
        .save_settings(&session.ses, &SettingsScope::Client(1), &updates)
        .await
        .unwrap();

    let recorded = fake.calls.lock().unwrap();
    let last = recorded.last().unwrap();
    assert_eq!(last.0, "settings");
    assert_eq!(last.1.get("sa").map(|s| s.as_str()), Some("clientsettings_save"));
    assert_eq!(last.1.get("t_clientid").map(|s| s.as_str()), Some("1"));
    assert_eq!(
        last.1.get("exclude_files").map(|s| s.as_str()),
        Some("*/node_modules/*;*.tmp")
    );
    assert_eq!(last.1.get("max_sim_backups").map(|s| s.as_str()), Some("4"));
}

#[tokio::test]
async fn restore_api_supports_top_folder_subfolder_single_file_and_zip_urls() {
    let fake = FakeUrBackup::spawn("hunter2").await;
    let client = UrBackupV25Client::new(&fake.base_url);

    // 1. Top-level folder restore & ZIP URL
    let top_dir = RestoreTarget {
        client_id: 3,
        backup_id: 50,
        path: "pi-home_boot".into(),
        is_dir: true,
    };
    let top_zip = client.build_download_url("live_ses_ok", &top_dir, true);
    assert!(top_zip.contains("a=download&clientid=3&backupid=50&path=pi-home_boot&zip=1&ses=live_ses_ok"));
    client.start_restore("live_ses_ok", &top_dir).await.unwrap();

    // 2. Sub-level folder restore & ZIP URL
    let sub_dir = RestoreTarget {
        client_id: 3,
        backup_id: 50,
        path: "pi-home_boot/func".into(),
        is_dir: true,
    };
    let sub_zip = client.build_download_url("live_ses_ok", &sub_dir, true);
    assert!(sub_zip.contains("path=pi-home_boot/func&zip=1"));
    client.start_restore("live_ses_ok", &sub_dir).await.unwrap();

    // 3. Individual file restore & direct download URL (plus spaces/special chars)
    let file = RestoreTarget {
        client_id: 1,
        backup_id: 41,
        path: "Users/My Docs/report & notes.md".into(),
        is_dir: false,
    };
    let file_url = client.build_download_url("live_ses_ok", &file, false);
    assert!(file_url.contains("path=Users/My%20Docs/report%20%26%20notes.md&ses=live_ses_ok"));
    assert!(!file_url.contains("zip=1"));
    client.start_restore("live_ses_ok", &file).await.unwrap();

    // 4. Expired session returns SessionExpired
    let exp = client.start_restore("expired_ses", &file).await;
    assert_eq!(exp.unwrap_err(), ApiError::SessionExpired);

    // Verify exact upstream RPC payloads recorded
    let recorded = fake.calls.lock().unwrap();
    assert_eq!(recorded[0].0, "start_restore");
    assert_eq!(recorded[0].1.get("path").map(|s| s.as_str()), Some("pi-home_boot"));
    assert_eq!(recorded[0].1.get("restore_file").map(|s| s.as_str()), Some("false"));
    assert_eq!(recorded[1].0, "start_restore");
    assert_eq!(recorded[1].1.get("path").map(|s| s.as_str()), Some("pi-home_boot/func"));
    assert_eq!(recorded[1].1.get("restore_file").map(|s| s.as_str()), Some("false"));
    assert_eq!(recorded[2].0, "start_restore");
    assert_eq!(
        recorded[2].1.get("path").map(|s| s.as_str()),
        Some("Users/My Docs/report & notes.md")
    );
    assert_eq!(recorded[2].1.get("restore_file").map(|s| s.as_str()), Some("true"));
}

#[tokio::test]
async fn logs_requests_all_levels_and_formats_european_timestamps() {
    let fake = FakeUrBackup::spawn("hunter2").await;
    let client = UrBackupV25Client::new(&fake.base_url);

    let logs = client.logs("live_ses_ok", None).await.unwrap();
    assert_eq!(logs.len(), 1);
    assert_eq!(logs[0].action, "Incremental file backup");
    // European DD.MM.YYYY HH:MM server-side fallback format
    assert!(
        logs[0].backup_time.contains('.') && logs[0].backup_time.contains(':'),
        "expected European DD.MM.YYYY HH:MM format, got {}",
        logs[0].backup_time
    );

    let recorded = fake.calls.lock().unwrap();
    let call = recorded.iter().find(|(a, _)| a == "logs").unwrap();
    assert_eq!(call.1.get("ll").map(|s| s.as_str()), Some("0"));
}

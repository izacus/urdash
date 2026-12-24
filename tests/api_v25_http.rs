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
    assert!(top_zip.contains("a=backups&sa=zipdl&clientid=3&backupid=50&path=pi-home_boot&ses=live_ses_ok"));
    let (zip_ct, zip_bytes) = client.download_file("live_ses_ok", &top_dir, true).await.unwrap();
    assert_eq!(zip_ct, "application/zip");
    assert!(zip_bytes.starts_with(b"PK\x03\x04"));
    client.start_restore("live_ses_ok", &top_dir).await.unwrap();

    // 2. Sub-level folder restore & ZIP URL
    let sub_dir = RestoreTarget {
        client_id: 3,
        backup_id: 50,
        path: "pi-home_boot/func".into(),
        is_dir: true,
    };
    let sub_zip = client.build_download_url("live_ses_ok", &sub_dir, true);
    assert!(sub_zip.contains("sa=zipdl&clientid=3&backupid=50&path=pi-home_boot/func&ses=live_ses_ok"));
    client.start_restore("live_ses_ok", &sub_dir).await.unwrap();

    // 3. Individual file restore & direct download URL (plus spaces/special chars)
    let file = RestoreTarget {
        client_id: 1,
        backup_id: 41,
        path: "Users/My Docs/report & notes.md".into(),
        is_dir: false,
    };
    let file_url = client.build_download_url("live_ses_ok", &file, false);
    assert!(file_url.contains("a=backups&sa=filesdl&clientid=1&backupid=41&path=Users/My%20Docs/report%20%26%20notes.md&ses=live_ses_ok"));
    let (file_ct, file_bytes) = client.download_file("live_ses_ok", &file, false).await.unwrap();
    assert_eq!(file_ct, "application/octet-stream");
    assert_eq!(file_bytes, b"LIVE_FILE_PAYLOAD");
    client.start_restore("live_ses_ok", &file).await.unwrap();

    // 4. Expired session returns SessionExpired
    let exp = client.start_restore("expired_ses", &file).await;
    assert_eq!(exp.unwrap_err(), ApiError::SessionExpired);

    // Verify exact upstream RPC payloads recorded (UrBackup 2.5.x uses a=backups&sa=clientdl)
    let recorded = fake.calls.lock().unwrap();
    assert_eq!(recorded[0].0, "backups");
    assert_eq!(recorded[0].1.get("sa").map(|s| s.as_str()), Some("clientdl"));
    assert_eq!(recorded[0].1.get("path").map(|s| s.as_str()), Some("pi-home_boot"));
    assert_eq!(recorded[1].0, "backups");
    assert_eq!(recorded[1].1.get("sa").map(|s| s.as_str()), Some("clientdl"));
    assert_eq!(recorded[1].1.get("path").map(|s| s.as_str()), Some("pi-home_boot/func"));
    assert_eq!(recorded[2].0, "backups");
    assert_eq!(recorded[2].1.get("sa").map(|s| s.as_str()), Some("clientdl"));
    assert_eq!(
        recorded[2].1.get("path").map(|s| s.as_str()),
        Some("Users/My Docs/report & notes.md")
    );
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

#[tokio::test]
async fn adversarial_rpc_edge_cases_injection_download_errors_login_and_dos() {
    use axum::{
        extract::Query,
        http::{header, StatusCode},
        response::IntoResponse,
        routing::post,
        Form, Json, Router,
    };
    use serde_json::json;
    use urdash::api::v2_5::dto::{parse_rpc_response, StatusResponse};
    use urdash::api::AuthSession;

    // 1. AuthSession Debug must redact ses token
    let dbg_str = format!(
        "{:?}",
        AuthSession {
            ses: "SUPER_SECRET_SES".into(),
            username: "admin".into(),
        }
    );
    assert!(!dbg_str.contains("SUPER_SECRET_SES"));

    // 2. parse_rpc_response handles error: 0, error: true, stringified "1" / "2"
    assert!(parse_rpc_response::<StatusResponse>(r#"{"error":0,"status":[]}"#).is_ok());
    assert!(matches!(
        parse_rpc_response::<StatusResponse>(r#"{"error":true}"#),
        Err(ApiError::ServerError(_))
    ));
    assert_eq!(
        parse_rpc_response::<StatusResponse>(r#"{"error":"1"}"#).unwrap_err(),
        ApiError::SessionExpired
    );
    assert!(matches!(
        parse_rpc_response::<StatusResponse>(r#"{"error":"2"}"#),
        Err(ApiError::AuthFailed(_))
    ));

    // 3. save_settings must NOT let updates overwrite reserved control params (sa, t_clientid, ses)
    let fake = FakeUrBackup::spawn("hunter2").await;
    let client = UrBackupV25Client::new(&fake.base_url);
    let mut hostile_updates = HashMap::new();
    hostile_updates.insert("sa".into(), "groupremove".into());
    hostile_updates.insert("t_clientid".into(), "999".into());
    hostile_updates.insert("ses".into(), "hijacked".into());
    hostile_updates.insert("max_sim_backups".into(), "3".into());
    client
        .save_settings("live_ses_ok", &SettingsScope::Client(1), &hostile_updates)
        .await
        .unwrap();
    {
        let calls = fake.calls.lock().unwrap();
        let (_, body) = calls.iter().find(|(a, _)| a == "settings").unwrap();
        assert_eq!(body.get("sa").map(|s| s.as_str()), Some("clientsettings_save"));
        assert_eq!(body.get("t_clientid").map(|s| s.as_str()), Some("1"));
        assert_eq!(body.get("ses").map(|s| s.as_str()), Some("live_ses_ok"));
        assert_eq!(body.get("max_sim_backups").map(|s| s.as_str()), Some("3"));
    }

    // 4. Special adversarial upstream server for:
    //    - download returning HTTP 200 JSON {"error":1}
    //    - login returning {"success":1,"ses":""} (must fall back to salt.ses)
    //    - salt returning huge pbkdf2_rounds (CPU DoS protection)
    //    - POST redirect (must NOT follow redirects)
    let adv_app = Router::new()
        .route(
            "/x",
            post(|Query(q): Query<HashMap<String, String>>, Form(body): Form<HashMap<String, String>>| async move {
                let action = q.get("a").map(|s| s.as_str()).unwrap_or("");
                let user = body.get("username").map(|s| s.as_str()).unwrap_or("");
                match (action, user) {
                    ("salt", "dos_user") => Json(json!({
                        "ses": "dos_ses", "salt": "s", "rnd": "r", "pbkdf2_rounds": 4_000_000_000u32
                    })).into_response(),
                    ("salt", "redir_user") => (
                        StatusCode::FOUND,
                        [(header::LOCATION, "http://127.0.0.1:9/steal")],
                        "",
                    ).into_response(),
                    ("salt", "empty_ses_user") => Json(json!({
                        "ses": "salt_ses_keep_me", "salt": "s", "rnd": "r", "pbkdf2_rounds": 0
                    })).into_response(),
                    ("login", "empty_ses_user") => Json(json!({
                        "success": true, "ses": ""
                    })).into_response(),
                    ("backups", _) if body.get("sa").map(|s| s.as_str()) == Some("clientdl") => {
                        Json(json!({ "err": "client_not_online" })).into_response()
                    }
                    _ => Json(json!({"ok": true})).into_response(),
                }
            })
            .get(|Query(q): Query<HashMap<String, String>>| async move {
                if q.get("path").map(|s| s.as_str()) == Some("denied") {
                    (
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"err":"access_denied","errcode":"path_dl_access_denied"}"#,
                    )
                } else {
                    (
                        [(header::CONTENT_TYPE, "application/json")],
                        r#"{"error":1}"#,
                    )
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, adv_app).await;
    });
    let adv_client = UrBackupV25Client::new(format!("http://{addr}"));

    // 4a. download_file detects HTTP 200 JSON {"error":1} as SessionExpired
    let dl_err = adv_client
        .download_file(
            "expired_tok",
            &RestoreTarget {
                client_id: 1,
                backup_id: 41,
                path: "docs".into(),
                is_dir: true,
            },
            true,
        )
        .await
        .unwrap_err();
    assert_eq!(dl_err, ApiError::SessionExpired);

    // 4a-2. download_file detects HTTP 200 JSON {"err":"access_denied"} as ServerError
    let denied_err = adv_client
        .download_file(
            "ok_tok",
            &RestoreTarget {
                client_id: 1,
                backup_id: 41,
                path: "denied".into(),
                is_dir: true,
            },
            true,
        )
        .await
        .unwrap_err();
    assert!(matches!(denied_err, ApiError::ServerError(ref m) if m.contains("access_denied")));

    // 4a-3. start_restore detects {"err":"client_not_online"} as ServerError
    let offline_restore = adv_client
        .start_restore(
            "ok_tok",
            &RestoreTarget {
                client_id: 1,
                backup_id: 41,
                path: "docs".into(),
                is_dir: true,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(offline_restore, ApiError::ServerError(ref m) if m.contains("offline")));

    // 4b. login with {"success":true,"ses":""} keeps salt.ses instead of storing ""
    let auth = adv_client.login("empty_ses_user", "pw").await.unwrap();
    assert_eq!(auth.ses, "salt_ses_keep_me");

    // 4c. Excessive pbkdf2_rounds rejected immediately (no CPU DoS)
    let dos_err = adv_client.login("dos_user", "pw").await.unwrap_err();
    assert!(matches!(dos_err, ApiError::ServerError(_)));

    // 4d. Redirect on POST /x?a=salt is NOT followed
    let redir_err = adv_client.login("redir_user", "pw").await.unwrap_err();
    assert!(matches!(redir_err, ApiError::Http(_)));

    // 4e. Transport error on download_file does NOT leak ses token in error string
    let closed_client = UrBackupV25Client::new("http://127.0.0.1:1");
    let net_err = closed_client
        .download_file(
            "DO_NOT_LEAK_THIS_SES",
            &RestoreTarget {
                client_id: 1,
                backup_id: 41,
                path: "a".into(),
                is_dir: false,
            },
            false,
        )
        .await
        .unwrap_err();
    assert!(!net_err.to_string().contains("DO_NOT_LEAK_THIS_SES"));

    // 5. extract_server_version_from_html & cached server_version()
    use urdash::api::v2_5::client::extract_server_version_from_html;
    assert_eq!(
        extract_server_version_from_html(r#"<div style="display:none" id="server_version_full">2.5.39</div>"#).as_deref(),
        Some("2.5.39")
    );
    assert_eq!(
        extract_server_version_from_html(r#"<div id="server_version_full">UrBackup Server 2.5.39</div>"#).as_deref(),
        Some("2.5.39")
    );
    assert_eq!(
        extract_server_version_from_html(r#"<div id="server_version_full">$version_full$</div>"#),
        None
    );
    assert_eq!(client.server_version().await.as_deref(), Some("2.5.39"));
}

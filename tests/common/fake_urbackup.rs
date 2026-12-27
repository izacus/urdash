//! Reusable fake UrBackup 2.5.x HTTP server for integration tests.
//! Speaks real `application/x-www-form-urlencoded` POST bodies and JSON responses.
#![allow(dead_code)]

use axum::{
    extract::Query,
    http::{header, StatusCode},
    response::IntoResponse,
    routing::post,
    Form, Json, Router,
};
use serde::Deserialize;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use urdash::api::v2_5::auth::compute_login_hash;

pub type RecordedCall = (String, HashMap<String, String>);

pub struct FakeUrBackup {
    pub base_url: String,
    pub calls: Arc<Mutex<Vec<RecordedCall>>>,
    pub expire_sessions: Arc<AtomicBool>,
    pub indexing_progress: Arc<AtomicBool>,
    pub health_error: Arc<AtomicBool>,
}

#[derive(Deserialize)]
struct ActionQuery {
    a: String,
}

impl FakeUrBackup {
    pub async fn spawn(valid_password: &str) -> Self {
        let calls: Arc<Mutex<Vec<RecordedCall>>> = Arc::new(Mutex::new(Vec::new()));
        let expire_sessions = Arc::new(AtomicBool::new(false));
        let indexing_progress = Arc::new(AtomicBool::new(false));
        let health_error = Arc::new(AtomicBool::new(false));
        let server_excludes: Arc<Mutex<String>> =
            Arc::new(Mutex::new("*:\\pagefile.sys;*.tmp".to_string()));
        let client_excludes: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
        let fake_groups: Arc<Mutex<Vec<(i64, String)>>> = Arc::new(Mutex::new(vec![
            (1, "Windows".to_string()),
            (2, "Linux".to_string()),
        ]));

        let calls_ref = calls.clone();
        let expire_ref = expire_sessions.clone();
        let indexing_ref = indexing_progress.clone();
        let health_ref = health_error.clone();
        let server_excludes_ref = server_excludes.clone();
        let client_excludes_ref = client_excludes.clone();
        let fake_groups_ref = fake_groups.clone();
        let expected_pw = compute_login_hash(valid_password, "livesalt", "livernd", Some(100));

        let app = Router::new()
            .route(
                "/",
                axum::routing::get(|| async {
                    "<html><body><div style=\"display:none\" id=\"server_version_full\">2.5.39</div></body></html>"
                }),
            )
            .route(
                "/x",
            post(move |Query(q): Query<ActionQuery>, Form(body): Form<HashMap<String, String>>| {
                let calls = calls_ref.clone();
                let expire = expire_ref.clone();
                let indexing = indexing_ref.clone();
                let health = health_ref.clone();
                let expected = expected_pw.clone();
                async move {
                    calls.lock().unwrap().push((q.a.clone(), body.clone()));
                    if q.a == "salt" {
                        return Json(json!({
                            "ses": "live_ses_init",
                            "salt": "livesalt",
                            "rnd": "livernd",
                            "pbkdf2_rounds": 100
                        }));
                    }
                    if q.a == "login" {
                        let ok = body.get("password").map(|s| s.as_str()) == Some(expected.as_str());
                        return Json(json!({ "success": ok, "ses": "live_ses_ok" }));
                    }
                    if expire.load(Ordering::SeqCst)
                        || body.get("ses").map(|s| s.as_str()) != Some("live_ses_ok")
                    {
                        return Json(json!({ "error": 1 }));
                    }
                    match q.a.as_str() {
                        "status" => Json(json!({
                            "status": [
                                {
                                    "id": 1, "name": "LiveLaptop", "groupname": "Windows",
                                    "ip": "100.64.0.14", "online": 1, "lastseen": 1766503140,
                                    "lastbackup": 1766320200, "file_ok": 1, "image_disabled": 1,
                                    "os_simple": "Windows", "os_version_string": "Win 11",
                                    "client_version_string": "2.5.32"
                                },
                                {
                                    "id": 99, "name": "LiveWebSrv", "groupname": "Linux",
                                    "ip": "100.64.0.99", "online": 1, "lastseen": 1766503140,
                                    "lastbackup": 1766320200, "file_ok": 1, "image_disabled": 0,
                                    "os_simple": "Linux", "os_version_string": "Debian 12",
                                    "client_version_string": "2.5.32"
                                }
                            ],
                            "admin": 1, "allow_add_client": 1, "remove_client": 1,
                            "server_identity": "#LIVEID", "server_pubkey": "LIVEPUBKEY"
                        })),
                        "progress" => {
                            let pc = if indexing.load(Ordering::SeqCst) { -1 } else { 42 };
                            Json(json!({
                                "progress": [{
                                    "id": 88, "clientid": 1, "name": "LiveLaptop", "action": 1,
                                    "pcdone": pc, "done_bytes": 500000000, "total_bytes": 1200000000,
                                    "speed_bpms": 25000.0, "queue": 17,
                                    "eta_ms": 180000, "details": "Users"
                                }],
                                "lastacts": []
                            }))
                        }
                        "usage" => Json(json!({
                            "usage": [
                                {"name": "LiveLaptop", "files": 8.58134e+10, "images": 0, "used": 8.58134e+10},
                                {"name": "LiveWebSrv", "files": 1.2e+10, "images": 0, "used": 1.2e+10}
                            ]
                        })),
                        "status_check" => {
                            if health.load(Ordering::SeqCst) {
                                Json(json!({
                                    "dir_error": true,
                                    "max_path_str": "",
                                    "system_err": "Backup volume nearly full"
                                }))
                            } else {
                                Json(json!({
                                    "dir_error": false,
                                    "max_path_str": "",
                                    "system_err": ""
                                }))
                            }
                        }
                        "add_client" => {
                            let cname = body.get("clientname").cloned().unwrap_or_default();
                            Json(json!({
                                "new_clientid": 12,
                                "new_clientname": cname,
                                "new_authkey": "TEST_AUTHKEY_123",
                                "added_new_client": true,
                                "already_exists": false
                            }))
                        }
                        "usagegraph" => {
                            match body.get("clientid").map(|s| s.as_str()) {
                                Some("1") => Json(json!({
                                    "data": [
                                        {"xlabel": "Dec 21", "data": 70.0},
                                        {"xlabel": "Dec 22", "data": 75.5},
                                        {"xlabel": "Dec 23", "data": 79.9}
                                    ]
                                })),
                                Some("99") => Json(json!({ "data": [] })),
                                _ => Json(json!({
                                    "data": [{"xlabel": "Dec 22", "data": 78.0}, {"xlabel": "Dec 23", "data": 79.9}]
                                })),
                            }
                        }
                        "logs" => {
                            if body.contains_key("logid") {
                                Json(json!({
                                    "log": {"clientname": "LiveLaptop", "data": "0-1000-Start\n2-1001-Live disk error\n"}
                                }))
                            } else {
                                Json(json!({
                                    "logs": [{"id": 501, "name": "LiveLaptop", "time": 1766493360, "errors": 1, "warnings": 0, "image": 0, "incremental": 1}]
                                }))
                            }
                        }
                        "backups" => {
                            if body.get("sa").map(|s| s.as_str()) == Some("files") {
                                Json(json!({
                                    "files": [{"name": "live_docs", "dir": true, "size": 0, "mod": 1766400000}]
                                }))
                            } else {
                                Json(json!({
                                    "backups": [{"id": 41, "backuptime": 1766320200, "incremental": 1, "archived": 0, "disable_delete": 0, "size_bytes": 571020000}],
                                    "backup_images": [
                                        {"id": 901, "backuptime": 1766320200, "letter": "C:", "incremental": 0, "archived": 1, "disable_delete": 1, "size_bytes": 21474836480_i64}
                                    ]
                                }))
                            }
                        }
                        "settings" => {
                            let sa = body.get("sa").map(|s| s.as_str()).unwrap_or("");
                            if sa == "groupadd" {
                                if let Some(name) = body.get("name").filter(|s| !s.trim().is_empty()) {
                                    let mut grps = fake_groups_ref.lock().unwrap();
                                    let next_id = grps.iter().map(|(id, _)| *id).max().unwrap_or(0) + 1;
                                    grps.push((next_id, name.clone()));
                                }
                                Json(json!({ "add_ok": true }))
                            } else if sa == "groupremove" {
                                if let Some(gid) = body.get("id").and_then(|s| s.parse::<i64>().ok()) {
                                    fake_groups_ref.lock().unwrap().retain(|(id, _)| *id != gid);
                                }
                                Json(json!({ "delete_ok": true }))
                            } else if sa == "navitems" {
                                let mut groups_json = vec![json!({ "id": 0, "name": "" })];
                                for (id, name) in fake_groups_ref.lock().unwrap().iter() {
                                    groups_json.push(json!({ "id": id, "name": name }));
                                }
                                Json(json!({
                                    "navitems": {
                                        "groups": groups_json,
                                        "clients": [
                                            { "id": 1, "override": false },
                                            { "id": 99, "override": true }
                                        ]
                                    }
                                }))
                            } else if sa == "general_save" {
                                if let Some(ex) = body.get("exclude_files") {
                                    *server_excludes_ref.lock().unwrap() = ex.clone();
                                }
                                Json(json!({ "saved_ok": true }))
                            } else if sa == "clientsettings_save" {
                                let t_cid = body
                                    .get("t_clientid")
                                    .and_then(|s| s.parse::<i64>().ok())
                                    .unwrap_or(0);
                                if t_cid > 0 {
                                    if let Some(ex) = body.get("exclude_files") {
                                        *client_excludes_ref.lock().unwrap() = Some(ex.clone());
                                    }
                                }
                                Json(json!({ "saved_ok": true }))
                            } else if sa == "clientsettings" {
                                let t_cid = body
                                    .get("t_clientid")
                                    .and_then(|s| s.parse::<i64>().ok())
                                    .unwrap_or(0);
                                let srv_ex = server_excludes_ref.lock().unwrap().clone();
                                if t_cid < 0 {
                                    // Group scope (negative t_clientid); UrBackup use: 1=c_use_group (inherited), 2=c_use_value (override), 3=merged
                                    Json(json!({
                                        "settings": {
                                            "exclude_files": {
                                                "value": "/group-only/*",
                                                "value_group": srv_ex,
                                                "use": 3
                                            },
                                            "max_file_incr": { "value": "21", "value_group": "30", "use": 2 }
                                        }
                                    }))
                                } else {
                                    let cli_ex = client_excludes_ref.lock().unwrap().clone();
                                    let ex_obj = match cli_ex {
                                        Some(val) => json!({
                                            "value": val,
                                            "value_group": srv_ex,
                                            "use": 2
                                        }),
                                        None => json!({
                                            "value": "",
                                            "value_group": srv_ex,
                                            "use": 1
                                        }),
                                    };
                                    Json(json!({
                                        "settings": {
                                            "exclude_files": ex_obj,
                                            "update_freq_incr": { "value": "5", "value_group": "5", "use": 1 }
                                        }
                                    }))
                                }
                            } else {
                                let srv_ex = server_excludes_ref.lock().unwrap().clone();
                                Json(json!({
                                    "settings": {
                                        "backupfolder": "/live-backups",
                                        "max_sim_backups": "4",
                                        "global_soft_fs_quota": "800G",
                                        "no_images": "1",
                                        "image_file_format": "cowraw",
                                        "exclude_files": { "value": srv_ex }
                                    }
                                }))
                            }
                        }
                        _ => Json(json!({ "ok": true })),
                    }
                }
            })
            .get(|Query(q): Query<HashMap<String, String>>| async move {
                let action = q.get("a").map(|s| s.as_str()).unwrap_or("");
                if action == "download_client" {
                    if q.get("authkey").map(|s| s.as_str()) != Some("TEST_AUTHKEY_123") {
                        return (StatusCode::FORBIDDEN, "bad authkey").into_response();
                    }
                    return (
                        [(header::CONTENT_TYPE, "application/x-sh")],
                        b"#!/bin/sh\necho LIVE_INSTALLER_PAYLOAD\n".to_vec(),
                    )
                        .into_response();
                }
                let sa = q.get("sa").map(|s| s.as_str()).unwrap_or("");
                if action != "backups" || (sa != "zipdl" && sa != "filesdl") {
                    return (StatusCode::NOT_FOUND, "not found").into_response();
                }
                if q.get("ses").map(|s| s.as_str()) != Some("live_ses_ok") {
                    return (StatusCode::UNAUTHORIZED, "unauthorized").into_response();
                }
                if sa == "zipdl" {
                    (
                        [(header::CONTENT_TYPE, "application/zip")],
                        b"PK\x03\x04LIVE_ZIP_PAYLOAD".to_vec(),
                    )
                        .into_response()
                } else {
                    (
                        [(header::CONTENT_TYPE, "application/octet-stream")],
                        b"LIVE_FILE_PAYLOAD".to_vec(),
                    )
                        .into_response()
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            base_url: format!("http://{addr}"),
            calls,
            expire_sessions,
            indexing_progress,
            health_error,
        }
    }
}

//! Comprehensive Settings Safety & Inheritance Test Suite.
//!
//! Uses a faithful in-memory simulator of UrBackup 2.5.x's `settings_db.settings` table
//! (mirroring `urbackupserver/serverinterface/settings.cpp` and `server_settings.h`) to
//! guarantee that NO settings corruption, misrouted group write/delete, bitmask inversion,
//! mock-value leak, or unlisted-setting clobbering can ever regress.

use axum::{
    body::Body,
    extract::Query,
    http::{header, Method, Request, StatusCode},
    response::IntoResponse,
    routing::post,
    Form, Json, Router,
};
use http_body_util::BodyExt;
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, Mutex,
};
use tower::ServiceExt;
use urdash::api::v2_5::auth::compute_login_hash;
use urdash::api::{create_client, ApiError, ServerApiVersion, SettingsScope};
use urdash::web::{build_app, AppState};

// Exact UrBackup 2.5.x constants from `urbackupserver/server_settings.h`:
const C_USE_GROUP: i32 = 1; // Inherited from parent (Server for Group, Group/Server for Client)
const C_USE_VALUE: i32 = 2; // Overridden on this scope
const C_USE_VALUE_CLIENT: i32 = 4; // Configured on client

const GLOBAL_SERVER_KEYS: &[&str] = &[
    "backupfolder",
    "global_soft_fs_quota",
    "max_sim_backups",
    "cleanup_window",
    "no_images",
    "no_file_backups",
    "use_incremental_symlinks",
    "show_server_updates",
    "server_url",
    "autoupdate_clients",
];

const CLIENT_POLICY_KEYS: &[&str] = &[
    "exclude_files",
    "include_files",
    "default_dirs",
    "update_freq_incr",
    "max_file_incr",
    "image_file_format",
];

#[derive(Debug, Clone)]
struct DbRow {
    value: String,
    value_client: String,
    use_code: i32,
}

#[derive(Debug, Default)]
struct SettingsDbState {
    /// Mirrors `settings_db.settings`: key = (clientid, setting_key)
    /// clientid == 0 -> Server Defaults
    /// clientid < 0  -> Group (-groupid)
    /// clientid > 0  -> Client (clientid)
    rows: HashMap<(i64, String), DbRow>,
    /// Mirrors `settings_db.automatic_archival` count per clientid
    archival_rules: HashMap<i64, Vec<String>>,
    /// Mirrors `settings_db.si_client_groups`: (id, name)
    groups: Vec<(i64, String)>,
    /// Client -> groupid mapping
    client_groups: HashMap<i64, i64>,
    /// Recorded raw RPC calls for invariant assertions
    calls: Vec<(String, HashMap<String, String>)>,
}

impl SettingsDbState {
    fn seeded() -> Self {
        let mut s = Self::default();
        s.groups = vec![(1, "Windows".into()), (2, "LinuxServers".into())];
        s.client_groups.insert(10, 1); // WinClient -> Windows (id=1)
        s.client_groups.insert(42, 2); // LinuxBox -> LinuxServers (id=2)

        // Server Defaults (clientid = 0) — including UNLISTED settings UrDash never shows!
        for (k, v) in [
            ("backupfolder", "/volume1/urbackup"),
            ("global_soft_fs_quota", "90%"),
            ("max_sim_backups", "4"),
            ("cleanup_window", "1-7/3-5"),
            ("no_images", "1"), // UrBackup numeric bool string!
            ("no_file_backups", "0"),
            ("use_incremental_symlinks", "false"), // UNLISTED server setting
            ("show_server_updates", "false"),      // UNLISTED server setting
            ("server_url", "https://backup.example.com"), // UNLISTED server setting
            ("autoupdate_clients", "false"),       // UNLISTED server setting
            ("image_file_format", "vhdz"),
            ("exclude_files", "/var/log/*;*.bak"),
            ("include_files", ""),
            ("default_dirs", "/etc;/home"),
            ("update_freq_incr", "18000"), // 5 hours in seconds
            ("max_file_incr", "50"),
        ] {
            s.rows.insert(
                (0, k.into()),
                DbRow {
                    value: v.into(),
                    value_client: String::new(),
                    use_code: C_USE_VALUE,
                },
            );
        }
        s.archival_rules
            .insert(0, vec!["monthly-keep-12".into()]);

        // Group 1 (Windows, clientid = -1): inherits server exclude_files (use = 1)
        s.rows.insert(
            (-1, "exclude_files".into()),
            DbRow {
                value: String::new(),
                value_client: String::new(),
                use_code: C_USE_GROUP,
            },
        );

        // Group 2 (LinuxServers, clientid = -2): overrides exclude_files (use = 2)
        s.rows.insert(
            (-2, "exclude_files".into()),
            DbRow {
                value: "/tmp/*;/var/cache/*".into(),
                value_client: String::new(),
                use_code: C_USE_VALUE,
            },
        );
        s.rows.insert(
            (-2, "max_file_incr".into()),
            DbRow {
                value: "25".into(),
                value_client: String::new(),
                use_code: C_USE_VALUE,
            },
        );
        s.archival_rules
            .insert(-2, vec!["linux-weekly".into()]);

        // Client 42 (LinuxBox, in LinuxServers group -2):
        // - exclude_files: use = 3 (C_USE_GROUP | C_USE_VALUE = merged!)
        // - include_files: use = 4 (C_USE_VALUE_CLIENT = client-configured!)
        // - default_dirs:  use = 6 (C_USE_VALUE | C_USE_VALUE_CLIENT with empty value!)
        // - max_file_incr: use = 1 (C_USE_GROUP = inherited from LinuxServers = 25)
        // - update_freq_incr: use = 2 (C_USE_VALUE = overridden on client = 7200)
        s.rows.insert(
            (42, "exclude_files".into()),
            DbRow {
                value: "/opt/scratch/*".into(),
                value_client: String::new(),
                use_code: C_USE_GROUP | C_USE_VALUE, // 3
            },
        );
        s.rows.insert(
            (42, "include_files".into()),
            DbRow {
                value: String::new(),
                value_client: "/srv/data/*".into(),
                use_code: C_USE_VALUE_CLIENT, // 4
            },
        );
        s.rows.insert(
            (42, "default_dirs".into()),
            DbRow {
                value: String::new(),
                value_client: "/srv/app".into(),
                use_code: C_USE_VALUE | C_USE_VALUE_CLIENT, // 6
            },
        );
        s.rows.insert(
            (42, "update_freq_incr".into()),
            DbRow {
                value: "7200".into(),
                value_client: String::new(),
                use_code: C_USE_VALUE, // 2
            },
        );

        s
    }

    fn effective_parent_value(&self, t_clientid: i64, key: &str) -> String {
        if t_clientid > 0 {
            if let Some(&gid) = self.client_groups.get(&t_clientid) {
                if gid > 0 {
                    if let Some(grow) = self.rows.get(&(-gid, key.to_string())) {
                        if (grow.use_code & C_USE_VALUE) != 0 {
                            return grow.value.clone();
                        }
                    }
                }
            }
        }
        self.rows
            .get(&(0, key.to_string()))
            .map(|r| r.value.clone())
            .unwrap_or_default()
    }

    fn build_settings_json(&self, t_clientid: i64) -> Map<String, Value> {
        let mut obj = Map::new();
        if t_clientid == 0 {
            // Flat global server settings (mirroring saveGeneralSettings / getGeneralSettings)
            for &k in GLOBAL_SERVER_KEYS {
                let val = self
                    .rows
                    .get(&(0, k.to_string()))
                    .map(|r| r.value.clone())
                    .unwrap_or_else(|| match k {
                        // UrBackup compiled-in C++ defaults when clientid=0 rows are deleted!
                        "use_incremental_symlinks" | "show_server_updates" => "true".into(),
                        "global_soft_fs_quota" => "95%".into(),
                        _ => String::new(),
                    });
                obj.insert(k.into(), Value::String(val));
            }
        }
        // Nested policy settings (mirroring SET_SETTING macro in settings.cpp)
        for &k in CLIENT_POLICY_KEYS {
            let mut j_obj = Map::new();
            if let Some(row) = self.rows.get(&(t_clientid, k.to_string())) {
                j_obj.insert("value".into(), Value::String(row.value.clone()));
                if t_clientid > 0 {
                    j_obj.insert(
                        "value_client".into(),
                        Value::String(row.value_client.clone()),
                    );
                }
                if t_clientid != 0 {
                    j_obj.insert("use".into(), json!(row.use_code));
                }
            } else if t_clientid != 0 {
                j_obj.insert("use".into(), json!(C_USE_GROUP));
            } else {
                // Compiled-in fallback if clientid=0 row was deleted
                j_obj.insert("value".into(), Value::String(String::new()));
            }
            if t_clientid != 0 {
                j_obj.insert(
                    "value_group".into(),
                    Value::String(self.effective_parent_value(t_clientid, k)),
                );
            }
            obj.insert(k.into(), Value::Object(j_obj));
        }
        obj
    }

    /// Mirrors `updateClientSettings(t_clientid, POST, db)` from UrBackup's `settings.cpp`
    fn update_client_settings(&mut self, t_clientid: i64, post: &HashMap<String, String>) {
        for &k in CLIENT_POLICY_KEYS {
            if let Some(val) = post.get(k) {
                let use_code = post
                    .get(&format!("{k}.use"))
                    .and_then(|s| s.parse::<i32>().ok())
                    .unwrap_or(C_USE_VALUE);
                let existing_client_val = self
                    .rows
                    .get(&(t_clientid, k.to_string()))
                    .map(|r| r.value_client.clone())
                    .unwrap_or_default();
                self.rows.insert(
                    (t_clientid, k.to_string()),
                    DbRow {
                        value: val.clone(),
                        value_client: existing_client_val,
                        use_code,
                    },
                );
            }
        }
    }

    /// Mirrors `saveGeneralSettings(POST, db)` from UrBackup's `settings.cpp`
    fn save_general_settings(&mut self, post: &HashMap<String, String>) {
        for &k in GLOBAL_SERVER_KEYS {
            if let Some(val) = post.get(k) {
                self.rows.insert(
                    (0, k.to_string()),
                    DbRow {
                        value: val.clone(),
                        value_client: String::new(),
                        use_code: C_USE_VALUE,
                    },
                );
            }
        }
    }
}

struct FaithfulUrBackup {
    base_url: String,
    db: Arc<Mutex<SettingsDbState>>,
    fail_settings_get: Arc<AtomicBool>,
    reject_settings_save: Arc<AtomicBool>,
}

#[derive(Deserialize)]
struct ActionQuery {
    a: String,
}

impl FaithfulUrBackup {
    async fn spawn() -> Self {
        let db = Arc::new(Mutex::new(SettingsDbState::seeded()));
        let fail_settings_get = Arc::new(AtomicBool::new(false));
        let reject_settings_save = Arc::new(AtomicBool::new(false));
        let expected_pw = compute_login_hash("secret", "salt1", "rnd1", Some(100));

        let db_ref = db.clone();
        let fail_get_ref = fail_settings_get.clone();
        let reject_save_ref = reject_settings_save.clone();

        let app = Router::new().route(
            "/x",
            post(
                move |Query(q): Query<ActionQuery>, Form(body): Form<HashMap<String, String>>| {
                    let db = db_ref.clone();
                    let fail_get = fail_get_ref.clone();
                    let reject_save = reject_save_ref.clone();
                    let expected = expected_pw.clone();
                    async move {
                        db.lock().unwrap().calls.push((q.a.clone(), body.clone()));
                        if q.a == "salt" {
                            return Json(json!({
                                "ses": "ses_ok",
                                "salt": "salt1",
                                "rnd": "rnd1",
                                "pbkdf2_rounds": 100
                            }))
                            .into_response();
                        }
                        if q.a == "login" {
                            let ok = body.get("password").map(|s| s.as_str())
                                == Some(expected.as_str());
                            return Json(json!({ "success": ok, "ses": "ses_ok" })).into_response();
                        }
                        if body.get("ses").map(|s| s.as_str()) != Some("ses_ok") {
                            return Json(json!({ "error": 1 })).into_response();
                        }
                        match q.a.as_str() {
                            "status" => Json(json!({
                                "status": [
                                    {
                                        "id": 10, "name": "WinClient", "groupname": "Windows",
                                        "ip": "10.0.0.10", "online": 1, "lastseen": 1766503140,
                                        "lastbackup": 1766500000, "file_ok": 1, "image_disabled": 1,
                                        "os_simple": "Windows", "os_version_string": "Win 11",
                                        "client_version_string": "2.5.32"
                                    },
                                    {
                                        "id": 42, "name": "LinuxBox", "groupname": "LinuxServers",
                                        "ip": "10.0.0.42", "online": 1, "lastseen": 1766503140,
                                        "lastbackup": 1766500000, "file_ok": 1, "image_disabled": 1,
                                        "os_simple": "Linux", "os_version_string": "Debian 12",
                                        "client_version_string": "2.5.32"
                                    }
                                ],
                                "admin": 1, "allow_add_client": 1, "remove_client": 1,
                                "server_identity": "#SAFE", "server_pubkey": "PUBKEY"
                            }))
                            .into_response(),
                            "progress" => Json(json!({ "progress": [], "lastacts": [] })).into_response(),
                            "usage" => Json(json!({ "usage": [] })).into_response(),
                            "usagegraph" => Json(json!({ "data": [] })).into_response(),
                            "logs" => Json(json!({ "logs": [] })).into_response(),
                            "backups" => Json(json!({ "backups": [], "backup_images": [] })).into_response(),
                            "settings" => {
                                let sa = body.get("sa").map(|s| s.as_str()).unwrap_or("");
                                // Exact C++ watoi(POST["t_clientid"]) behavior: missing -> 0!
                                let t_clientid = body
                                    .get("t_clientid")
                                    .and_then(|s| s.parse::<i64>().ok())
                                    .unwrap_or(0);
                                let mut state = db.lock().unwrap();
                                match sa {
                                    "navitems" => {
                                        let mut groups = vec![json!({ "id": 0, "name": "" })];
                                        for (id, name) in &state.groups {
                                            groups.push(json!({ "id": id, "name": name }));
                                        }
                                        Json(json!({
                                            "navitems": {
                                                "groups": groups,
                                                "clients": [
                                                    { "id": 10, "override": false },
                                                    { "id": 42, "override": true }
                                                ]
                                            }
                                        }))
                                        .into_response()
                                    }
                                    "general" => {
                                        if fail_get.load(Ordering::SeqCst) {
                                            return (StatusCode::BAD_GATEWAY, "upstream down")
                                                .into_response();
                                        }
                                        let settings = state.build_settings_json(0);
                                        Json(json!({ "settings": settings })).into_response()
                                    }
                                    "general_save" => {
                                        if reject_save.load(Ordering::SeqCst) {
                                            return Json(json!({ "saved_ok": false }))
                                                .into_response();
                                        }
                                        state.update_client_settings(0, &body);
                                        state.save_general_settings(&body);
                                        Json(json!({ "saved_ok": true })).into_response()
                                    }
                                    "clientsettings" => {
                                        if fail_get.load(Ordering::SeqCst) {
                                            return (StatusCode::BAD_GATEWAY, "upstream down")
                                                .into_response();
                                        }
                                        let settings = state.build_settings_json(t_clientid);
                                        Json(json!({ "settings": settings })).into_response()
                                    }
                                    "clientsettings_save" => {
                                        if reject_save.load(Ordering::SeqCst) {
                                            return Json(json!({ "err": "permission_denied" }))
                                                .into_response();
                                        }
                                        state.update_client_settings(t_clientid, &body);
                                        Json(json!({ "saved_ok": true })).into_response()
                                    }
                                    "groupremove" => {
                                        // Exact C++ watoi(POST["id"]) hazard: missing id -> 0 -> WIPES clientid=0!
                                        let gid = body
                                            .get("id")
                                            .and_then(|s| s.parse::<i64>().ok())
                                            .unwrap_or(0);
                                        let target_cid = -gid;
                                        state.groups.retain(|(id, _)| *id != gid);
                                        state.rows.retain(|(cid, _), _| *cid != target_cid);
                                        state.archival_rules.remove(&target_cid);
                                        Json(json!({ "delete_ok": true })).into_response()
                                    }
                                    _ => Json(json!({ "ok": true })).into_response(),
                                }
                            }
                            _ => Json(json!({ "ok": true })).into_response(),
                        }
                    }
                },
            ),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        Self {
            base_url: format!("http://{addr}"),
            db,
            fail_settings_get,
            reject_settings_save,
        }
    }
}

async fn login_cookie(app: &Router) -> String {
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/login")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("username=admin&password=secret"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::SEE_OTHER);
    r.headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

async fn get_html(app: &Router, cookie: &str, uri: &str) -> String {
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(uri)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK, "GET {uri} failed");
    String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).to_string()
}

async fn post_form(app: &Router, cookie: &str, uri: &str, body: &str) -> (StatusCode, String) {
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(uri)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = r.status();
    let loc = r
        .headers()
        .get(header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    (status, loc)
}

#[tokio::test]
async fn server_save_preserves_all_unlisted_settings_and_handles_empty_exclusions() {
    let srv = FaithfulUrBackup::spawn().await;
    let api = create_client(&srv.base_url, ServerApiVersion::V2_5);
    let app = build_app(Arc::new(AppState::configure(Some(api), 1800, false)));
    let cookie = login_cookie(&app).await;

    // 1. Initial GET /settings renders ONLY real live server values (zero mock leaks)
    let html = get_html(&app, &cookie, "/settings").await;
    assert!(html.contains("/volume1/urbackup"));
    assert!(html.contains("value=\"18000\""));
    assert!(html.contains("value=\"50\""));
    assert!(html.contains("id=\"set-default_dirs\""));
    assert!(html.contains("/etc\n/home"));
    assert!(html.contains("id=\"set-include_files\""));
    assert!(html.contains("/var/log/*"));
    assert!(html.contains("*.bak"));
    // UrBackup has no_images="1" (disabled) and no_file_backups="0" (enabled).
    // Positive UI toggles invert polarity: Enable image backups is UNCHECKED, Enable file backups is CHECKED!
    assert!(html.contains("Enable image backups"));
    assert!(html.contains("Enable file backups"));
    assert!(html.contains("id=\"set-no_images\" name=\"no_images\" value=\"true\" type=\"checkbox\" aria-describedby=\"help-no_images\"  />"));
    assert!(html.contains("id=\"set-no_file_backups\" name=\"no_file_backups\" value=\"true\" type=\"checkbox\" aria-describedby=\"help-no_file_backups\" checked />"));
    assert!(html.contains("data-dir-editor-for=\"set-default_dirs\""));
    assert!(html.contains("<option value=\"vhdz\" selected>"));
    assert!(!html.contains("24 hours"), "mock string must never leak");
    assert!(!html.contains("*/node_modules/*"), "mock exclude must never leak");
    assert!(!html.contains("VHDZ (compressed)"), "old invalid format label must never leak");

    // 2. Save updated default_dirs, include_files, exclude_files, and positive Enable toggles on Server Defaults
    //    UI no_images=false (unchecked = disabled) -> UrBackup no_images="true"
    //    UI no_file_backups=true (checked = enabled) -> UrBackup no_file_backups="false"
    let (st, loc) = post_form(
        &app,
        &cookie,
        "/settings",
        "_scope=server&_target=&backupfolder=%2Fvolume1%2Furbackup&global_soft_fs_quota=90%25&max_sim_backups=4&cleanup_window=1-7%2F3-5&no_images=false&no_file_backups=false&no_file_backups=true&image_file_format=vhdz&update_freq_incr=18000&max_file_incr=50&default_dirs=%2Fetc%0A%2Fhome%0A%2Fsrv%7Csrv%2Foptional&include_files=*.conf%0A*.md&exclude_files=%2Fvar%2Flog%2F*%0A%2Fusr%2Flocal%2Fvar%2Furbackup%2Fdata%2F*",
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(loc, "/settings?saved=ok");

    // 3. Verify EVERY unlisted server setting is 100% untouched in SQLite model
    {
        let db = srv.db.lock().unwrap();
        assert_eq!(db.rows[&(0, "use_incremental_symlinks".into())].value, "false");
        assert_eq!(db.rows[&(0, "show_server_updates".into())].value, "false");
        assert_eq!(db.rows[&(0, "server_url".into())].value, "https://backup.example.com");
        assert_eq!(db.rows[&(0, "autoupdate_clients".into())].value, "false");
        assert_eq!(db.archival_rules[&0], vec!["monthly-keep-12"]);
        assert_eq!(db.rows[&(0, "update_freq_incr".into())].value, "18000");
        assert_eq!(db.rows[&(0, "no_images".into())].value, "true");
        assert_eq!(db.rows[&(0, "no_file_backups".into())].value, "false");
        assert_eq!(
            db.rows[&(0, "default_dirs".into())].value,
            "/etc;/home;/srv|srv/optional"
        );
        assert_eq!(db.rows[&(0, "include_files".into())].value, "*.conf;*.md");
        assert_eq!(
            db.rows[&(0, "exclude_files".into())].value,
            "/var/log/*;/usr/local/var/urbackup/data/*"
        );
    }

    // 4. Clear exclude_files to empty string "" and confirm it stays empty on reload
    let (st2, loc2) = post_form(
        &app,
        &cookie,
        "/settings",
        "_scope=server&_target=&exclude_files=",
    )
    .await;
    assert_eq!(st2, StatusCode::SEE_OTHER);
    assert_eq!(loc2, "/settings?saved=ok");
    let html_cleared = get_html(&app, &cookie, "/settings?saved=ok").await;
    assert!(html_cleared.contains(
        "id=\"set-exclude_files\" name=\"exclude_files\" class=\"textarea\" aria-describedby=\"help-exclude_files\"></textarea>"
    ));
    assert!(!html_cleared.contains("/usr/local/var/urbackup/data/*"));
    assert_eq!(
        srv.db.lock().unwrap().rows[&(0, "use_incremental_symlinks".into())].value,
        "false"
    );
}

#[tokio::test]
async fn group_read_save_reset_and_delete_never_touch_server_defaults() {
    let srv = FaithfulUrBackup::spawn().await;
    let api = create_client(&srv.base_url, ServerApiVersion::V2_5);
    let app = build_app(Arc::new(AppState::configure(Some(api), 1800, false)));
    let cookie = login_cookie(&app).await;

    // 1. Group with use=2 (c_use_value = overridden) MUST display its own exclude_files (NOT blank!)
    //    even if Server Defaults exclude_files is cleared to "".
    srv.db
        .lock()
        .unwrap()
        .rows
        .get_mut(&(0, "exclude_files".into()))
        .unwrap()
        .value = String::new();

    let html_linux = get_html(&app, &cookie, "/settings?scope=group&target=LinuxServers").await;
    assert!(
        html_linux.contains("/tmp/*\n/var/cache/*"),
        "overridden group exclude_files (use=2) must render its own patterns even when server default is empty"
    );
    assert!(html_linux.contains("id=\"set-default_dirs\""));
    assert!(html_linux.contains("id=\"set-include_files\""));
    assert!(html_linux.contains("/etc\n/home"));
    assert!(html_linux.contains("Overridden on LinuxServers"));
    assert!(html_linux.contains("name=\"exclude_files.use\" value=\"2\""));

    // 2. Group with use=1 (c_use_group = inherited) MUST display Server Defaults value_group
    srv.db
        .lock()
        .unwrap()
        .rows
        .get_mut(&(0, "exclude_files".into()))
        .unwrap()
        .value = "*.tmp;*.swp".into();
    let html_win = get_html(&app, &cookie, "/settings?scope=group&target=Windows").await;
    assert!(html_win.contains("*.tmp\n*.swp"));
    assert!(html_win.contains("Inherited from Server"));
    assert!(html_win.contains("name=\"exclude_files.use\" value=\"1\""));

    // 3. Saving a group override writes ONLY to t_clientid = -2, leaving Server (0) untouched!
    let (st, loc) = post_form(
        &app,
        &cookie,
        "/settings",
        "_scope=group&_target=LinuxServers&exclude_files.use=2&exclude_files=%2Ftmp%2F*%0A%2Fvar%2Ftmp%2F*",
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(loc, "/settings?scope=group&target=LinuxServers&saved=ok");
    {
        let db = srv.db.lock().unwrap();
        assert_eq!(db.rows[&(-2, "exclude_files".into())].value, "/tmp/*;/var/tmp/*");
        assert_eq!(db.rows[&(-2, "exclude_files".into())].use_code, C_USE_VALUE);
        // Server Defaults (clientid = 0) completely untouched!
        assert_eq!(db.rows[&(0, "exclude_files".into())].value, "*.tmp;*.swp");
        assert_eq!(db.rows[&(0, "use_incremental_symlinks".into())].value, "false");
    }

    // 4. Resetting a group override (exclude_files.use=1 without exclude_files) sets use=1 on -2,
    //    and leaves Server Defaults (0) untouched!
    let (st_r, _) = post_form(
        &app,
        &cookie,
        "/settings",
        "_scope=group&_target=LinuxServers&exclude_files.use=1",
    )
    .await;
    assert_eq!(st_r, StatusCode::SEE_OTHER);
    {
        let db = srv.db.lock().unwrap();
        assert_eq!(db.rows[&(-2, "exclude_files".into())].use_code, C_USE_GROUP);
        assert_eq!(db.rows[&(0, "exclude_files".into())].value, "*.tmp;*.swp");
    }

    // 5. Deleting group LinuxServers sends numeric id=2 -> removes ONLY clientid=-2;
    //    Server Defaults (clientid=0) & archival_rules[0] MUST remain 100% intact!
    let (st_d, loc_d) = post_form(&app, &cookie, "/settings/groups/delete", "name=LinuxServers").await;
    assert_eq!(st_d, StatusCode::SEE_OTHER);
    assert_eq!(loc_d, "/settings?scope=group&notice=group_del_ok");
    {
        let db = srv.db.lock().unwrap();
        assert!(!db.rows.keys().any(|(cid, _)| *cid == -2));
        assert!(!db.archival_rules.contains_key(&-2));
        // Server Defaults (0) & Windows (-1) MUST survive completely intact!
        assert_eq!(db.rows[&(0, "use_incremental_symlinks".into())].value, "false");
        assert_eq!(db.rows[&(0, "show_server_updates".into())].value, "false");
        assert_eq!(db.rows[&(0, "server_url".into())].value, "https://backup.example.com");
        assert_eq!(db.rows[&(0, "backupfolder".into())].value, "/volume1/urbackup");
        assert_eq!(db.archival_rules[&0], vec!["monthly-keep-12"]);
        assert!(db.rows.contains_key(&(-1, "exclude_files".into())));
    }

    // 6. Attempting to delete "Default" or an unknown group is REJECTED and never wipes clientid=0!
    let (_, loc_def) = post_form(&app, &cookie, "/settings/groups/delete", "name=Default").await;
    assert_eq!(loc_def, "/settings?scope=group&notice=group_del_err");
    let (_, loc_unk) = post_form(&app, &cookie, "/settings/groups/delete", "name=DoesNotExist").await;
    assert_eq!(loc_unk, "/settings?scope=group&notice=group_del_err");
    {
        let db = srv.db.lock().unwrap();
        assert_eq!(db.rows[&(0, "use_incremental_symlinks".into())].value, "false");
        assert_eq!(db.archival_rules[&0], vec!["monthly-keep-12"]);
    }
}

#[tokio::test]
async fn client_inheritance_bitmasks_3_4_6_and_save_preserve_all_tiers() {
    let srv = FaithfulUrBackup::spawn().await;
    let api = create_client(&srv.base_url, ServerApiVersion::V2_5);
    let app = build_app(Arc::new(AppState::configure(Some(api), 1800, false)));
    let cookie = login_cookie(&app).await;

    // Client 42 (LinuxBox, in LinuxServers group -2):
    // - exclude_files: use=3 (merged LinuxServers /tmp/*;/var/cache/* + own /opt/scratch/*)
    // - include_files: use=4 (configured on client = /srv/data/*)
    // - default_dirs:  use=6 (merged value="" + value_client="/srv/app")
    // - max_file_incr: use=1 (inherited from LinuxServers = 25)
    // - update_freq_incr: use=2 (overridden on client = 7200)
    let html = get_html(&app, &cookie, "/settings?scope=client&target=42").await;
    assert!(html.contains("/tmp/*\n/var/cache/*\n/opt/scratch/*"));
    assert!(html.contains("Merged on LinuxBox"));
    assert!(html.contains("name=\"exclude_files.use\" value=\"3\""));
    assert!(html.contains("id=\"set-include_files\""));
    assert!(html.contains("/srv/data/*"));
    assert!(html.contains("name=\"include_files.use\" value=\"4\""));
    assert!(html.contains("id=\"set-default_dirs\""));
    assert!(html.contains("/srv/app"));
    assert!(html.contains("name=\"default_dirs.use\" value=\"6\""));
    assert!(html.contains("value=\"25\""));
    assert!(html.contains("name=\"max_file_incr.use\" value=\"1\""));
    assert!(html.contains("value=\"7200\""));
    assert!(html.contains("name=\"update_freq_incr.use\" value=\"2\""));
    // Server-only settings must never appear on client scope
    assert!(!html.contains("id=\"set-no_images\""));
    assert!(!html.contains("id=\"set-no_file_backups\""));
    assert!(!html.contains("id=\"set-image_file_format\""));

    // Client Detail (?tab=settings) also renders default_dirs and include_files with exact live values
    let html_detail = get_html(&app, &cookie, "/clients/42?tab=settings").await;
    assert!(html_detail.contains("id=\"cset-default_dirs\""));
    assert!(html_detail.contains("/srv/app"));
    assert!(html_detail.contains("id=\"cset-include_files\""));
    assert!(html_detail.contains("/srv/data/*"));

    // Editing update_freq_incr + default_dirs while submitting untouched exclude_files.use=3 & include_files.use=4
    // preserves their exact bitmasks and saves default_dirs as semicolon-delimited!
    let (st, loc) = post_form(
        &app,
        &cookie,
        "/settings",
        "_scope=client&_target=42&exclude_files.use=3&exclude_files=%2Fopt%2Fscratch%2F*&include_files.use=4&include_files=%2Fsrv%2Fdata%2F*&default_dirs.use=2&default_dirs=%2Fsrv%2Fapp%0A%2Fvar%2Fwww&update_freq_incr.use=2&update_freq_incr=14400&max_file_incr.use=1",
    )
    .await;
    assert_eq!(st, StatusCode::SEE_OTHER);
    assert_eq!(loc, "/settings?scope=client&target=42&saved=ok");
    {
        let db = srv.db.lock().unwrap();
        assert_eq!(db.rows[&(42, "exclude_files".into())].use_code, 3);
        assert_eq!(db.rows[&(42, "include_files".into())].use_code, 4);
        assert_eq!(db.rows[&(42, "default_dirs".into())].value, "/srv/app;/var/www");
        assert_eq!(db.rows[&(42, "default_dirs".into())].use_code, C_USE_VALUE);
        assert_eq!(db.rows[&(42, "update_freq_incr".into())].value, "14400");
        assert_eq!(db.rows[&(42, "update_freq_incr".into())].use_code, C_USE_VALUE);
        // Group (-2) and Server (0) completely untouched!
        assert_eq!(db.rows[&(-2, "exclude_files".into())].value, "/tmp/*;/var/cache/*");
        assert_eq!(db.rows[&(0, "default_dirs".into())].value, "/etc;/home");
        assert_eq!(db.rows[&(0, "update_freq_incr".into())].value, "18000");
        assert_eq!(db.rows[&(0, "use_incremental_symlinks".into())].value, "false");
    }
}

#[tokio::test]
async fn fail_closed_guardrail_disables_save_when_live_settings_fail_to_load() {
    let srv = FaithfulUrBackup::spawn().await;
    let api = create_client(&srv.base_url, ServerApiVersion::V2_5);
    let app = build_app(Arc::new(AppState::configure(Some(api), 1800, false)));
    let cookie = login_cookie(&app).await;

    srv.fail_settings_get.store(true, Ordering::SeqCst);

    // Server settings page: shows alert and disables Save button
    let html_srv = get_html(&app, &cookie, "/settings").await;
    assert!(html_srv.contains("Could not load live settings from UrBackup server"));
    assert!(html_srv.contains("disabled title=\"Settings failed to load from UrBackup server\""));

    // Client detail settings tab: shows alert and disables Save Overrides button
    let html_cli = get_html(&app, &cookie, "/clients/42?tab=settings").await;
    assert!(html_cli.contains("Could not load live settings from UrBackup server"));
    assert!(html_cli.contains("disabled title=\"Settings failed to load from UrBackup server\""));
}

#[tokio::test]
async fn api_client_hard_invariants_reject_zero_targets_reserved_keys_and_soft_errors() {
    let srv = FaithfulUrBackup::spawn().await;
    let api = create_client(&srv.base_url, ServerApiVersion::V2_5);

    // 1. Default / unknown group NEVER sends clientsettings_save or groupremove
    let mut updates = HashMap::new();
    updates.insert("exclude_files".into(), "*.tmp".into());
    assert!(matches!(
        api.save_settings("ses_ok", &SettingsScope::Group("Default".into()), &updates).await,
        Err(ApiError::ServerError(_))
    ));
    assert!(matches!(
        api.save_settings("ses_ok", &SettingsScope::Group("GhostGroup".into()), &updates).await,
        Err(ApiError::ServerError(_))
    ));
    assert!(matches!(
        api.delete_group("ses_ok", "Default").await,
        Err(ApiError::ServerError(_))
    ));
    assert!(matches!(
        api.delete_group("ses_ok", "GhostGroup").await,
        Err(ApiError::ServerError(_))
    ));
    {
        let db = srv.db.lock().unwrap();
        assert!(
            !db.calls.iter().any(|(a, b)| a == "settings"
                && matches!(
                    b.get("sa").map(|s| s.as_str()),
                    Some("clientsettings_save" | "groupremove")
                )),
            "rejected group calls must NEVER reach clientsettings_save or groupremove"
        );
    }

    // 2. Reserved RPC control keys injected in form map cannot redirect target to clientid=0
    let mut hostile = HashMap::new();
    hostile.insert("t_clientid".into(), "0".into());
    hostile.insert("sa".into(), "groupremove".into());
    hostile.insert("ses".into(), "hijack".into());
    hostile.insert("exclude_files".into(), "/safe/*".into());
    api.save_settings("ses_ok", &SettingsScope::Client(42), &hostile)
        .await
        .unwrap();
    {
        let db = srv.db.lock().unwrap();
        assert_eq!(db.rows[&(42, "exclude_files".into())].value, "/safe/*");
        assert_eq!(db.rows[&(0, "exclude_files".into())].value, "/var/log/*;*.bak");
        assert_eq!(db.rows[&(0, "use_incremental_symlinks".into())].value, "false");
    }

    // 3. Soft upstream errors (saved_ok: false / err: permission_denied) return Err, never Ok
    srv.reject_settings_save.store(true, Ordering::SeqCst);
    assert!(matches!(
        api.save_settings("ses_ok", &SettingsScope::Server, &updates).await,
        Err(ApiError::ServerError(_))
    ));
    assert!(matches!(
        api.save_settings("ses_ok", &SettingsScope::Client(42), &updates).await,
        Err(ApiError::ServerError(_))
    ));

    // 4. Client(0) is hard-rejected on both get_settings and save_settings (never targets Server Defaults!)
    srv.reject_settings_save.store(false, Ordering::SeqCst);
    assert!(matches!(
        api.get_settings("ses_ok", &SettingsScope::Client(0)).await,
        Err(ApiError::ServerError(_))
    ));
    assert!(matches!(
        api.save_settings("ses_ok", &SettingsScope::Client(0), &updates).await,
        Err(ApiError::ServerError(_))
    ));
}

#[test]
fn deterministic_fuzz_semicolon_pattern_parser_invariants() {
    use urdash::api::v2_5::dto::{join_semicolon_patterns, split_semicolon_patterns};

    // 1. Adversarial real-world corpus: default_dirs flags, UNC, trailing \, Unicode, invisible chars, C1/Unicode line breaks
    let corpus: &[(&str, &str)] = &[
        (
            "C:\\Users|Users/optional,follow_symlinks,share_hashes,keep,require_snapshot\r\n/mnt/My Drive|My Drive/optional",
            "C:\\Users|Users/optional,follow_symlinks,share_hashes,keep,require_snapshot;/mnt/My Drive|My Drive/optional",
        ),
        ("C:\\\nD:\\Data\\\n\\\\server\\share\\dir|share", "C:\\;D:\\Data\\;\\\\server\\share\\dir|share"),
        (
            "/data/C++ #1 & Co = 100% \"quoted\" 'single' (v1) [a-z] {a,b}",
            "/data/C++ #1 & Co = 100% \"quoted\" 'single' (v1) [a-z] {a,b}",
        ),
        ("/mnt/študija/cafe\u{0301}/📁_日本語/*", "/mnt/študija/cafe\u{0301}/📁_日本語/*"),
        // C1 Next Line, Unicode LS/PS, and tab-separated paste MUST split, never glue!
        ("/etc\u{0085}/home\u{2028}/var\u{2029}/opt\t/srv", "/etc;/home;/var;/opt;/srv"),
        // Zero-width / invisible format chars & BOM stripped cleanly, phantom empty lines dropped
        ("\u{FEFF}\u{200B}/etc\u{200B}\n\u{200B}\u{200C}\u{200D}\u{2060}\u{00AD}\n/home\u{00AD}", "/etc;/home"),
        // Control chars & NUL stripped
        ("\x00\x01\x07/etc\0\x1b\n*.tmp\x7f", "/etc;*.tmp"),
        // Delimiter-only / empty
        ("  ; \r\n\t \u{200B} ;;; \u{2028} ", ""),
    ];
    for &(input, expected) in corpus {
        assert_eq!(join_semicolon_patterns(input), expected, "corpus failed for {input:?}");
    }

    // 2. Large 1,000-entry list (~35 KB) round-trips without truncation
    let big: String = (0..1000)
        .map(|i| format!("/var/lib/service-{i:04}/data|svc_{i:04}/optional"))
        .collect::<Vec<_>>()
        .join("\n");
    let big_joined = join_semicolon_patterns(&big);
    assert_eq!(split_semicolon_patterns(&big_joined).len(), 1000);
    assert_eq!(join_semicolon_patterns(&big_joined), big_joined);

    // 3. Deterministic PRNG fuzzing (500 cases) over hostile alphabet
    let alphabet: &[char] = &[
        'a', 'Z', '0', '/', '\\', '|', '*', '?', ' ', '.', '-', '_', ':', '+', '%', '&', '=',
        '#', '"', '\'', '<', '>', ';', '\n', '\r', '\t', '\0', '\x07', '\x1b', '\u{0085}',
        '\u{2028}', '\u{2029}', '\u{FEFF}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{2060}',
        '\u{00AD}', 'š', '日', '📁', '\u{0301}',
    ];
    let mut seed: u64 = 0x5EED_CAFE_BABE_1234;
    let mut next_u64 = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for _ in 0..500 {
        let len = (next_u64() % 180) as usize;
        let mut s = String::with_capacity(len * 2);
        for _ in 0..len {
            let idx = (next_u64() as usize) % alphabet.len();
            s.push(alphabet[idx]);
        }

        let joined = join_semicolon_patterns(&s);
        let tokens = split_semicolon_patterns(&s);

        // Strict idempotency & round-trip invariants
        assert_eq!(join_semicolon_patterns(&joined), joined);
        assert_eq!(split_semicolon_patterns(&joined), tokens);
        assert_eq!(join_semicolon_patterns(&tokens.join("\n")), joined);

        // Output hygiene invariants
        assert!(!joined.starts_with(';'));
        assert!(!joined.ends_with(';'));
        assert!(!joined.contains(";;"));
        assert!(!joined.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{FEFF}' | '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{2060}' | '\u{00AD}'
                )
        }));
    }
}

#[tokio::test]
async fn regression_client_zero_undefined_use_allowlist_and_html_roundtrip() {
    let srv = FaithfulUrBackup::spawn().await;
    let api = create_client(&srv.base_url, ServerApiVersion::V2_5);
    let app = build_app(Arc::new(AppState::configure(Some(api), 1800, false)));
    let cookie = login_cookie(&app).await;

    // 1. _scope=client&_target=0 MUST return 400 Bad Request and never touch Server Defaults (clientid=0)
    let (st0, _) = post_form(
        &app,
        &cookie,
        "/settings",
        "_scope=client&_target=0&exclude_files=%2Fevil%2F*",
    )
    .await;
    assert_eq!(st0, StatusCode::BAD_REQUEST);
    assert_eq!(
        srv.db.lock().unwrap().rows[&(0, "exclude_files".into())].value,
        "/var/log/*;*.bak"
    );

    // 2. Per-scope allowlist blocks unlisted/injected server keys and empty backupfolder,
    //    and blocks server-only keys on Group/Client scopes
    let (st_srv, _) = post_form(
        &app,
        &cookie,
        "/settings",
        "_scope=server&_target=&backupfolder=&use_incremental_symlinks=true&show_server_updates=true&no_images=false&no_images=true&no_file_backups=false&no_file_backups=true",
    )
    .await;
    assert_eq!(st_srv, StatusCode::SEE_OTHER);
    {
        let db = srv.db.lock().unwrap();
        assert_eq!(db.rows[&(0, "backupfolder".into())].value, "/volume1/urbackup");
        assert_eq!(db.rows[&(0, "use_incremental_symlinks".into())].value, "false");
        assert_eq!(db.rows[&(0, "show_server_updates".into())].value, "false");
        // Positive UI checkbox checked (hidden false + checked true -> UI "true") inverts to UrBackup "false" (enabled)!
        assert_eq!(db.rows[&(0, "no_images".into())].value, "false");
        assert_eq!(db.rows[&(0, "no_file_backups".into())].value, "false");
    }

    let (st_cli_inj, _) = post_form(
        &app,
        &cookie,
        "/settings",
        "_scope=client&_target=42&no_images=false&no_file_backups=false&backupfolder=%2Ftmp%2Fevil&use_incremental_symlinks=true",
    )
    .await;
    assert_eq!(st_cli_inj, StatusCode::SEE_OTHER);
    {
        let db = srv.db.lock().unwrap();
        assert_eq!(db.rows[&(0, "no_images".into())].value, "false");
        assert_eq!(db.rows[&(0, "no_file_backups".into())].value, "false");
        assert_eq!(db.rows[&(0, "backupfolder".into())].value, "/volume1/urbackup");
    }

    // 3. use = -1 (c_use_undefined) and use = 0 on Group/Client MUST NOT sign-extend into use=7!
    srv.db.lock().unwrap().rows.insert(
        (-1, "exclude_files".into()),
        DbRow {
            value: String::new(),
            value_client: String::new(),
            use_code: -1,
        },
    );
    let html_undef = get_html(&app, &cookie, "/settings?scope=group&target=Windows").await;
    assert!(html_undef.contains("/var/log/*\n*.bak"));
    assert!(html_undef.contains("Inherited from Server"));
    assert!(!html_undef.contains("Merged on Windows"));

    // 4. Merged (use=3) and client-configured (use=4) fields render disabled (protecting against
    //    baking parent patterns into value on unrelated Save) and [data-use-input] starts disabled!
    let html_cli = get_html(&app, &cookie, "/settings?scope=client&target=42").await;
    assert!(html_cli.contains("name=\"exclude_files.use\" value=\"3\" data-use-input disabled"));
    assert!(html_cli.contains("id=\"set-exclude_files\" name=\"exclude_files\" class=\"textarea\" aria-describedby=\"help-exclude_files\" disabled>"));
    assert!(html_cli.contains("name=\"include_files.use\" value=\"4\" data-use-input disabled"));
    assert!(html_cli.contains("id=\"set-include_files\" name=\"include_files\" class=\"textarea\" aria-describedby=\"help-include_files\" disabled>"));

    // 5. HTML/RCDATA breakout & URL +/%20 round-trip safety
    let (st_xss, _) = post_form(
        &app,
        &cookie,
        "/settings",
        "_scope=server&_target=&default_dirs=C%3A%5CProgram+Files%5CC%2B%2B%20App%7CC%2B%2B%20App%2Foptional&exclude_files=*%3C%2Ftextarea%3E%3Cscript%3Ealert(1)%3C%2Fscript%3E*",
    )
    .await;
    assert_eq!(st_xss, StatusCode::SEE_OTHER);
    {
        let db = srv.db.lock().unwrap();
        assert_eq!(
            db.rows[&(0, "default_dirs".into())].value,
            "C:\\Program Files\\C++ App|C++ App/optional"
        );
        assert_eq!(
            db.rows[&(0, "exclude_files".into())].value,
            "*</textarea><script>alert(1)</script>*"
        );
    }
    let html_xss = get_html(&app, &cookie, "/settings").await;
    assert!(!html_xss.contains("<script>alert(1)</script>"));
    assert!(html_xss.contains("&lt;/textarea&gt;&lt;script&gt;alert(1)&lt;/script&gt;"));
}

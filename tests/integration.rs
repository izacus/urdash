use axum::{
    body::Body,
    extract::{Form, Query, Request},
    http::{header, Method, StatusCode},
    routing::post,
    Router,
};
use http_body_util::BodyExt;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;
use tower::ServiceExt;
use urui::api::{self, create_client_with_options, ClientOptions, ServerApiVersion};
use urui::web::{build_app, parse_env_bool, AppState};

    async fn get_page(uri: &str) -> (StatusCode, axum::http::HeaderMap, String) {
        let app = build_app(Arc::new(AppState::mock_only()));
        let res = app
            .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let headers = res.headers().clone();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = String::from_utf8_lossy(&bytes).to_string();
        (status, headers, body)
    }

    #[tokio::test]
    async fn core_routes_return_200_and_security_headers() {
        for path in [
            "/",
            "/clients",
            "/clients/add",
            "/clients/1",
            "/clients/3?tab=backups&path=dietpi_boot",
            "/clients/3?tab=storage",
            "/clients/3?tab=settings",
            "/activities",
            "/logs",
            "/logs/inspector?log=102&level=error",
            "/storage",
            "/settings",
        ] {
            let (status, headers, _) = get_page(path).await;
            assert_eq!(status, StatusCode::OK, "route {path} failed");
            assert_eq!(headers.get(header::X_CONTENT_TYPE_OPTIONS).unwrap(), "nosniff");
            assert_eq!(headers.get(header::X_FRAME_OPTIONS).unwrap(), "DENY");
            assert_eq!(headers.get(header::REFERRER_POLICY).unwrap(), "same-origin");
        }
    }

    #[tokio::test]
    async fn dashboard_sorts_fleet_by_group_and_uses_backup_health_kpi() {
        let (status, _, body) = get_page("/").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("Backup Health"));
        assert!(!body.contains("Online Clients"));
        assert!(!body.contains("title=\"Has client-level settings overrides\""));
        let dietpi_pos = body.find("DietPi").unwrap();
        let charon_row_pos = body.find("data-href=\"/clients/1\"").unwrap();
        assert!(dietpi_pos < charon_row_pos, "Linux servers should sort before Windows");
    }

    #[tokio::test]
    async fn prevents_cross_client_backup_idor_and_path_traversal_xss() {
        // Snapshot #50 belongs to DietPi (3), NOT Charon (1)
        let (_, _, body) = get_page("/clients/1?tab=backups&backup=50").await;
        assert!(!body.contains("value=\"50\""));
        assert!(body.contains("value=\"41\" selected"));

        // Path traversal + XSS attempt in ?path=
        let (_, _, xss_body) =
            get_page("/clients/3?tab=backups&path=../../etc/%27%3E%3Cscript%3Ealert(1)%3C/script%3E").await;
        assert!(!xss_body.contains("<script>alert(1)</script>"));
        assert!(!xss_body.contains("onclick=\"showToast("));
    }

    #[tokio::test]
    async fn client_settings_scope_isolation_and_invalid_tab_fallback() {
        let (_, _, dietpi_settings) = get_page("/clients/3?tab=settings").await;
        assert!(dietpi_settings.contains("Inherited from Linux servers"));
        assert!(!dietpi_settings.contains("Inherited from Windows"));
        assert!(!dietpi_settings.contains("Overridden on Charon"));

        // Unknown ?tab= must fall back to Overview, NOT Settings
        let (_, _, bogus_tab) = get_page("/clients/3?tab=bogus").await;
        assert!(bogus_tab.contains("Latest Snapshots"));
        assert!(!bogus_tab.contains("Effective Settings &amp; 3-Tier Inheritance"));
    }

    #[tokio::test]
    async fn logs_inspector_filters_severity_and_switches_run() {
        let (status, _, body) = get_page("/logs/inspector?log=102&level=error").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("Tartarus"));
        assert!(body.contains("Cannot open locked file"));
        assert!(!body.contains("Resuming incremental file backup"));
    }

    #[tokio::test]
    async fn storage_renders_per_client_sparklines() {
        let (status, _, body) = get_page("/storage").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("14d Growth"));
        assert!(body.contains("sparkGrad1"));
        assert!(body.contains("sparkGrad3"));
    }

    #[tokio::test]
    async fn settings_supports_server_group_and_client_drill_down() {
        // Default Groups tab selects first group automatically
        let (s0, _, grp_default) = get_page("/settings?scope=group").await;
        assert_eq!(s0, StatusCode::OK);
        assert!(grp_default.contains("Group Policy Overrides · Windows"));

        // Default Clients tab selects first client automatically
        let (s0c, _, cli_default) = get_page("/settings?scope=client").await;
        assert_eq!(s0c, StatusCode::OK);
        assert!(cli_default.contains("Client Policy Overrides · Charon"));

        let (s1, _, grp_win) = get_page("/settings?scope=group&target=Windows").await;
        assert_eq!(s1, StatusCode::OK);
        assert!(grp_win.contains("Group Policy Overrides · Windows"));
        assert!(grp_win.contains("Overridden on Windows"));
        assert!(grp_win.contains("Group Membership · Windows"));

        let (s2, _, cli_charon) = get_page("/settings?scope=client&target=1").await;
        assert_eq!(s2, StatusCode::OK);
        assert!(cli_charon.contains("Client Policy Overrides · Charon"));
        assert!(cli_charon.contains("Inherited from Windows"));
        assert!(cli_charon.contains("Overridden on Charon"));

        let (s3, _, cli_dietpi) = get_page("/settings?scope=client&target=3").await;
        assert_eq!(s3, StatusCode::OK);
        assert!(cli_dietpi.contains("Inherited from Linux servers"));
        assert!(!cli_dietpi.contains("Overridden on Charon"));

        // Invalid scope/target falls back safely to Server Defaults
        let (s4, _, fallback) = get_page("/settings?scope=group&target=DoesNotExist").await;
        assert_eq!(s4, StatusCode::OK);
        assert!(fallback.contains("Server-Wide Defaults"));
    }

    #[test]
    fn parses_insecure_tls_env_flag_and_builds_client() {
        assert!(!parse_env_bool(None));
        assert!(!parse_env_bool(Some("")));
        assert!(!parse_env_bool(Some("0")));
        assert!(!parse_env_bool(Some("false")));
        assert!(parse_env_bool(Some("1")));
        assert!(parse_env_bool(Some("true")));
        assert!(parse_env_bool(Some("YES")));

        let c = create_client_with_options(
            "https://backup.local:55414",
            ServerApiVersion::V2_5,
            ClientOptions { insecure_tls: true },
        );
        assert_eq!(c.base_url(), "https://backup.local:55414");
    }

    #[tokio::test]
    async fn restore_suite_covers_top_folder_subfolder_file_zip_and_original_destination() {
        // 1. UI exposes snapshot history switcher + both .ZIP and Restore to Client at every level
        let (st, _, html) = get_page("/clients/3?tab=backups&backup=43&path=dietpi_boot").await;
        assert_eq!(st, StatusCode::OK);
        assert!(html.contains("data-snapshot-switcher"));
        assert!(html.contains("Download .ZIP"));
        assert!(html.contains("Restore to Client"));
        assert!(html.contains("dietpi_boot/func"));
        assert!(html.contains("dietpi-config"));

        // Helper for POST form submission
        let post_restore = |uri: &str, body: &str| {
            let uri = uri.to_string();
            let body = body.to_string();
            async move {
                let app = build_app(Arc::new(AppState::mock_only()));
                let res = app
                    .oneshot(
                        Request::builder()
                            .method(Method::POST)
                            .uri(uri)
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = res.status();
                let loc = res
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                (status, loc)
            }
        };

        // 2. Restore whole top-level folder from root stays at root (does not navigate deeper)
        let (s_top, loc_top) = post_restore(
            "/clients/3/restore",
            "backup_id=50&path=dietpi_boot&return_path=&is_dir=true&mode=original",
        )
        .await;
        assert_eq!(s_top, StatusCode::SEE_OTHER);
        assert!(!loc_top.contains("&path=dietpi_boot"));
        assert!(loc_top.contains("restored_path=dietpi_boot&restore=mock"));

        let (s_top_zip, hdrs_top_zip, _) =
            get_page("/clients/3/download?backup=50&path=dietpi_boot&zip=1").await;
        assert_eq!(s_top_zip, StatusCode::OK);
        assert_eq!(hdrs_top_zip.get(header::CONTENT_TYPE).unwrap(), "application/zip");
        assert!(hdrs_top_zip
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("dietpi_boot_backup_50.zip"));

        // 3. Restore sub-level folder from parent stays in parent folder
        let (s_sub, loc_sub) = post_restore(
            "/clients/3/restore",
            "backup_id=43&path=dietpi_boot/func&return_path=dietpi_boot&is_dir=true&mode=original",
        )
        .await;
        assert_eq!(s_sub, StatusCode::SEE_OTHER);
        assert!(loc_sub.contains("&path=dietpi_boot&restored_path=dietpi_boot/func&restore=mock"));

        let (s_sub_zip, hdrs_sub_zip, _) =
            get_page("/clients/3/download?backup=43&path=dietpi_boot/func&zip=1").await;
        assert_eq!(s_sub_zip, StatusCode::OK);
        assert!(hdrs_sub_zip
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("func_backup_43.zip"));

        // 4. Restore individual file stays in parent folder (does not navigate into file)
        let (s_file, loc_file) = post_restore(
            "/clients/3/restore",
            "backup_id=50&path=dietpi_boot/dietpi-config&return_path=dietpi_boot&is_dir=false&mode=original",
        )
        .await;
        assert_eq!(s_file, StatusCode::SEE_OTHER);
        assert!(loc_file.contains("&path=dietpi_boot&restored_path=dietpi_boot/dietpi-config&restore=mock"));

        let (s_raw, hdrs_raw, _) =
            get_page("/clients/3/download?backup=50&path=dietpi_boot/dietpi-config&zip=0").await;
        assert_eq!(s_raw, StatusCode::OK);
        assert_eq!(hdrs_raw.get(header::CONTENT_TYPE).unwrap(), "application/octet-stream");
        assert!(hdrs_raw
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("filename=\"dietpi-config\""));

        // 5. Offline client (Tartarus #2): push-restore rejected (409), .ZIP download still allowed (200)
        let (s_off, _) =
            post_restore("/clients/2/restore", "backup_id=56&path=Users&is_dir=true&mode=original").await;
        assert_eq!(s_off, StatusCode::CONFLICT);
        let (s_off_zip, _, _) = get_page("/clients/2/download?backup=56&path=Users&zip=1").await;
        assert_eq!(s_off_zip, StatusCode::OK);

        // 6. Cross-client backup IDOR blocked (Charon #1 cannot restore DietPi's snapshot #50)
        let (s_idor_post, _) =
            post_restore("/clients/1/restore", "backup_id=50&path=dietpi_boot&is_dir=true&mode=original").await;
        assert_eq!(s_idor_post, StatusCode::NOT_FOUND);
        let (s_idor_get, _, _) =
            get_page("/clients/1/download?backup=50&path=dietpi_boot&zip=1").await;
        assert_eq!(s_idor_get, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn clients_bulk_backup_supports_multi_select_all_types_and_skips_offline() {
        // Dashboard no longer has "Run fleet incremental"
        let (_, _, dash) = get_page("/").await;
        assert!(!dash.contains("Run fleet incremental"));

        // Clients page has select-all and all 4 backup type controls
        let (st, _, clients_html) = get_page("/clients").await;
        assert_eq!(st, StatusCode::OK);
        assert!(clients_html.contains("id=\"select-all-clients\""));
        assert!(clients_html.contains("value=\"incr_file\""));
        assert!(clients_html.contains("value=\"full_file\""));
        assert!(clients_html.contains("value=\"incr_image\""));
        assert!(clients_html.contains("value=\"full_image\""));

        let post_bulk = |body: &str| {
            let body = body.to_string();
            async move {
                let app = build_app(Arc::new(AppState::mock_only()));
                let res = app
                    .oneshot(
                        Request::builder()
                            .method(Method::POST)
                            .uri("/clients/bulk-backup")
                            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                            .body(Body::from(body))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let status = res.status();
                let loc = res
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                (status, loc)
            }
        };

        // DietPi (3, online) + Naiad (4, online) + Tartarus (2, offline) + Charon (1, busy)
        let (s1, loc1) = post_bulk("backup_type=full_file&client_ids=3&client_ids=4&client_ids=2&client_ids=1").await;
        assert_eq!(s1, StatusCode::SEE_OTHER);
        assert!(loc1.contains("btype=full_file&count=2&skipped=2"));

        // Empty selection rejected with 400
        let (s_empty, _) = post_bulk("backup_type=incr_file").await;
        assert_eq!(s_empty, StatusCode::BAD_REQUEST);

        // Invalid backup_type rejected with 400
        let (s_bad, _) = post_bulk("backup_type=bogus&client_ids=3").await;
        assert_eq!(s_bad, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn styled_404_and_static_asset_caching() {
        let (status, _, body) = get_page("/clients/999").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body.contains("Client Not Found"));
        assert!(body.contains("Go to Dashboard"));

        let (st_status, headers, js) = get_page("/static/js/core.js").await;
        assert_eq!(st_status, StatusCode::OK);
        let etag = headers.get(header::ETAG).unwrap().to_str().unwrap().to_string();
        assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-cache");
        assert!(js.contains("UrUICore"));

        // Verify ETag revalidation returns 304 Not Modified
        let app = build_app(Arc::new(AppState::mock_only()));
        let res304 = app
            .oneshot(
                Request::builder()
                    .uri("/static/js/core.js")
                    .header(header::IF_NONE_MATCH, etag)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res304.status(), StatusCode::NOT_MODIFIED);
    }

    #[tokio::test]
    async fn csrf_guard_rejects_cross_site_posts() {
        let app = build_app(Arc::new(AppState::mock_only()));
        let res = app
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings")
                    .header("sec-fetch-site", "cross-site")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("_scope=server&max_sim_backups=4"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn end_to_end_live_workflow_login_hydrate_mutate_expiry_and_logout() {
        use serde_json::json;
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Deserialize)]
        struct ActionQ {
            a: String,
        }

        let expire_upstream = Arc::new(AtomicBool::new(false));
        let expire_flag = expire_upstream.clone();
        let recorded_actions: Arc<std::sync::Mutex<Vec<(String, HashMap<String, String>)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded_ref = recorded_actions.clone();

        // Spawn fake UrBackup 2.5.39 server expecting form-urlencoded POST bodies
        let upstream = Router::new().route(
            "/x",
            post(move |Query(q): Query<ActionQ>, Form(body): Form<HashMap<String, String>>| {
                let recorded = recorded_ref.clone();
                let expire = expire_flag.clone();
                async move {
                    recorded.lock().unwrap().push((q.a.clone(), body.clone()));
                    if q.a == "salt" {
                        return axum::Json(json!({
                            "ses": "live_ses_init",
                            "salt": "livesalt",
                            "rnd": "livernd",
                            "pbkdf2_rounds": 100
                        }));
                    }
                    if q.a == "login" {
                        let expected = api::v2_5::auth::compute_login_hash(
                            "topsecret",
                            "livesalt",
                            "livernd",
                            Some(100),
                        );
                        let ok = body.get("password").map(|s| s.as_str()) == Some(expected.as_str());
                        return axum::Json(json!({ "success": ok, "ses": "live_ses_ok" }));
                    }
                    if expire.load(Ordering::SeqCst)
                        || body.get("ses").map(|s| s.as_str()) != Some("live_ses_ok")
                    {
                        return axum::Json(json!({ "error": 1 }));
                    }
                    match q.a.as_str() {
                        "status" => axum::Json(json!({
                            "status": [{
                                "id": 1, "name": "LiveCharon", "groupname": "Windows",
                                "ip": "100.64.0.14", "online": 1, "lastseen": 1766503140,
                                "lastbackup": 1766320200, "file_ok": 1, "image_disabled": 1,
                                "os_simple": "Windows", "os_version_string": "Win 11",
                                "client_version_string": "2.5.32"
                            }],
                            "admin": 1, "allow_add_client": 1, "remove_client": 1,
                            "server_identity": "#LIVEID", "server_pubkey": "LIVEPUBKEY"
                        })),
                        "progress" => axum::Json(json!({
                            "progress": [{
                                "id": 88, "clientid": 1, "name": "LiveCharon", "action": 1,
                                "pcdone": 42, "done_bytes": 500000000, "total_bytes": 1200000000,
                                "eta_ms": 180000, "details": "Users"
                            }],
                            "lastacts": []
                        })),
                        "usage" => axum::Json(json!({
                            "usage": [{"id": 1, "name": "LiveCharon", "files": 85813442969_i64, "images": 0, "used": 85813442969_i64}]
                        })),
                        "usagegraph" => axum::Json(json!({
                            "data": [{"xlabel": "Dec 22", "data": 78.0}, {"xlabel": "Dec 23", "data": 79.9}]
                        })),
                        "logs" => {
                            if body.contains_key("logid") {
                                axum::Json(json!({
                                    "log": {"id": 501, "data": "0-1000-Start\n2-1001-Live disk error\n"}
                                }))
                            } else {
                                axum::Json(json!({
                                    "logs": [{"id": 501, "clientid": 1, "name": "LiveCharon", "time": 1766493360, "errors": 1, "warnings": 0, "image": 0, "incremental": 1}]
                                }))
                            }
                        }
                        "backups" => {
                            if body.get("sa").map(|s| s.as_str()) == Some("files") {
                                axum::Json(json!({
                                    "files": [{"name": "live_docs", "dir": true, "size": 0, "lm": 1766400000}]
                                }))
                            } else {
                                axum::Json(json!({
                                    "backups": [{"id": 41, "backuptime": 1766320200, "incremental": 1, "archived": 0, "disable_delete": 1, "size_bytes": 571020000}],
                                    "backup_images": []
                                }))
                            }
                        }
                        _ => axum::Json(json!({ "ok": true })),
                    }
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, upstream).await;
        });

        let api = create_client_with_options(
            format!("http://{addr}"),
            ServerApiVersion::V2_5,
            ClientOptions::default(),
        );
        let state = Arc::new(AppState::configure(Some(api), 1800, true));
        let app = build_app(state);

        // 1. Unauthenticated request redirects to /login
        let r_unauth = app
            .clone()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(r_unauth.status(), StatusCode::SEE_OTHER);
        assert_eq!(r_unauth.headers().get(header::LOCATION).unwrap(), "/login");

        // 2. Wrong password returns 401
        let r_bad_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("username=admin&password=wrong"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bad_login.status(), StatusCode::UNAUTHORIZED);

        // 3. Valid login returns 303 + HttpOnly Secure cookie
        let r_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("username=admin&password=topsecret"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_login.status(), StatusCode::SEE_OTHER);
        let set_cookie = r_login
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("; Secure"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_string();

        // 4. Authenticated live views hydrate real upstream data
        let r_dash = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_dash.status(), StatusCode::OK);
        let dash_html = String::from_utf8_lossy(
            &r_dash.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        assert!(dash_html.contains("LiveCharon"));
        assert!(dash_html.contains("LIVE"));
        assert!(dash_html.contains("Sign out"));

        let r_bkp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/clients/1?tab=backups")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bkp.status(), StatusCode::OK);
        let bkp_html = String::from_utf8_lossy(
            &r_bkp.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        assert!(bkp_html.contains("live_docs"));

        let r_log = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/logs/inspector?log=501&level=error")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_log.status(), StatusCode::OK);
        let log_html = String::from_utf8_lossy(
            &r_log.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        assert!(log_html.contains("Live disk error"));

        // 5. Live POST /settings saves to upstream and redirects to ?saved=ok
        let r_save = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings")
                    .header(header::COOKIE, &cookie_pair)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("_scope=server&_target=&max_sim_backups=3"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_save.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            r_save.headers().get(header::LOCATION).unwrap(),
            "/settings?saved=ok"
        );

        // 6. Live GET /clients/1/download redirects to upstream UrBackup download URL
        let r_dl = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/clients/1/download?backup=41&path=live_docs&zip=1")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_dl.status(), StatusCode::TEMPORARY_REDIRECT);
        let dl_loc = r_dl.headers().get(header::LOCATION).unwrap().to_str().unwrap();
        assert!(dl_loc.contains("a=download&clientid=1&backupid=41&path=live_docs&zip=1&ses=live_ses_ok"));

        // 7. Upstream SessionExpired evicts local session and redirects to /login
        expire_upstream.store(true, Ordering::SeqCst);
        let r_exp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::COOKIE, &cookie_pair)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_exp.status(), StatusCode::SEE_OTHER);
        assert_eq!(r_exp.headers().get(header::LOCATION).unwrap(), "/login");
        assert!(r_exp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("Max-Age=0"));
    }
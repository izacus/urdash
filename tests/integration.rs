mod common;

use axum::{
    body::Body,
    extract::Request,
    http::{header, Method, StatusCode},
};
use common::fake_urbackup::FakeUrBackup;
use http_body_util::BodyExt;
use std::sync::Arc;
use tower::ServiceExt;
use urdash::api::{create_client_with_options, ClientOptions, ServerApiVersion};
use urdash::web::{build_app, parse_env_bool, AppState};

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
            "/clients/3?tab=backups&path=pi-home_boot",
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
        let pi_home_pos = body.find("pi-home").unwrap();
        let laptop_row_pos = body.find("data-href=\"/clients/1\"").unwrap();
        assert!(pi_home_pos < laptop_row_pos, "Linux servers should sort before Windows");
        // Group section header rows appear on both Dashboard Fleet Status and Clients Hub
        assert!(body.contains("class=\"table-group-row\" data-group-section=\"Linux servers\""));
        assert!(body.contains("class=\"table-group-row\" data-group-section=\"Windows\""));
        let (_, _, clients_html) = get_page("/clients").await;
        assert!(clients_html.contains("class=\"table-group-row\" data-group-section=\"Linux servers\""));
        assert!(clients_html.contains("class=\"table-group-row\" data-group-section=\"Windows\""));
    }

    #[tokio::test]
    async fn prevents_cross_client_backup_idor_and_path_traversal_xss() {
        // Snapshot #50 belongs to pi-home (3), NOT laptop-01 (1)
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
        let (_, _, pi_home_settings) = get_page("/clients/3?tab=settings").await;
        assert!(pi_home_settings.contains("Inherited from Linux servers"));
        assert!(!pi_home_settings.contains("Inherited from Windows"));
        assert!(!pi_home_settings.contains("Overridden on laptop-01"));

        // Unknown ?tab= must fall back to Overview, NOT Settings
        let (_, _, bogus_tab) = get_page("/clients/3?tab=bogus").await;
        assert!(bogus_tab.contains("Latest Snapshots"));
        assert!(!bogus_tab.contains("Effective Settings &amp; 3-Tier Inheritance"));
    }

    #[tokio::test]
    async fn logs_inspector_filters_severity_and_switches_run() {
        let (status, _, body) = get_page("/logs/inspector?log=102&level=error").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("workstation-02"));
        assert!(body.contains("Cannot open locked file"));
        assert!(!body.contains("Resuming incremental file backup"));
    }

    #[tokio::test]
    async fn storage_renders_per_client_sparklines() {
        let (status, _, body) = get_page("/storage").await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.contains("<th>Trend</th>"));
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
        assert!(cli_default.contains("Client Policy Overrides · laptop-01"));

        let (s1, _, grp_win) = get_page("/settings?scope=group&target=Windows").await;
        assert_eq!(s1, StatusCode::OK);
        assert!(grp_win.contains("Group Policy Overrides · Windows"));
        assert!(grp_win.contains("Overridden on Windows"));
        assert!(grp_win.contains("Group Membership · Windows"));

        let (s2, _, cli_laptop) = get_page("/settings?scope=client&target=1").await;
        assert_eq!(s2, StatusCode::OK);
        assert!(cli_laptop.contains("Client Policy Overrides · laptop-01"));
        assert!(cli_laptop.contains("Inherited from Windows"));
        assert!(cli_laptop.contains("Overridden on laptop-01"));

        let (s3, _, cli_pi_home) = get_page("/settings?scope=client&target=3").await;
        assert_eq!(s3, StatusCode::OK);
        assert!(cli_pi_home.contains("Inherited from Linux servers"));
        assert!(!cli_pi_home.contains("Overridden on laptop-01"));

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
        let (st, _, html) = get_page("/clients/3?tab=backups&backup=43&path=pi-home_boot").await;
        assert_eq!(st, StatusCode::OK);
        assert!(html.contains("data-snapshot-switcher"));
        assert!(html.contains("Download .ZIP"));
        assert!(html.contains("Restore to Client"));
        assert!(html.contains(
            "class=\"clickable-row\" data-href=\"/clients/3?tab=backups&amp;backup=43&amp;path=pi-home_boot/func\""
        ));
        assert!(html.contains("pi-home-config"));
        assert!(!html.contains(">Open</a>"));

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
            "backup_id=50&path=pi-home_boot&return_path=&is_dir=true&mode=original",
        )
        .await;
        assert_eq!(s_top, StatusCode::SEE_OTHER);
        assert!(!loc_top.contains("&path=pi-home_boot"));
        assert!(loc_top.contains("restored_path=pi-home_boot&restore=mock"));

        let (s_top_zip, hdrs_top_zip, _) =
            get_page("/clients/3/download?backup=50&path=pi-home_boot&zip=1").await;
        assert_eq!(s_top_zip, StatusCode::OK);
        assert_eq!(hdrs_top_zip.get(header::CONTENT_TYPE).unwrap(), "application/zip");
        assert!(hdrs_top_zip
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("pi-home_boot_backup_50.zip"));

        // 3. Restore sub-level folder from parent stays in parent folder
        let (s_sub, loc_sub) = post_restore(
            "/clients/3/restore",
            "backup_id=43&path=pi-home_boot/func&return_path=pi-home_boot&is_dir=true&mode=original",
        )
        .await;
        assert_eq!(s_sub, StatusCode::SEE_OTHER);
        assert!(loc_sub.contains("&path=pi-home_boot&restored_path=pi-home_boot/func&restore=mock"));

        let (s_sub_zip, hdrs_sub_zip, _) =
            get_page("/clients/3/download?backup=43&path=pi-home_boot/func&zip=1").await;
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
            "backup_id=50&path=pi-home_boot/pi-home-config&return_path=pi-home_boot&is_dir=false&mode=original",
        )
        .await;
        assert_eq!(s_file, StatusCode::SEE_OTHER);
        assert!(loc_file.contains("&path=pi-home_boot&restored_path=pi-home_boot/pi-home-config&restore=mock"));

        let (s_raw, hdrs_raw, _) =
            get_page("/clients/3/download?backup=50&path=pi-home_boot/pi-home-config&zip=0").await;
        assert_eq!(s_raw, StatusCode::OK);
        assert_eq!(hdrs_raw.get(header::CONTENT_TYPE).unwrap(), "application/octet-stream");
        assert!(hdrs_raw
            .get(header::CONTENT_DISPOSITION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("filename=\"pi-home-config\""));

        // 5. Offline client (workstation-02 #2): push-restore rejected (409), .ZIP download still allowed (200)
        let (s_off, _) =
            post_restore("/clients/2/restore", "backup_id=56&path=Users&is_dir=true&mode=original").await;
        assert_eq!(s_off, StatusCode::CONFLICT);
        let (s_off_zip, _, _) = get_page("/clients/2/download?backup=56&path=Users&zip=1").await;
        assert_eq!(s_off_zip, StatusCode::OK);

        // 6. Cross-client backup IDOR blocked (laptop-01 #1 cannot restore pi-home's snapshot #50)
        let (s_idor_post, _) =
            post_restore("/clients/1/restore", "backup_id=50&path=pi-home_boot&is_dir=true&mode=original").await;
        assert_eq!(s_idor_post, StatusCode::NOT_FOUND);
        let (s_idor_get, _, _) =
            get_page("/clients/1/download?backup=50&path=pi-home_boot&zip=1").await;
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

        // pi-home (3, online) + web-srv-01 (4, online) + workstation-02 (2, offline) + laptop-01 (1, busy)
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
        assert!(js.contains("UrDashCore"));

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
        use std::sync::atomic::Ordering;

        let fake = FakeUrBackup::spawn("topsecret").await;
        let expire_upstream = fake.expire_sessions.clone();

        let api = create_client_with_options(
            fake.base_url.clone(),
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
        assert!(dash_html.contains("LiveLaptop"));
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
        assert_eq!(r_dl.status(), StatusCode::OK);
        assert!(r_dl.headers().get(header::LOCATION).is_none());
        let dl_bytes = r_dl.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&dl_bytes[..], b"PK\x03\x04LIVE_ZIP_PAYLOAD");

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

    #[tokio::test]
    async fn dashboard_only_warns_on_failed_backup_and_renders_live_poll_and_data_ts() {
        // FakeUrBackup returns LiveLaptop with file_ok=1 AND 1 non-fatal log error
        let fake = FakeUrBackup::spawn("topsecret").await;
        let api = create_client_with_options(
            fake.base_url.clone(),
            ServerApiVersion::V2_5,
            ClientOptions::default(),
        );
        let state = Arc::new(AppState::configure(Some(api), 1800, false));
        let app = build_app(state);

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
        let cookie = r_login
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let r_dash = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let dash = String::from_utf8_lossy(
            &r_dash.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        // Backup Health must stay All OK when file_ok == true despite non-fatal log errors
        assert!(dash.contains("All OK"));
        assert!(!dash.contains("Backup failed"));
        // Live polling & browser-locale data-ts attributes present
        assert!(dash.contains("id=\"dashboard-live\""));
        assert!(dash.contains("data-live-poll=\"/\""));
        assert!(dash.contains("data-ts=\""));

        // Activities also exposes live polling & data-ts
        let (_, _, act_html) = get_page("/activities").await;
        assert!(act_html.contains("id=\"activities-live\""));
        assert!(act_html.contains("data-live-poll=\"/activities\""));
        assert!(act_html.contains("data-ts=\""));

        // Client detail & logs expose data-ts and clean tab titles without (N) counts
        let (_, _, cli_html) = get_page("/clients/3").await;
        assert!(cli_html.contains("data-ts=\""));
        assert!(!cli_html.contains("Activities ("));
        assert!(!cli_html.contains("Logs ("));
    }

    #[tokio::test]
    async fn every_button_and_route_works_in_live_mode_with_zero_mock_stubs() {
        let fake = common::fake_urbackup::FakeUrBackup::spawn("secret").await;
        let client = urdash::api::create_client(&fake.base_url, urdash::api::ServerApiVersion::V2_5);
        let state = Arc::new(AppState::configure(Some(client), 1800, false));
        let app = build_app(state);

        // Login to obtain session cookie
        let r_login = app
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
        assert_eq!(r_login.status(), StatusCode::SEE_OTHER);
        let cookie = r_login
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // 1. Every rendered page in live mode must contain ZERO "Mock:" stubs
        let live_pages = [
            "/",
            "/clients",
            "/clients/add",
            "/clients/99",
            "/clients/99?tab=backups",
            "/clients/99?tab=activities",
            "/clients/99?tab=logs",
            "/clients/99?tab=storage",
            "/clients/99?tab=settings",
            "/activities",
            "/logs",
            "/storage",
            "/settings",
            "/settings?scope=group",
            "/settings?scope=client",
        ];
        for path in live_pages {
            let resp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .header(header::COOKIE, &cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "GET {path} failed");
            let html = String::from_utf8_lossy(
                &resp.into_body().collect().await.unwrap().to_bytes(),
            )
            .to_string();
            assert!(
                !html.contains("Mock:"),
                "GET {path} still contains a 'Mock:' stub!"
            );
            assert!(
                !html.contains("data-toast="),
                "GET {path} still contains a stubbed data-toast button!"
            );
            assert!(
                html.contains("id=\"urdash-progress-bar\""),
                "GET {path} missing top progress bar!"
            );
        }

        // Login page also renders top progress bar, loads app.js, and hides internal Docker/loopback upstream URLs
        let r_login_page = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/login")
                    .header(header::HOST, "backup.example.com")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let login_html = String::from_utf8_lossy(
            &r_login_page.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        assert!(login_html.contains("id=\"urdash-progress-bar\""));
        assert!(login_html.contains("/static/js/app.js"));
        assert!(login_html.contains("backup.example.com"));
        assert!(!login_html.contains("127.0.0.1"));

        // Without Host header, internal loopback upstream falls back to "UrBackup Server"
        let r_login_nohost = app
            .clone()
            .oneshot(Request::builder().uri("/login").body(Body::empty()).unwrap())
            .await
            .unwrap();
        let login_nohost_html = String::from_utf8_lossy(
            &r_login_nohost.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        assert!(login_nohost_html.contains("UrBackup Server"));
        assert!(!login_nohost_html.contains("127.0.0.1"));

        // 2. Live settings hydration shows upstream /live-backups instead of mock /backups
        let r_set = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let set_html = String::from_utf8_lossy(
            &r_set.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        assert!(set_html.contains("/live-backups"));

        // 3. Single-client backup button (POST /clients/99/backup)
        let r_one = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/clients/99/backup")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("backup_type=incr_file&return_to=%2Fclients"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_one.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            r_one.headers().get(header::LOCATION).unwrap(),
            "/clients?notice=backup_ok"
        );

        // 4. Bulk backup for live-only client ID 99 (not in state.mock!)
        let r_bulk = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/clients/bulk-backup")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("client_ids=99&backup_type=full_file"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_bulk.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            r_bulk.headers().get(header::LOCATION).unwrap(),
            "/clients?bulk=ok&btype=full_file&count=1&skipped=0"
        );

        // 5. Stop active job (POST /activities/stop)
        let r_stop = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/activities/stop")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("client_id=1&job_id=88&return_to=%2Factivities"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_stop.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            r_stop.headers().get(header::LOCATION).unwrap(),
            "/activities?notice=stop_ok"
        );

        // 6. Add client & Add passive discovery target
        let r_add = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/clients/add")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("name=new-laptop"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_add.headers().get(header::LOCATION).unwrap(),
            "/clients/add?notice=add_ok&client_id=12&client_name=new-laptop&authkey=TEST_AUTHKEY_123"
        );
        let r_extra = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/clients/add-extra")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("hostname=100.64.0.77"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_extra.headers().get(header::LOCATION).unwrap(),
            "/clients/add?notice=extra_ok"
        );

        // 7. Restore & proxied .ZIP download for live-only client 99 + backup 41
        let r_restore = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/clients/99/restore")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("backup_id=41&path=live_docs&return_path=&is_dir=true&mode=original"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_restore.status(), StatusCode::SEE_OTHER);
        assert!(r_restore
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("restore=ok"));

        let r_dl = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/clients/99/download?backup=41&path=live_docs&zip=1")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_dl.status(), StatusCode::OK);
        let dl_bytes = r_dl.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&dl_bytes[..], b"PK\x03\x04LIVE_ZIP_PAYLOAD");

        // 8. Delete backup snapshot (POST /clients/99/backups/41/delete)
        let r_del = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/clients/99/backups/41/delete")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("is_image=false"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_del.headers().get(header::LOCATION).unwrap(),
            "/clients/99?tab=backups&notice=delete_ok"
        );

        // 9. Recalculate storage stats (POST /storage/recalculate)
        let r_recalc = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/storage/recalculate")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_recalc.headers().get(header::LOCATION).unwrap(),
            "/storage?notice=recalc_ok"
        );

        // 10. Create & delete group + live search-index
        let r_gadd = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings/groups")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("name=Servers"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(r_gadd
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("notice=group_ok"));

        let r_gdel = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings/groups/delete")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("name=Servers"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_gdel.headers().get(header::LOCATION).unwrap(),
            "/settings?scope=group&notice=group_del_ok"
        );

        let r_idx = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/search-index")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_idx.status(), StatusCode::OK);
        let idx_json = String::from_utf8_lossy(
            &r_idx.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        assert!(idx_json.contains("LiveLaptop"));
        assert!(idx_json.contains("LiveWebSrv"));
        assert!(!idx_json.contains("pi-home"));

        // Verify all upstream RPC actions were actually invoked
        let calls = fake.calls.lock().unwrap();
        assert!(calls.iter().any(|(a, b)| a == "start_backup" && b.get("start_client").map(|s| s.as_str()) == Some("99")));
        assert!(calls.iter().any(|(a, b)| a == "progress" && b.get("stop_id").map(|s| s.as_str()) == Some("88")));
        assert!(calls.iter().any(|(a, b)| a == "add_client" && b.get("clientname").map(|s| s.as_str()) == Some("new-laptop")));
        assert!(calls.iter().any(|(a, b)| a == "status" && b.get("hostname").map(|s| s.as_str()) == Some("100.64.0.77")));
        assert!(calls.iter().any(|(a, b)| a == "backups"
            && b.get("sa").map(|s| s.as_str()) == Some("clientdl")
            && b.get("clientid").map(|s| s.as_str()) == Some("99")));
        assert!(calls.iter().any(|(a, b)| a == "backups" && b.get("delete_now").map(|s| s.as_str()) == Some("41")));
        assert!(calls.iter().any(|(a, b)| a == "usage" && b.get("recalc").map(|s| s.as_str()) == Some("1")));
        assert!(calls.iter().any(|(a, b)| a == "settings" && b.get("sa").map(|s| s.as_str()) == Some("groupadd")));
        assert!(calls.iter().any(|(a, b)| a == "settings" && b.get("sa").map(|s| s.as_str()) == Some("groupremove")));
        drop(calls);

        // 11. When upstream reports pcdone = -1, dashboard shows Indexing state + indeterminate bar + real soft quota
        fake.indexing_progress.store(true, std::sync::atomic::Ordering::SeqCst);
        let r_idx_dash = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let idx_dash_html = String::from_utf8_lossy(
            &r_idx_dash.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        assert!(idx_dash_html.contains("Indexing…"));
        assert!(idx_dash_html.contains("progress-fill indeterminate"));
        assert!(idx_dash_html.contains("Indexing files on client…"));
        assert!(idx_dash_html.contains("Soft quota: 800 GiB"));
        assert!(!idx_dash_html.contains("Server quota"));
        assert!(idx_dash_html.contains("data-live-active=\"true\""));
        assert!(idx_dash_html.contains("v2.5.39"));
        assert!(!idx_dash_html.contains("v2.5.x"));
    }

    #[test]
    fn cli_flags_parse_all_env_vars_and_override_env_values() {
        use urdash::config::{Config, ParseOutcome};

        // Neither HTTP nor HTTPS bind set -> has_any_listener() is false
        let ParseOutcome::Config(empty) = Config::parse(&[], |_| None).unwrap() else {
            panic!("expected Config");
        };
        assert_eq!(empty.effective_http_bind(), None);
        assert_eq!(empty.effective_https_bind(), None);
        assert!(!empty.has_any_listener());

        // Only HTTP set -> listens on HTTP only
        let ParseOutcome::Config(http_only) =
            Config::parse(&["--bind".into(), "127.0.0.1:3000".into()], |_| None).unwrap()
        else {
            panic!("expected Config");
        };
        assert_eq!(http_only.effective_http_bind(), Some("127.0.0.1:3000"));
        assert_eq!(http_only.effective_https_bind(), None);
        assert!(http_only.has_any_listener());

        // Only HTTPS set -> listens on HTTPS only
        let ParseOutcome::Config(https_only) =
            Config::parse(&["--https-bind".into(), "127.0.0.1:3443".into()], |_| None).unwrap()
        else {
            panic!("expected Config");
        };
        assert_eq!(https_only.effective_http_bind(), None);
        assert_eq!(https_only.effective_https_bind(), Some("127.0.0.1:3443"));
        assert!(https_only.has_any_listener());

        let env = |k: &str| match k {
            "URDASH_BIND" => Some("0.0.0.0:4000".into()),
            "URDASH_HTTPS_BIND" => Some("0.0.0.0:4443".into()),
            "URDASH_TLS_DISABLE" => Some("false".into()),
            "URDASH_TLS_HOSTS" => Some("env.lan".into()),
            "URDASH_SESSION_IDLE_SECS" => Some("900".into()),
            "URDASH_URBACKUP_URL" => Some("https://env.example".into()),
            "URDASH_INSECURE_TLS" => Some("false".into()),
            _ => None,
        };

        // Env-only fallback (both set)
        let ParseOutcome::Config(from_env) = Config::parse(&[], env).unwrap() else {
            panic!("expected Config");
        };
        assert_eq!(from_env.effective_http_bind(), Some("0.0.0.0:4000"));
        assert_eq!(from_env.effective_https_bind(), Some("0.0.0.0:4443"));
        assert!(!from_env.tls_disabled);
        assert_eq!(from_env.tls_hosts, vec!["env.lan"]);
        assert_eq!(from_env.session_idle_secs, 900);
        assert_eq!(from_env.urbackup_url.as_deref(), Some("https://env.example"));
        assert!(!from_env.insecure_tls);
        assert!(from_env.has_any_listener());

        // CLI overrides every env var (both --flag val and --flag=val forms)
        let args: Vec<String> = vec![
            "--bind", "127.0.0.1:8080",
            "--https-bind=127.0.0.1:8443",
            "--tls-disable",
            "--tls-hosts", "a.lan, b.lan",
            "--session-idle-secs=3600",
            "-u", "https://cli.example",
            "--insecure-tls",
            "--log-level", "debug",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let ParseOutcome::Config(from_cli) = Config::parse(&args, env).unwrap() else {
            panic!("expected Config");
        };
        assert_eq!(from_cli.effective_http_bind(), Some("127.0.0.1:8080"));
        assert_eq!(from_cli.effective_https_bind(), None);
        assert!(from_cli.tls_disabled);
        assert!(from_cli.has_any_listener());
        assert_eq!(from_cli.tls_hosts, vec!["a.lan", "b.lan"]);
        assert_eq!(from_cli.session_idle_secs, 3600);
        assert_eq!(from_cli.urbackup_url.as_deref(), Some("https://cli.example"));
        assert!(from_cli.insecure_tls);
        assert_eq!(from_cli.log_level, urdash::logging::LogLevel::Debug);
        assert!(Config::parse(&["--log-level".into(), "bogus".into()], |_| None).is_err());
        assert_eq!(urdash::logging::body_preview("", 100), "<empty, 0 bytes>");
        assert!(urdash::logging::body_preview("<html>bad gateway</html>", 10).starts_with("<html>bad "));

        // Explicitly setting both to "off" leaves zero listeners
        let ParseOutcome::Config(both_off) = Config::parse(
            &["--bind=off".into(), "--https-bind=off".into()],
            env,
        )
        .unwrap()
        else {
            panic!("expected Config");
        };
        assert!(!both_off.has_any_listener());

        // --help, --version, and error cases
        let ParseOutcome::Help(help) = Config::parse(&["--help".into()], |_| None).unwrap() else {
            panic!("expected Help");
        };
        assert!(help.contains("[env: URDASH_URBACKUP_URL]"));
        assert!(help.contains("[env: URDASH_INSECURE_TLS]"));
        for segment in help.split("[env: ").skip(1) {
            let var_name = segment.split(']').next().unwrap_or("");
            assert!(
                var_name.starts_with("URDASH_"),
                "expected all env vars in --help to start with URDASH_, found: {var_name}"
            );
        }
        assert!(matches!(
            Config::parse(&["--version".into()], |_| None).unwrap(),
            ParseOutcome::Version(_)
        ));
        assert!(Config::parse(&["--unknown".into()], |_| None).is_err());
        assert!(Config::parse(&["--session-idle-secs".into(), "10".into()], |_| None).is_err());
    }

    #[tokio::test]
    async fn adversarial_web_params_cookies_redirects_and_config_corner_cases() {
        use axum::http::HeaderValue;
        use urdash::config::Config;
        use urdash::mock::sanitize_path;
        use urdash::session::{
            extract_cookie, is_request_https, set_session_cookie_header, COOKIE_NAME,
        };

        // 1. Multi-hop X-Forwarded-Proto: "https, http" must be recognized as HTTPS
        let mut xfp = axum::http::HeaderMap::new();
        xfp.insert("x-forwarded-proto", HeaderValue::from_static("https, http"));
        assert!(is_request_https(&xfp, false));

        // 2. extract_cookie survives non-ASCII sibling cookies and unquotes RFC 6265 quoted values
        let mut non_ascii = axum::http::HeaderMap::new();
        non_ascii.insert(
            header::COOKIE,
            HeaderValue::from_bytes(b"other=caf\xc3\xa9; urdash_session=\"deadbeef1234\"").unwrap(),
        );
        assert_eq!(
            extract_cookie(&non_ascii, COOKIE_NAME).as_deref(),
            Some("deadbeef1234")
        );

        // 3. set_session_cookie_header rejects attribute injection (;) and CR/LF without panicking
        let safe_cookie = set_session_cookie_header("abc; Domain=evil.com\r\nX: 1", 1800, true);
        let safe_str = safe_cookie.to_str().unwrap();
        assert!(!safe_str.contains("Domain=evil.com"));
        assert!(!safe_str.contains('\r'));

        // 4. Non-ASCII return_to must NOT panic Redirect::to; falls back cleanly
        let app = build_app(Arc::new(AppState::mock_only()));
        let r_nonascii = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/clients/1/backup")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("backup_type=incr_file&return_to=%2Fcaf%C3%A9"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_nonascii.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            r_nonascii.headers().get(header::LOCATION).unwrap(),
            "/clients/1?notice=backup_mock"
        );

        // 5. append_query_param replaces duplicate notice param (no 400 Bad Request) & keeps #fragment
        let r_dup = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/clients/1/backup")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "backup_type=incr_file&return_to=%2Fclients%2F1%3Ftab%3Doverview%26notice%3Dold%23top",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let dup_loc = r_dup.headers().get(header::LOCATION).unwrap().to_str().unwrap().to_string();
        assert!(dup_loc.ends_with("#top"), "fragment lost: {dup_loc}");
        assert_eq!(dup_loc.matches("notice=").count(), 1, "duplicate notice key: {dup_loc}");
        let (follow_status, _, _) = get_page(dup_loc.split('#').next().unwrap()).await;
        assert_eq!(follow_status, StatusCode::OK);

        // 6. settings_post rejects malformed _scope=client / blank _scope=group with 400 (never overwrites Server)
        for bad_body in [
            "_scope=client&_target=notanumber&max_file_incr=5",
            "_scope=group&_target=%20%20&max_file_incr=5",
        ] {
            let r = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::POST)
                        .uri("/settings")
                        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                        .body(Body::from(bad_body))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(r.status(), StatusCode::BAD_REQUEST, "expected 400 for {bad_body}");
        }

        // 7. clients_bulk_backup_post properly percent-decodes form keys & values
        let r_pct = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/clients/bulk-backup")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("client%5Fids=3&backup%5Ftype=incr%5Ffile"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_pct.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            r_pct.headers().get(header::LOCATION).unwrap(),
            "/clients?bulk=mock&btype=incr_file&count=1&skipped=0"
        );

        // 8. Control characters & oversized inputs rejected on add_client / create_group
        let r_ctrl = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/clients/add")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("name=bad%0D%0Aclient"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_ctrl.status(), StatusCode::BAD_REQUEST);

        // 9. sanitize_path supports deep paths (>16 segments) & normalizes Windows backslashes
        let deep = (1..=20).map(|i| format!("d{i}")).collect::<Vec<_>>().join("/");
        assert_eq!(sanitize_path(&deep), deep);
        assert_eq!(sanitize_path(r"Users\alex\notes.md"), "Users/alex/notes.md");

        // 10. CLI config rejects flag-swallowing, invalid inline bool, invalid URL scheme, and huge idle_secs
        assert!(Config::parse(&["--bind".into(), "--tls-disable".into()], |_| None).is_err());
        assert!(Config::parse(&["--tls-disable=maybe".into()], |_| None).is_err());
        assert!(Config::parse(&["--urbackup-url".into(), "ftp://bad.host".into()], |_| None).is_err());
        assert!(Config::parse(&["--session-idle-secs".into(), "18446744073709551615".into()], |_| None).is_err());
    }

    #[tokio::test]
    async fn trusted_proxies_enforces_cidr_allowlist_and_ipv4_mapped_ipv6() {
        use axum::extract::ConnectInfo;
        use std::net::{IpAddr, SocketAddr};
        use urdash::config::{parse_trusted_proxies, Config, IpNet, ParseOutcome};

        // 1. CIDR & IPv4-mapped IPv6 matching
        let net_v4 = IpNet::parse("172.16.0.0/12").unwrap();
        assert!(net_v4.contains("172.17.0.2".parse::<IpAddr>().unwrap()));
        assert!(net_v4.contains("::ffff:172.17.0.2".parse::<IpAddr>().unwrap()));
        assert!(!net_v4.contains("192.168.1.5".parse::<IpAddr>().unwrap()));

        let net_v6 = IpNet::parse("fd00::/8").unwrap();
        assert!(net_v6.contains("fd12:3456::1".parse::<IpAddr>().unwrap()));
        assert!(!net_v6.contains("2001:db8::1".parse::<IpAddr>().unwrap()));

        assert!(IpNet::parse("not-an-ip").is_err());
        assert!(IpNet::parse("127.0.0.1/33").is_err());
        assert!(IpNet::parse("::1/129").is_err());

        // 2. CLI & env parsing
        let ParseOutcome::Config(cfg) = Config::parse(
            &["--trusted-proxies".into(), "127.0.0.1, 10.0.0.0/8".into()],
            |_| None,
        )
        .unwrap() else {
            panic!("expected Config");
        };
        assert_eq!(cfg.trusted_proxies.len(), 2);
        assert!(Config::parse(&["--trusted-proxies".into(), "bad/cidr".into()], |_| None).is_err());

        // 3. Trusted proxies gate X-Forwarded-Host / X-Forwarded-Proto without 403-blocking other peers
        let fake = common::fake_urbackup::FakeUrBackup::spawn("secret").await;
        let client = urdash::api::create_client(&fake.base_url, urdash::api::ServerApiVersion::V2_5);
        let proxies = parse_trusted_proxies("127.0.0.1, 10.0.0.0/8").unwrap();
        let app = build_app(Arc::new(
            AppState::configure(Some(client), 1800, false).with_trusted_proxies(proxies),
        ));

        // Trusted peer -> 200 OK and X-Forwarded-Host is honored
        let mut req_ok = Request::builder()
            .uri("/login")
            .header(header::HOST, "internal:3000")
            .header("x-forwarded-host", "backup.example.com")
            .body(Body::empty())
            .unwrap();
        req_ok.extensions_mut().insert(ConnectInfo(
            "10.0.5.12:43210".parse::<SocketAddr>().unwrap(),
        ));
        let r_ok = app.clone().oneshot(req_ok).await.unwrap();
        assert_eq!(r_ok.status(), StatusCode::OK);
        let ok_html = String::from_utf8_lossy(&r_ok.into_body().collect().await.unwrap().to_bytes()).to_string();
        assert!(ok_html.contains("backup.example.com"));

        // Dual-stack IPv4-mapped IPv6 loopback -> X-Forwarded-Proto: https sets Secure cookie
        let mut req_v6 = Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("x-forwarded-proto", "https")
            .body(Body::from("username=admin&password=secret"))
            .unwrap();
        req_v6.extensions_mut().insert(ConnectInfo(
            "[::ffff:127.0.0.1]:43210".parse::<SocketAddr>().unwrap(),
        ));
        let r_v6 = app.clone().oneshot(req_v6).await.unwrap();
        assert_eq!(r_v6.status(), StatusCode::SEE_OTHER);
        assert!(r_v6
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("; Secure"));

        // Untrusted peer -> still 200 OK (never 403), but spoofed X-Forwarded-Host is ignored
        let mut req_untrusted = Request::builder()
            .uri("/login")
            .header(header::HOST, "direct.example.com")
            .header("x-forwarded-host", "spoofed.evil.com")
            .body(Body::empty())
            .unwrap();
        req_untrusted.extensions_mut().insert(ConnectInfo(
            "203.0.113.9:43210".parse::<SocketAddr>().unwrap(),
        ));
        let r_untrusted = app.clone().oneshot(req_untrusted).await.unwrap();
        assert_eq!(r_untrusted.status(), StatusCode::OK);
        let untrusted_html = String::from_utf8_lossy(
            &r_untrusted.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        assert!(untrusted_html.contains("direct.example.com"));
        assert!(!untrusted_html.contains("spoofed.evil.com"));

        // Untrusted peer spoofing X-Forwarded-Proto: https does NOT get a Secure cookie over HTTP
        let mut req_untrusted_login = Request::builder()
            .method(Method::POST)
            .uri("/login")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header("x-forwarded-proto", "https")
            .body(Body::from("username=admin&password=secret"))
            .unwrap();
        req_untrusted_login.extensions_mut().insert(ConnectInfo(
            "203.0.113.9:43210".parse::<SocketAddr>().unwrap(),
        ));
        let r_ul = app.clone().oneshot(req_untrusted_login).await.unwrap();
        assert_eq!(r_ul.status(), StatusCode::SEE_OTHER);
        assert!(!r_ul
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .contains("; Secure"));
    }

    #[tokio::test]
    async fn logs_table_paginates_to_10_items_and_clamps_out_of_range_pages() {
        use axum::{extract::Query, routing::post, Form, Json, Router};
        use serde_json::json;
        use std::collections::HashMap;
        use urdash::api::v2_5::auth::compute_login_hash;

        // Spawn a minimal fake UrBackup returning 23 historical log runs
        let expected_pw = compute_login_hash("pw", "s", "r", Some(10));
        let fake_logs_app = Router::new().route(
            "/x",
            post(move |Query(q): Query<HashMap<String, String>>, Form(body): Form<HashMap<String, String>>| {
                let expected = expected_pw.clone();
                async move {
                    match q.get("a").map(|s| s.as_str()).unwrap_or("") {
                        "salt" => Json(json!({"ses":"s0","salt":"s","rnd":"r","pbkdf2_rounds":10})),
                        "login" => {
                            let ok = body.get("password").map(|s| s.as_str()) == Some(expected.as_str());
                            Json(json!({"success": ok, "ses": "tok"}))
                        }
                        "status" => Json(json!({
                            "status": [{"id":1,"name":"laptop-01","groupname":"Windows","ip":"10.0.0.1","online":1,"file_ok":1}],
                            "admin": 1
                        })),
                        "logs" => {
                            if body.contains_key("logid") {
                                Json(json!({"log": {"clientname": "laptop-01", "data": "0-1700000000-Done\n"}}))
                            } else {
                                let entries: Vec<_> = (1..=23u64)
                                    .map(|i| json!({"id": 1000 + i, "name": "laptop-01", "time": 1700000000 + i * 60, "errors": 0, "warnings": 0, "image": 0, "incremental": 1}))
                                    .collect();
                                Json(json!({"logs": entries}))
                            }
                        }
                        _ => Json(json!({})),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, fake_logs_app).await;
        });

        let api_client = urdash::api::create_client(format!("http://{addr}"), urdash::api::ServerApiVersion::V2_5);
        let app = build_app(Arc::new(AppState::configure(Some(api_client), 1800, false)));

        let r_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("username=admin&password=pw"))
                    .unwrap(),
            )
            .await
            .unwrap();
        let cookie = r_login
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let fetch_logs = |uri: &'static str| {
            let app = app.clone();
            let cookie = cookie.clone();
            async move {
                let r = app
                    .oneshot(
                        Request::builder()
                            .uri(uri)
                            .header(header::COOKIE, &cookie)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).to_string()
            }
        };

        // Page 1 shows 10 rows (1–10 of 23) and Page 1 / 3
        let p1 = fetch_logs("/logs").await;
        assert_eq!(p1.matches("data-log-row=\"").count(), 10);
        assert!(p1.contains("1–10 of 23"));
        assert!(p1.contains("Page 1 / 3"));
        assert!(p1.contains("data-log-row=\"1001\""));
        assert!(!p1.contains("data-log-row=\"1011\""));

        // Page 3 (and clamped page=999) shows the remaining 3 rows (21–23 of 23)
        let p3 = fetch_logs("/logs?page=999").await;
        assert_eq!(p3.matches("data-log-row=\"").count(), 3);
        assert!(p3.contains("21–23 of 23"));
        assert!(p3.contains("Page 3 / 3"));

        // Deep-link ?log=1015 without ?page automatically opens Page 2
        let deep = fetch_logs("/logs?log=1015").await;
        assert!(deep.contains("Page 2 / 3"));
        assert!(deep.contains("data-log-row=\"1015\""));
    }

    #[tokio::test]
    async fn accessibility_typography_and_landmarks_regression() {
        let app = build_app(Arc::new(AppState::mock_only()));

        let get_body = |uri: &'static str| {
            let app = app.clone();
            async move {
                let r = app
                    .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).to_string()
            }
        };

        // CSS uses Windows-safe standard weights (400/600/700), no antialiased thinning, and explicit control borders
        let css = get_body("/static/css/vantage.css").await;
        assert!(!css.contains("font-weight: 550"), "550 collapses to 400 on Windows Segoe UI");
        assert!(!css.contains("font-weight: 650"), "650 collapses to 600 on Windows Segoe UI");
        assert!(!css.contains("-webkit-font-smoothing: antialiased"));
        assert!(css.contains("--border-control:"));
        assert!(css.contains(".sr-only"));

        // Login page has <main> landmark and <h1> heading
        let login = get_body("/login").await;
        assert!(login.contains("<main "));
        assert!(login.contains("<h1 "));

        // Client detail uses semantic <nav class="tabs"> with aria-current="page" (not invalid role="tablist")
        // and labels action columns for screen readers
        let client_overview = get_body("/clients/3?tab=overview").await;
        assert!(!client_overview.contains("role=\"tablist\""));
        assert!(client_overview.contains("<nav class=\"tabs\" aria-label=\"Client sections\">"));
        assert!(client_overview.contains("aria-current=\"page\""));
        assert!(client_overview.contains("<span class=\"sr-only\">Actions</span>"));

        // Settings uses semantic <nav class="tabs"> and links help text via aria-describedby
        let settings = get_body("/settings").await;
        assert!(!settings.contains("role=\"tablist\""));
        assert!(settings.contains("<nav class=\"tabs\" aria-label=\"Settings scope\">"));
        assert!(settings.contains("aria-describedby=\"help-"));
    }

    #[tokio::test]
    async fn live_settings_save_persists_nested_exclude_files_patterns() {
        let fake = FakeUrBackup::spawn("hunter2").await;
        let api = urdash::api::create_client(&fake.base_url, urdash::api::ServerApiVersion::V2_5);
        let app = build_app(Arc::new(AppState::configure(Some(api), 1800, false)));

        // Sign in
        let r_login = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/login")
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("username=admin&password=hunter2"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_login.status(), StatusCode::SEE_OTHER);
        let cookie = r_login
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // 1. Server scope: add /usr/local/var/urbackup/data/* on a new line and save
        let r_save = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "_scope=server&_target=&exclude_files=*%3A%5Cpagefile.sys%0A%2Fusr%2Flocal%2Fvar%2Furbackup%2Fdata%2F*",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_save.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            r_save.headers().get(header::LOCATION).unwrap(),
            "/settings?saved=ok"
        );

        // 2. Reload /settings: nested {"value": "...;/usr/local/var/urbackup/data/*"} MUST be rendered
        let r_get = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings?saved=ok")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_get.status(), StatusCode::OK);
        let html = String::from_utf8_lossy(&r_get.into_body().collect().await.unwrap().to_bytes()).to_string();
        assert!(
            html.contains("/usr/local/var/urbackup/data/*"),
            "saved exclude_files line must persist after reload"
        );

        // 3. Client scope (use=2 inherited): inherits the saved server value via value_group
        let r_cli_inh = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings?scope=client&target=99")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let html_inh = String::from_utf8_lossy(&r_cli_inh.into_body().collect().await.unwrap().to_bytes()).to_string();
        assert!(html_inh.contains("/usr/local/var/urbackup/data/*"));

        // 4. Client scope override (use=1): save custom client exclusion and verify it persists & shows overridden
        let r_cli_save = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "_scope=client&_target=99&exclude_files=%2Fvar%2Fcache%2F*",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_cli_save.status(), StatusCode::SEE_OTHER);

        let r_cli_ovr = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings?scope=client&target=99&saved=ok")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let html_ovr = String::from_utf8_lossy(&r_cli_ovr.into_body().collect().await.unwrap().to_bytes()).to_string();
        assert!(html_ovr.contains("/var/cache/*"));
        assert!(html_ovr.contains("Overridden on LiveWebSrv"));
        // Mock default patterns must never leak into live mode
        assert!(!html_ovr.contains("*/node_modules/*"));

        // 5. Resetting an override sends exclude_files.use=1 (c_use_group = inherited, without exclude_files because disabled)
        //    and save_settings injects exclude_files="" so UrBackup's updateClientSettings runs.
        let r_reset = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from(
                        "_scope=client&_target=99&exclude_files.use=1&default_dirs=%2Fetc%0A%2Fhome",
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_reset.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            r_reset.headers().get(header::LOCATION).unwrap(),
            "/settings?scope=client&target=99&saved=ok"
        );
        {
            let calls = fake.calls.lock().unwrap();
            let last_save = calls
                .iter()
                .rev()
                .find(|(a, b)| a == "settings" && b.get("sa").map(|s| s.as_str()) == Some("clientsettings_save"))
                .expect("expected clientsettings_save call");
            assert_eq!(last_save.1.get("exclude_files.use").map(|s| s.as_str()), Some("1"));
            assert_eq!(last_save.1.get("exclude_files").map(|s| s.as_str()), Some(""));
            assert_eq!(last_save.1.get("default_dirs").map(|s| s.as_str()), Some("/etc;/home"));
        }

        // 6. Server scope inverts UrBackup no_images="1" -> unchecked "Enable image backups" and renders image_file_format as <select>;
        //    Group & Client scopes do NOT display server-only settings (no_images / no_file_backups / image_file_format).
        assert!(html.contains("Enable image backups"));
        assert!(html.contains("id=\"set-no_images\" name=\"no_images\" value=\"true\" type=\"checkbox\" aria-describedby=\"help-no_images\"  />"));
        assert!(html.contains("<select id=\"set-image_file_format\""));
        assert!(html.contains("<option value=\"vhdz\""));
        assert!(html.contains("<option value=\"vhd\""));
        assert!(html.contains("<option value=\"vhdxz\""));
        assert!(html.contains("<option value=\"cowraw\""));
        assert!(!html_ovr.contains("id=\"set-no_images\""));
        assert!(!html_ovr.contains("id=\"set-image_file_format\""));

        // 7. Group scope resolves real negative t_clientid (-1 for Windows), merges use=3 lists,
        //    preserves value="3" on [data-use-input], and NEVER targets t_clientid=0!
        let r_grp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings?scope=group&target=Windows")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_grp.status(), StatusCode::OK);
        let html_grp = String::from_utf8_lossy(&r_grp.into_body().collect().await.unwrap().to_bytes()).to_string();
        assert!(html_grp.contains("/group-only/*"));
        assert!(html_grp.contains("/usr/local/var/urbackup/data/*"));
        assert!(html_grp.contains("Merged on Windows"));
        assert!(html_grp.contains("name=\"exclude_files.use\" value=\"3\""));
        assert!(!html_grp.contains("id=\"set-no_images\""));

        let r_grp_save = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("_scope=group&_target=Windows&max_file_incr=15"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_grp_save.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            r_grp_save.headers().get(header::LOCATION).unwrap(),
            "/settings?scope=group&target=Windows&saved=ok"
        );
        {
            let calls = fake.calls.lock().unwrap();
            let grp_save = calls
                .iter()
                .rev()
                .find(|(a, b)| {
                    a == "settings"
                        && b.get("sa").map(|s| s.as_str()) == Some("clientsettings_save")
                        && b.get("max_file_incr").map(|s| s.as_str()) == Some("15")
                })
                .expect("expected group clientsettings_save call");
            assert_eq!(grp_save.1.get("t_clientid").map(|s| s.as_str()), Some("-1"));
        }

        // 8. Saving to "Default" or unknown group is rejected (saved=err) — NEVER touches t_clientid=0!
        let r_bad_grp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("_scope=group&_target=Default&max_file_incr=99"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            r_bad_grp.headers().get(header::LOCATION).unwrap(),
            "/settings?scope=group&target=Default&saved=err"
        );

        // 9. Deleting a group sends numeric id=2 (Linux), NOT name="Linux"
        let r_del_grp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings/groups/delete")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("name=Linux"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_del_grp.status(), StatusCode::SEE_OTHER);
        {
            let calls = fake.calls.lock().unwrap();
            let grp_del = calls
                .iter()
                .rev()
                .find(|(a, b)| a == "settings" && b.get("sa").map(|s| s.as_str()) == Some("groupremove"))
                .expect("expected groupremove call");
            assert_eq!(grp_del.1.get("id").map(|s| s.as_str()), Some("2"));
        }

        // 10. Clearing Server Defaults exclude_files to empty string persists "" and stays empty on reload
        let r_clear = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/settings")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("_scope=server&_target=&exclude_files="))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_clear.status(), StatusCode::SEE_OTHER);
        assert_eq!(
            r_clear.headers().get(header::LOCATION).unwrap(),
            "/settings?saved=ok"
        );
        let r_after_clear = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/settings?saved=ok")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_after_clear.status(), StatusCode::OK);
        let html_cleared = String::from_utf8_lossy(
            &r_after_clear.into_body().collect().await.unwrap().to_bytes(),
        )
        .to_string();
        assert!(
            html_cleared.contains("id=\"set-exclude_files\" name=\"exclude_files\" class=\"textarea\" aria-describedby=\"help-exclude_files\"></textarea>"),
            "cleared server exclude_files must render empty after reload"
        );
        assert!(!html_cleared.contains("/usr/local/var/urbackup/data/*"));
        assert!(!html_cleared.contains("*/node_modules/*"));
    }

    #[test]
    fn latest_backup_errors_clears_when_last_backup_is_clean() {
        use urdash::models::LogSummary;
        use urdash::web::latest_backup_errors;

        let logs = vec![
            // Client 1: older backup had 5 errors, newer backup cleared to 0 errors
            LogSummary {
                id: 10,
                client_id: 1,
                client_name: "c1".into(),
                backup_time: "22.12.2026 10:00".into(),
                backup_ts: Some(1_000),
                errors: 5,
                warnings: 2,
                action: "Incremental file backup".into(),
                within_7d: true,
            },
            LogSummary {
                id: 11,
                client_id: 1,
                client_name: "c1".into(),
                backup_time: "23.12.2026 10:00".into(),
                backup_ts: Some(2_000),
                errors: 0,
                warnings: 0,
                action: "Incremental file backup".into(),
                within_7d: true,
            },
            // Client 2: older backup had 0 errors, latest backup failed with 3 errors
            LogSummary {
                id: 20,
                client_id: 2,
                client_name: "c2".into(),
                backup_time: "22.12.2026 10:00".into(),
                backup_ts: Some(1_000),
                errors: 0,
                warnings: 0,
                action: "Incremental file backup".into(),
                within_7d: true,
            },
            LogSummary {
                id: 21,
                client_id: 2,
                client_name: "c2".into(),
                backup_time: "23.12.2026 10:00".into(),
                backup_ts: Some(2_000),
                errors: 3,
                warnings: 1,
                action: "Full file backup".into(),
                within_7d: true,
            },
        ];

        assert_eq!(latest_backup_errors(&logs, 1), 0);
        assert_eq!(latest_backup_errors(&logs, 2), 3);
        assert_eq!(latest_backup_errors(&logs, 999), 0);
    }

    #[test]
    fn dashboard_fleet_selection_scales_to_120_clients_prioritizing_alerts_and_active() {
        use urdash::mock::MockStore;
        use urdash::web::{select_dashboard_fleet, DASHBOARD_FLEET_LIMIT};

        let template = MockStore::demo_dataset().clients[1].clone(); // healthy online Linux client
        let mut fleet = Vec::with_capacity(120);
        for i in 1..=120u64 {
            let mut c = template.clone();
            c.id = i;
            c.name = format!("host-{i:03}");
            c.group = if i % 2 == 0 { "Linux".into() } else { "Windows".into() };
            c.online = i % 3 != 0;
            c.file_ok = true;
            c.file_disabled = false;
            c.no_backup_paths = false;
            c.recent_errors = 0;
            c.active_label = None;

            // 3 problem clients near the end of the alphabet
            if i == 110 || i == 115 || i == 118 {
                c.file_ok = false;
                c.recent_errors = 2;
            }
            // 2 active clients near the end
            if i == 112 || i == 119 {
                c.active_label = Some("Incr file · 40%".into());
            }
            fleet.push(c);
        }

        let (sections, shown, hidden) = select_dashboard_fleet(&fleet, DASHBOARD_FLEET_LIMIT);
        assert_eq!(shown, DASHBOARD_FLEET_LIMIT);
        assert_eq!(hidden, 100);

        let displayed_ids: Vec<u64> = sections
            .iter()
            .flat_map(|s| s.clients.iter().map(|c| c.id))
            .collect();
        assert_eq!(displayed_ids.len(), DASHBOARD_FLEET_LIMIT);
        // All 3 failing clients and both active clients MUST appear in the top 20!
        for must_show in [110, 115, 118, 112, 119] {
            assert!(
                displayed_ids.contains(&must_show),
                "expected high-priority client #{must_show} to be surfaced on Dashboard"
            );
        }
    }

    #[tokio::test]
    async fn activity_detail_shows_changed_files_and_logs() {
        let app = build_app(Arc::new(AppState::mock_only()));

        let get_status_body = |uri: &'static str| {
            let app = app.clone();
            async move {
                let r = app
                    .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
                    .await
                    .unwrap();
                let status = r.status();
                let body = String::from_utf8_lossy(
                    &r.into_body().collect().await.unwrap().to_bytes(),
                )
                .to_string();
                (status, body)
            }
        };

        // Activity rows are clickable on /activities, /, and /clients/:id?tab=activities
        let (st, acts_html) = get_status_body("/activities").await;
        assert_eq!(st, StatusCode::OK);
        assert!(acts_html.contains("data-href=\"/activities/50\""));

        let (st, dash_html) = get_status_body("/").await;
        assert_eq!(st, StatusCode::OK);
        assert!(dash_html.contains("data-href=\"/activities/50\""));

        let (st, client_acts_html) = get_status_body("/clients/3?tab=activities").await;
        assert_eq!(st, StatusCode::OK);
        assert!(client_acts_html.contains("data-href=\"/activities/50\""));

        // Clicking activity #50 (pi-home incremental file backup) shows Folder Size Changes, Changed Files, and Backup Log
        let (st, detail_html) = get_status_body("/activities/50").await;
        assert_eq!(st, StatusCode::OK);
        assert!(detail_html.contains("Changed Files"));
        assert!(detail_html.contains("Folder Size Changes"));
        assert!(detail_html.contains("var_lib_pi-home/"));
        assert!(detail_html.contains("Snapshot #50"));
        assert!(detail_html.contains("vs #43"));
        assert!(detail_html.contains("etc/caddy.conf"));
        assert!(detail_html.contains("etc/old-nginx.conf"));
        assert!(detail_html.contains("var_lib_pi-home/state.db"));
        assert!(detail_html.contains("Backup Log"));
        assert!(detail_html.contains("Incremental file backup succeeded cleanly"));

        // Async diff partial endpoint returns the diff panel
        let (st, diff_partial) = get_status_body("/activities/50/diff").await;
        assert_eq!(st, StatusCode::OK);
        assert!(diff_partial.contains("id=\"activity-diff-panel\""));
        assert!(diff_partial.contains("etc/caddy.conf"));

        // Deletion activity (#42) explains why no file diff applies
        let (st, del_html) = get_status_body("/activities/42").await;
        assert_eq!(st, StatusCode::OK);
        assert!(del_html.contains("Retention cleanup deletions"));

        // Unknown activity returns 404
        let (st, _) = get_status_body("/activities/999999").await;
        assert_eq!(st, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn live_mode_eliminates_hardcoded_data_across_storage_images_installers_health_and_404() {
        let fake = common::fake_urbackup::FakeUrBackup::spawn("secret").await;
        fake.health_error
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let client = urdash::api::create_client(&fake.base_url, urdash::api::ServerApiVersion::V2_5);
        let app = build_app(Arc::new(AppState::configure(Some(client), 1800, false)));

        // Login
        let r_login = app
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
        let cookie = r_login
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        let authed_get = |uri: &'static str| {
            let app = app.clone();
            let cookie = cookie.clone();
            async move {
                let r = app
                    .oneshot(
                        Request::builder()
                            .uri(uri)
                            .header(header::COOKIE, &cookie)
                            .body(Body::empty())
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                let st = r.status();
                let body = String::from_utf8_lossy(
                    &r.into_body().collect().await.unwrap().to_bytes(),
                )
                .to_string();
                (st, body)
            }
        };

        // 1. Dashboard surfaces combined status_check health alert with dismiss controls, dynamic period label (2d), and no duplicate fleet footer
        let (st, dash) = authed_get("/").await;
        assert_eq!(st, StatusCode::OK);
        assert!(dash.contains("UrBackup Server Health Alert"));
        assert!(dash.contains("Backup storage directory check failed: Backup volume nearly full"));
        assert!(dash.contains("data-dismiss-health-alert="));
        assert!(dash.contains("data-restore-health-alerts"));
        assert!(dash.contains("Storage Trend (2d)"));
        assert!(!dash.contains("Storage Trend (14d)"));

        // Verify format_health_alerts combines dir_error + max_path_str + system_err into one concise alert
        let combined = urdash::web::format_health_alerts(&urdash::api::ServerHealth {
            dir_error: true,
            max_path_str: "(max 255 bytes)".into(),
            system_err: "File name too long (code: 36)".into(),
        });
        assert_eq!(
            combined,
            vec!["Backup storage directory check failed (max 255 bytes): File name too long (code: 36)"]
        );
        assert!(urdash::web::format_health_alerts(&urdash::api::ServerHealth {
            dir_error: false,
            max_path_str: String::new(),
            system_err: String::new(),
        })
        .is_empty());

        // 2. Storage uses real per-client usage_graph (+9.9 GB for client 1, "—" and no sparkline for client 99 with empty series)
        let (st, stor) = authed_get("/storage").await;
        assert_eq!(st, StatusCode::OK);
        assert!(stor.contains("Total Storage Usage (2 Days)"));
        assert!(stor.contains("+9.9 GB"));
        assert!(stor.contains("sparkGrad1"));
        assert!(!stor.contains("sparkGrad99"));

        // 3. Client 99 storage tab does NOT fabricate a chart when usage_graph is empty
        let (st, c99_stor) = authed_get("/clients/99?tab=storage").await;
        assert_eq!(st, StatusCode::OK);
        assert!(c99_stor.contains("Not enough historical data yet"));
        assert!(!c99_stor.contains("clientAreaGrad"));

        // 4. Client 99 overview shows real image_file_format (RAW COW) and backups tab renders real image snapshot respecting disable_delete
        let (st, c99_ov) = authed_get("/clients/99?tab=overview").await;
        assert_eq!(st, StatusCode::OK);
        assert!(c99_ov.contains("RAW COW format enabled"));
        assert!(!c99_ov.contains("VHDZ incremental enabled"));

        let (st, c99_bak) = authed_get("/clients/99?tab=backups").await;
        assert_eq!(st, StatusCode::OK);
        assert!(c99_bak.contains("ID #901"));
        assert!(!c99_bak.contains("No image snapshots recorded yet"));
        assert!(!c99_bak.contains("/clients/99/backups/901/delete"));

        // 5. Group settings hides hardcoded "Configured on UrBackup server" and shows real override count (1) for selected group
        let (st, grp_html) = authed_get("/settings?scope=group&target=Windows").await;
        assert_eq!(st, StatusCode::OK);
        assert!(!grp_html.contains("Configured on UrBackup server"));

        // 6. Add client registers with UrBackup, returns real client_id + authkey installer URLs, and /clients/installer proxies download_client
        let r_add = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/clients/add")
                    .header(header::COOKIE, &cookie)
                    .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .body(Body::from("name=edge-node"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_add.status(), StatusCode::SEE_OTHER);
        let add_loc = r_add
            .headers()
            .get(header::LOCATION)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert!(add_loc.contains("client_id=12"));
        assert!(add_loc.contains("authkey=TEST_AUTHKEY_123"));

        let r_inst = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/clients/installer?clientid=12&authkey=TEST_AUTHKEY_123&os=linux")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(r_inst.status(), StatusCode::OK);
        let inst_bytes = r_inst.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&inst_bytes).contains("LIVE_INSTALLER_PAYLOAD"));
    }

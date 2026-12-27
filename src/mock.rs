use crate::models::*;

#[derive(Debug, Clone)]
pub struct MockStore {
    pub overview: ServerOverview,
    pub clients: Vec<Client>,
    pub active_jobs: Vec<ActiveJob>,
    pub activities: Vec<ActivityItem>,
    pub snapshots: Vec<BackupSnapshot>,
    pub logs: Vec<LogSummary>,
    pub storage_series_day: Vec<StoragePoint>,
    pub groups: Vec<GroupInfo>,
    pub server_settings: Vec<SettingField>,
}

pub fn encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char);
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

pub fn sanitize_path(raw: &str) -> String {
    raw.replace('\\', "/")
        .split('/')
        .filter(|seg| {
            !seg.is_empty()
                && *seg != "."
                && *seg != ".."
                && !seg.chars().any(|c| c.is_control())
        })
        .take(64)
        .collect::<Vec<_>>()
        .join("/")
}

impl MockStore {
    pub fn demo_dataset() -> Self {
        let overview = ServerOverview {
            server_version: "2.5.39".into(),
            server_host: "backup.example.com".into(),
            server_identity: "#I04A9F2C81B7E6D55A19C04E2B8F71D3A".into(),
            server_pubkey_short: "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A…9f2e".into(),
            storage_path: "/backups".into(),
            quota_human: "1.0 TB".into(),
            used_human: "149.3 GB".into(),
            used_pct: 14.9,
            max_concurrent: 2,
            cleanup_window: "1-7/1-3 (Daily 01:00–03:00)".into(),
            file_backups_disabled: false,
            image_backups_disabled: true,
            image_file_format: "VHDZ".into(),
            health_alerts: Vec::new(),
            mock_mode: true,
        };

        let clients = vec![
            Client {
                id: 1,
                name: "laptop-01".into(),
                group: "Windows".into(),
                online: true,
                status_code: "incr_file".into(),
                last_seen: "23/12/26 15:19".into(),
                last_file_backup: "21/12/26 12:30".into(),
                last_image_backup: "Disabled".into(),
                file_ok: false,
                file_disabled: false,
                no_backup_paths: false,
                image_ok: false,
                image_disabled: true,
                ip: "100.64.0.14".into(),
                client_version: "2.5.32".into(),
                os_simple: "Windows".into(),
                os_version: "Windows 11 Workstation".into(),
                has_overrides: true,
                file_storage_bytes: 85_813_442_969,
                file_storage_human: "79.92 GB".into(),
                image_storage_bytes: 0,
                image_storage_human: "0 B".into(),
                storage_bytes: 85_813_442_969,
                storage_human: "79.92 GB".into(),
                storage_pct: 53.5,
                active_progress: Some(11),
                active_label: Some("Incr file · 11%".into()),
                recent_errors: 3,
            },
            Client {
                id: 3,
                name: "pi-home".into(),
                group: "Linux servers".into(),
                online: true,
                status_code: "ok".into(),
                last_seen: "23/12/26 15:19".into(),
                last_file_backup: "22/12/26 19:29".into(),
                last_image_backup: "Disabled".into(),
                file_ok: true,
                file_disabled: false,
                no_backup_paths: false,
                image_ok: false,
                image_disabled: true,
                ip: "100.64.0.21".into(),
                client_version: "2.5.31".into(),
                os_simple: "Linux".into(),
                os_version: "Debian 13 (trixie)".into(),
                has_overrides: false,
                file_storage_bytes: 3_951_369_912,
                file_storage_human: "3.68 GB".into(),
                image_storage_bytes: 0,
                image_storage_human: "0 B".into(),
                storage_bytes: 3_951_369_912,
                storage_human: "3.68 GB".into(),
                storage_pct: 2.5,
                active_progress: None,
                active_label: None,
                recent_errors: 0,
            },
            Client {
                id: 4,
                name: "web-srv-01".into(),
                group: "Linux servers".into(),
                online: true,
                status_code: "ok".into(),
                last_seen: "23/12/26 15:19".into(),
                last_file_backup: "22/12/26 19:48".into(),
                last_image_backup: "Disabled".into(),
                file_ok: true,
                file_disabled: false,
                no_backup_paths: false,
                image_ok: false,
                image_disabled: true,
                ip: "100.64.0.22".into(),
                client_version: "2.5.31".into(),
                os_simple: "Linux".into(),
                os_version: "Debian 13 (trixie) · 6.12-cloud-amd64".into(),
                has_overrides: true,
                file_storage_bytes: 6_506_875_781,
                file_storage_human: "6.06 GB".into(),
                image_storage_bytes: 0,
                image_storage_human: "0 B".into(),
                storage_bytes: 6_506_875_781,
                storage_human: "6.06 GB".into(),
                storage_pct: 4.1,
                active_progress: None,
                active_label: None,
                recent_errors: 0,
            },
            Client {
                id: 2,
                name: "workstation-02".into(),
                group: "Windows".into(),
                online: false,
                status_code: "offline".into(),
                last_seen: "23/12/26 14:14".into(),
                last_file_backup: "22/12/26 22:14".into(),
                last_image_backup: "Disabled".into(),
                file_ok: false,
                file_disabled: false,
                no_backup_paths: false,
                image_ok: false,
                image_disabled: true,
                ip: "100.64.0.18".into(),
                client_version: "2.5.32".into(),
                os_simple: "Windows".into(),
                os_version: "Windows 11 Desktop".into(),
                has_overrides: false,
                file_storage_bytes: 64_048_699_801,
                file_storage_human: "59.65 GB".into(),
                image_storage_bytes: 0,
                image_storage_human: "0 B".into(),
                storage_bytes: 64_048_699_801,
                storage_human: "59.65 GB".into(),
                storage_pct: 39.9,
                active_progress: None,
                active_label: None,
                recent_errors: 5,
            },
        ];

        // Mathematically consistent: 2.37 GB remaining @ 18.6 Mbit/s ≈ 17 min
        let active_jobs = vec![ActiveJob {
            id: 58,
            client_id: 1,
            client_name: "laptop-01".into(),
            action: "Incremental file backup".into(),
            details: "Users/alex".into(),
            percent: 11,
            indexing: false,
            done_human: "314.3 MB".into(),
            total_human: "2.68 GB".into(),
            eta: "17 min".into(),
            speed: "18.6 Mbit/s".into(),
            queue_files: 1,
        }];

        let activities = vec![
            ActivityItem {
                id: 57,
                client_id: 1,
                client_name: "laptop-01".into(),
                action: "Incremental file backup (failed)".into(),
                details: "Path too long (code 36)".into(),
                started_at: "23/12/26 12:28".into(),
                started_ts: Some(1_798_028_880),
                duration: "8 min".into(),
                duration_secs: 480,
                storage_delta: "0 B".into(),
                is_deletion: false,
                is_restore: false,
                is_image: false,
                is_incremental: true,
            },
            ActivityItem {
                id: 42,
                client_id: 2,
                client_name: "workstation-02".into(),
                action: "Deleting incremental file backup".into(),
                details: "Retention cleanup".into(),
                started_at: "23/12/26 01:03".into(),
                started_ts: Some(1_797_987_780),
                duration: "0 min".into(),
                duration_secs: 18,
                storage_delta: "-54.39 MB".into(),
                is_deletion: true,
                is_restore: false,
                is_image: false,
                is_incremental: true,
            },
            ActivityItem {
                id: 53,
                client_id: 2,
                client_name: "workstation-02".into(),
                action: "Deleting incremental file backup".into(),
                details: "Retention cleanup".into(),
                started_at: "23/12/26 01:03".into(),
                started_ts: Some(1_797_987_780),
                duration: "0 min".into(),
                duration_secs: 12,
                storage_delta: "-43.90 MB".into(),
                is_deletion: true,
                is_restore: false,
                is_image: false,
                is_incremental: true,
            },
            ActivityItem {
                id: 56,
                client_id: 2,
                client_name: "workstation-02".into(),
                action: "Resumed incremental file backup".into(),
                details: "Scheduled run".into(),
                started_at: "22/12/26 22:14".into(),
                started_ts: Some(1_797_977_640),
                duration: "3 min".into(),
                duration_secs: 180,
                storage_delta: "+120.67 MB".into(),
                is_deletion: false,
                is_restore: false,
                is_image: false,
                is_incremental: true,
            },
            ActivityItem {
                id: 52,
                client_id: 4,
                client_name: "web-srv-01".into(),
                action: "Incremental file backup".into(),
                details: "Scheduled run".into(),
                started_at: "22/12/26 19:48".into(),
                started_ts: Some(1_797_968_880),
                duration: "1 min".into(),
                duration_secs: 60,
                storage_delta: "+157.40 MB".into(),
                is_deletion: false,
                is_restore: false,
                is_image: false,
                is_incremental: true,
            },
            ActivityItem {
                id: 50,
                client_id: 3,
                client_name: "pi-home".into(),
                action: "Incremental file backup".into(),
                details: "Scheduled run".into(),
                started_at: "22/12/26 19:29".into(),
                started_ts: Some(1_797_967_740),
                duration: "1 min".into(),
                duration_secs: 60,
                storage_delta: "+267.29 MB".into(),
                is_deletion: false,
                is_restore: false,
                is_image: false,
                is_incremental: true,
            },
            ActivityItem {
                id: 41,
                client_id: 1,
                client_name: "laptop-01".into(),
                action: "Incremental file backup".into(),
                details: "Scheduled run".into(),
                started_at: "21/12/26 12:30".into(),
                started_ts: Some(1_797_856_200),
                duration: "8 min".into(),
                duration_secs: 480,
                storage_delta: "+571.02 MB".into(),
                is_deletion: false,
                is_restore: false,
                is_image: false,
                is_incremental: true,
            },
            ActivityItem {
                id: 38,
                client_id: 1,
                client_name: "laptop-01".into(),
                action: "Incremental file backup".into(),
                details: "Scheduled run".into(),
                started_at: "20/12/26 00:49".into(),
                started_ts: Some(1_797_727_740),
                duration: "10 min".into(),
                duration_secs: 600,
                storage_delta: "+1.35 GB".into(),
                is_deletion: false,
                is_restore: false,
                is_image: false,
                is_incremental: true,
            },
            ActivityItem {
                id: 2,
                client_id: 1,
                client_name: "laptop-01".into(),
                action: "File restore".into(),
                details: "Path: Users/alex/.gemini".into(),
                started_at: "18/12/26 23:02".into(),
                started_ts: Some(1_797_634_920),
                duration: "11 min".into(),
                duration_secs: 660,
                storage_delta: "—".into(),
                is_deletion: false,
                is_restore: true,
                is_image: false,
                is_incremental: false,
            },
            ActivityItem {
                id: 1,
                client_id: 1,
                client_name: "laptop-01".into(),
                action: "File restore".into(),
                details: "Path: Users/alex/.antigravity".into(),
                started_at: "18/12/26 23:02".into(),
                started_ts: Some(1_797_634_920),
                duration: "1 min".into(),
                duration_secs: 60,
                storage_delta: "—".into(),
                is_deletion: false,
                is_restore: true,
                is_image: false,
                is_incremental: false,
            },
        ];

        let snapshots = vec![
            // pi-home (ID 3)
            BackupSnapshot { id: 50, client_id: 3, backup_time: "22/12/26 19:29".into(), backup_ts: Some(1_797_967_740), kind: "file".into(), volume: "".into(), incremental: true, size_human: "267.29 MB".into(), archived: false, can_delete: false },
            BackupSnapshot { id: 43, client_id: 3, backup_time: "21/12/26 19:24".into(), backup_ts: Some(1_797_881_040), kind: "file".into(), volume: "".into(), incremental: true, size_human: "222.25 MB".into(), archived: false, can_delete: true },
            BackupSnapshot { id: 39, client_id: 3, backup_time: "20/12/26 19:22".into(), backup_ts: Some(1_797_794_520), kind: "file".into(), volume: "".into(), incremental: true, size_human: "212.32 MB".into(), archived: false, can_delete: true },
            BackupSnapshot { id: 21, client_id: 3, backup_time: "15/12/26 19:13".into(), backup_ts: Some(1_797_361_980), kind: "file".into(), volume: "".into(), incremental: false, size_human: "2.17 GB".into(), archived: true, can_delete: true },
            // laptop-01 (ID 1)
            BackupSnapshot { id: 41, client_id: 1, backup_time: "21/12/26 12:30".into(), backup_ts: Some(1_797_856_200), kind: "file".into(), volume: "".into(), incremental: true, size_human: "571.02 MB".into(), archived: false, can_delete: false },
            BackupSnapshot { id: 38, client_id: 1, backup_time: "20/12/26 00:49".into(), backup_ts: Some(1_797_727_740), kind: "file".into(), volume: "".into(), incremental: true, size_human: "1.35 GB".into(), archived: false, can_delete: true },
            BackupSnapshot { id: 19, client_id: 1, backup_time: "11/12/26 09:37".into(), backup_ts: Some(1_796_981_820), kind: "file".into(), volume: "".into(), incremental: false, size_human: "74.20 GB".into(), archived: true, can_delete: true },
            // web-srv-01 (ID 4)
            BackupSnapshot { id: 52, client_id: 4, backup_time: "22/12/26 19:48".into(), backup_ts: Some(1_797_968_880), kind: "file".into(), volume: "".into(), incremental: true, size_human: "157.40 MB".into(), archived: false, can_delete: false },
            BackupSnapshot { id: 24, client_id: 4, backup_time: "15/12/26 19:34".into(), backup_ts: Some(1_797_363_240), kind: "file".into(), volume: "".into(), incremental: false, size_human: "4.82 GB".into(), archived: false, can_delete: true },
            // workstation-02 (ID 2)
            BackupSnapshot { id: 56, client_id: 2, backup_time: "22/12/26 22:14".into(), backup_ts: Some(1_797_977_640), kind: "file".into(), volume: "".into(), incremental: true, size_human: "120.67 MB".into(), archived: false, can_delete: false },
            BackupSnapshot { id: 31, client_id: 2, backup_time: "16/12/26 21:05".into(), backup_ts: Some(1_797_455_100), kind: "file".into(), volume: "".into(), incremental: false, size_human: "56.10 GB".into(), archived: false, can_delete: true },
        ];

        let logs = vec![
            LogSummary { id: 101, client_id: 1, client_name: "laptop-01".into(), backup_time: "23/12/26 12:36".into(), backup_ts: Some(1_798_029_360), errors: 3, warnings: 2, action: "Incremental file backup".into(), within_7d: true },
            LogSummary { id: 102, client_id: 2, client_name: "workstation-02".into(), backup_time: "22/12/26 22:14".into(), backup_ts: Some(1_797_977_640), errors: 5, warnings: 1, action: "Resumed incremental file backup".into(), within_7d: true },
            LogSummary { id: 103, client_id: 1, client_name: "laptop-01".into(), backup_time: "22/12/26 20:53".into(), backup_ts: Some(1_797_972_780), errors: 6, warnings: 4, action: "Incremental file backup".into(), within_7d: true },
            LogSummary { id: 108, client_id: 3, client_name: "pi-home".into(), backup_time: "22/12/26 19:29".into(), backup_ts: Some(1_797_967_740), errors: 0, warnings: 0, action: "Incremental file backup".into(), within_7d: true },
            LogSummary { id: 104, client_id: 2, client_name: "workstation-02".into(), backup_time: "21/12/26 17:56".into(), backup_ts: Some(1_797_875_760), errors: 5, warnings: 0, action: "Incremental file backup".into(), within_7d: true },
            LogSummary { id: 105, client_id: 4, client_name: "web-srv-01".into(), backup_time: "15/12/26 19:34".into(), backup_ts: Some(1_797_363_240), errors: 2, warnings: 0, action: "Full file backup".into(), within_7d: false },
            LogSummary { id: 106, client_id: 3, client_name: "pi-home".into(), backup_time: "15/12/26 18:55".into(), backup_ts: Some(1_797_360_900), errors: 3, warnings: 0, action: "Full file backup".into(), within_7d: false },
            LogSummary { id: 107, client_id: 1, client_name: "laptop-01".into(), backup_time: "11/12/26 09:37".into(), backup_ts: Some(1_796_981_820), errors: 2, warnings: 374, action: "Resumed full file backup".into(), within_7d: false },
        ];

        let storage_series_day = vec![
            StoragePoint { label: "Dec 10".into(), gb: 129.0 },
            StoragePoint { label: "Dec 11".into(), gb: 128.4 },
            StoragePoint { label: "Dec 12".into(), gb: 126.7 },
            StoragePoint { label: "Dec 13".into(), gb: 128.1 },
            StoragePoint { label: "Dec 14".into(), gb: 130.5 },
            StoragePoint { label: "Dec 15".into(), gb: 133.9 },
            StoragePoint { label: "Dec 16".into(), gb: 136.2 },
            StoragePoint { label: "Dec 17".into(), gb: 138.0 },
            StoragePoint { label: "Dec 18".into(), gb: 139.4 },
            StoragePoint { label: "Dec 19".into(), gb: 141.1 },
            StoragePoint { label: "Dec 20".into(), gb: 143.6 },
            StoragePoint { label: "Dec 21".into(), gb: 145.8 },
            StoragePoint { label: "Dec 22".into(), gb: 147.9 },
            StoragePoint { label: "Dec 23".into(), gb: 149.3 },
        ];

        let groups = vec![
            GroupInfo {
                id: 1,
                name: "Windows".into(),
                members: vec!["laptop-01".into(), "workstation-02".into()],
                description: "Workstations with VSS shadow copies and workstation exclude patterns".into(),
                overrides_count: Some(1),
            },
            GroupInfo {
                id: 2,
                name: "Linux servers".into(),
                members: vec!["pi-home".into(), "web-srv-01".into()],
                description: "Debian 13 servers backing up /etc, /home, /var/lib, and service state".into(),
                overrides_count: Some(2),
            },
            GroupInfo {
                id: 3,
                name: "Linux".into(),
                members: vec![],
                description: "General Linux desktop/laptop profile".into(),
                overrides_count: Some(1),
            },
        ];

        let mk_server_setting =
            |key: &str, label: &str, category: &str, value: &str, help: &str, kind: &str| {
                SettingField {
                    key: key.into(),
                    label: label.into(),
                    category: category.into(),
                    value: value.into(),
                    inherited_value: value.into(),
                    inherited_label: "Server default".into(),
                    source: "server".into(),
                    source_label: "Server default".into(),
                    is_overridden: false,
                    use_code: 2,
                    help: help.into(),
                    kind: kind.into(),
                    options: Vec::new(),
                }
            };

        // Pure Server Defaults only (no leaked Windows/laptop-01 overrides!)
        let server_settings = vec![
            mk_server_setting(
                "backupfolder",
                "Backup storage path",
                "Server",
                "/backups",
                "Root directory where UrBackup stores client backups.",
                "text",
            ),
            mk_server_setting(
                "global_soft_fs_quota",
                "Global soft filesystem quota",
                "Server",
                "1T",
                "Target cap before pruning old non-archived backups.",
                "text",
            ),
            mk_server_setting(
                "max_sim_backups",
                "Max simultaneous backups",
                "Server",
                "2",
                "Concurrent backup jobs allowed across all clients.",
                "text",
            ),
            mk_server_setting(
                "cleanup_window",
                "Cleanup time window",
                "Server",
                "1-7/1-3",
                "Daily 01:00–03:00 (Mon–Sun).",
                "schedule",
            ),
            mk_server_setting(
                "no_images",
                "Enable image backups",
                "Image Backups",
                "false",
                "Allow disk image backups (VHD/VHDZ) across clients.",
                "bool_inverted",
            ),
            SettingField {
                key: "image_file_format".into(),
                label: "Image backup format".into(),
                category: "Image Backups".into(),
                value: "vhdz".into(),
                inherited_value: "vhdz".into(),
                inherited_label: "Server default".into(),
                source: "server".into(),
                source_label: "Server default".into(),
                is_overridden: false,
                use_code: 2,
                help: "Container format for Windows/Linux volume image backups.".into(),
                kind: "select".into(),
                options: vec![
                    ("vhdz".into(), "Compressed VHD (VHDZ)".into()),
                    ("vhd".into(), "VHD (Virtual HardDisk)".into()),
                    ("vhdxz".into(), "Compressed VHDX (beta)".into()),
                    ("vhdx".into(), "VHDX (beta)".into()),
                    ("cowraw".into(), "Raw COW (Btrfs / ZFS snapshots)".into()),
                    ("default".into(), "Default (auto)".into()),
                ],
            },
            mk_server_setting(
                "no_file_backups",
                "Enable file backups",
                "File Backups",
                "true",
                "Allow file backups across clients.",
                "bool_inverted",
            ),
            mk_server_setting(
                "default_dirs",
                "Directories to backup",
                "File Backups",
                "/etc\n/home",
                "Configure each directory's Path, optional backup Name, and whether it is Optional on clients.",
                "dir_list",
            ),
            mk_server_setting(
                "include_files",
                "Included files (wildcard patterns)",
                "File Backups",
                "",
                "Optional whitelist — one pattern per line (leave empty to back up all files not excluded).",
                "list",
            ),
            mk_server_setting(
                "exclude_files",
                "Excluded files (wildcard patterns)",
                "File Backups",
                "*/node_modules/*\n*/target/*\n*.tmp",
                "One pattern per line (serialized to semicolon-separated string for UrBackup).",
                "list",
            ),
            mk_server_setting(
                "update_freq_incr",
                "Incremental file backup interval (seconds)",
                "File Backups",
                "86400",
                "Interval in seconds between incremental file backups (e.g. 18000 = 5h, 86400 = 24h).",
                "text",
            ),
            mk_server_setting(
                "max_file_incr",
                "Max incremental file backups",
                "File Backups",
                "30",
                "Upper retention cap for incremental file snapshots.",
                "text",
            ),
        ];

        Self {
            overview,
            clients,
            active_jobs,
            activities,
            snapshots,
            logs,
            storage_series_day,
            groups,
            server_settings,
        }
    }

    pub fn client_by_id(&self, id: u64) -> Option<&Client> {
        self.clients.iter().find(|c| c.id == id)
    }

    /// Computes effective settings for a Group (`Server -> Group`).
    pub fn effective_settings_for_group(&self, group_name: &str) -> Vec<SettingField> {
        let mut fields: Vec<SettingField> = self
            .server_settings
            .iter()
            // Server-only storage, concurrency, and global disable/format settings are not overridable per group/client in UrBackup 2.5.x
            .filter(|f| {
                f.category != "Server"
                    && !matches!(
                        f.key.as_str(),
                        "no_images" | "no_file_backups" | "image_file_format"
                    )
            })
            .cloned()
            .collect();

        for f in &mut fields {
            f.inherited_value = f.value.clone();
            f.inherited_label = "Inherited from Server".into();
            f.source = "server".into();
            f.source_label = "Inherited from Server".into();
            f.is_overridden = false;
            f.use_code = 1;

            match (group_name, f.key.as_str()) {
                ("Windows", "default_dirs") => {
                    f.value = "C:\\Users|Users/optional".into();
                    f.source = "group".into();
                    f.source_label = "Overridden on Windows".into();
                    f.is_overridden = true;
                    f.use_code = 2;
                }
                ("Windows", "exclude_files") => {
                    f.value = "*/node_modules/*\n*/target/*\n*.tmp\n*\\AppData\\Local\\Temp\\*\n*\\Cache\\*".into();
                    f.source = "group".into();
                    f.source_label = "Overridden on Windows".into();
                    f.is_overridden = true;
                    f.use_code = 2;
                }
                ("Linux servers", "default_dirs") => {
                    f.value = "/etc\n/home\n/var/lib".into();
                    f.source = "group".into();
                    f.source_label = "Overridden on Linux servers".into();
                    f.is_overridden = true;
                    f.use_code = 2;
                }
                ("Linux servers", "exclude_files") => {
                    f.value = "/tmp/*\n/var/cache/*\n/var/tmp/*\n*.swp".into();
                    f.source = "group".into();
                    f.source_label = "Overridden on Linux servers".into();
                    f.is_overridden = true;
                    f.use_code = 2;
                }
                ("Linux servers", "max_file_incr") => {
                    f.value = "21".into();
                    f.source = "group".into();
                    f.source_label = "Overridden on Linux servers".into();
                    f.is_overridden = true;
                    f.use_code = 2;
                }
                ("Linux", "exclude_files") => {
                    f.value = "/tmp/*\n~/.cache/*\n*/node_modules/*".into();
                    f.source = "group".into();
                    f.source_label = "Overridden on Linux".into();
                    f.is_overridden = true;
                    f.use_code = 2;
                }
                _ => {}
            }
        }
        fields
    }

    /// Computes effective 3-tier settings specifically for `client` (`Server -> Group -> Client`).
    pub fn effective_settings_for(&self, client: &Client) -> Vec<SettingField> {
        let mut fields = self.effective_settings_for_group(&client.group);

        for f in &mut fields {
            // What the client inherits from its parent (Group if overridden on Group, else Server)
            let parent_label = if f.is_overridden {
                format!("Inherited from {}", client.group)
            } else {
                "Inherited from Server".into()
            };
            f.inherited_value = f.value.clone();
            f.inherited_label = parent_label.clone();
            f.source = if f.is_overridden { "group".into() } else { "server".into() };
            f.source_label = parent_label;
            f.is_overridden = false;
            f.use_code = 1;

            if client.name == "laptop-01" && f.key == "update_freq_incr" {
                f.value = "43200".into();
                f.source = "client".into();
                f.source_label = "Overridden on laptop-01".into();
                f.is_overridden = true;
                f.use_code = 2;
            } else if client.name == "web-srv-01" && f.key == "max_file_incr" {
                f.value = "14".into();
                f.source = "client".into();
                f.source_label = "Overridden on web-srv-01".into();
                f.is_overridden = true;
                f.use_code = 2;
            }
        }
        fields
    }

    pub fn log_lines_for(&self, log_id: u64) -> Vec<LogLine> {
        match log_id {
            101 => vec![
                LogLine { level: "Info".into(), time: "23/12/26 12:28".into(), message: "Starting scheduled incremental file backup...".into() },
                LogLine { level: "Warning".into(), time: "23/12/26 12:30".into(), message: "Restarting shadow copy of C:\\ because it was started by this server".into() },
                LogLine { level: "Info".into(), time: "23/12/26 12:30".into(), message: "Indexing of \"Users\" done. 34112 filesystem lookups 0 db lookups".into() },
                LogLine { level: "Warning".into(), time: "23/12/26 12:34".into(), message: "Filename \"Users/alex/Workspace/web-monorepo/node_modules/.pnpm/pkg-long-path-segment/dist/index.d.ts\" too long. Shortening it and appending hash.".into() },
                LogLine { level: "Error".into(), time: "23/12/26 12:34".into(), message: "Creating directory \"/backups/laptop-01/261223-1228/Users/alex/Workspace/web-monorepo/node_modules/.pnpm/pkg-long-path-segment\" failed — File name too long (code: 36)".into() },
                LogLine { level: "Info".into(), time: "23/12/26 12:36".into(), message: "Transferred 56.0 MB — Average speed: 1.91 Mbit/s (compression ratio: 2.52x)".into() },
                LogLine { level: "Error".into(), time: "23/12/26 12:36".into(), message: "Fatal error during backup. Backup not completed".into() },
                LogLine { level: "Error".into(), time: "23/12/26 12:36".into(), message: "Backup failed".into() },
            ],
            102 => vec![
                LogLine { level: "Info".into(), time: "22/12/26 22:11".into(), message: "Resuming incremental file backup for workstation-02...".into() },
                LogLine { level: "Warning".into(), time: "22/12/26 22:12".into(), message: "Shadow copy volume C:\\ took 14s to initialize".into() },
                LogLine { level: "Error".into(), time: "22/12/26 22:13".into(), message: "Cannot open locked file C:\\Users\\alex\\AppData\\Local\\Temp\\lock.tmp (code: 32)".into() },
                LogLine { level: "Error".into(), time: "22/12/26 22:13".into(), message: "Cannot open locked file C:\\Users\\alex\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\data_0 (code: 32)".into() },
                LogLine { level: "Error".into(), time: "22/12/26 22:13".into(), message: "Cannot open locked file C:\\Users\\alex\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\data_1 (code: 32)".into() },
                LogLine { level: "Error".into(), time: "22/12/26 22:13".into(), message: "Cannot open locked file C:\\Users\\alex\\NTUSER.DAT.LOG1 (code: 32)".into() },
                LogLine { level: "Error".into(), time: "22/12/26 22:14".into(), message: "Cannot open locked file C:\\Users\\alex\\NTUSER.DAT.LOG2 (code: 32)".into() },
                LogLine { level: "Info".into(), time: "22/12/26 22:14".into(), message: "Transferred 120.67 MB — Backup succeeded with 5 non-fatal file errors".into() },
            ],
            103 => vec![
                LogLine { level: "Info".into(), time: "22/12/26 20:48".into(), message: "Starting scheduled incremental file backup for laptop-01...".into() },
                LogLine { level: "Warning".into(), time: "22/12/26 20:50".into(), message: "Client connection interrupted briefly, retrying chunk 1/4".into() },
                LogLine { level: "Warning".into(), time: "22/12/26 20:51".into(), message: "Client connection interrupted briefly, retrying chunk 2/4".into() },
                LogLine { level: "Warning".into(), time: "22/12/26 20:51".into(), message: "Client connection interrupted briefly, retrying chunk 3/4".into() },
                LogLine { level: "Warning".into(), time: "22/12/26 20:52".into(), message: "Client connection interrupted briefly, retrying chunk 4/4".into() },
                LogLine { level: "Error".into(), time: "22/12/26 20:52".into(), message: "Error getting complete file \"Users/alex/Workspace/UrDash/target/debug/urdash.pdb\" — client went offline".into() },
                LogLine { level: "Error".into(), time: "22/12/26 20:52".into(), message: "Error getting complete file \"Users/alex/Workspace/UrDash/target/debug/urdash.exe\" — connection reset".into() },
                LogLine { level: "Error".into(), time: "22/12/26 20:52".into(), message: "Error getting file metadata for \"Users/alex/Documents/archive.zip\" — timeout".into() },
                LogLine { level: "Error".into(), time: "22/12/26 20:53".into(), message: "Client laptop-01 went offline during transfer".into() },
                LogLine { level: "Error".into(), time: "22/12/26 20:53".into(), message: "Fatal error during backup. Backup not completed".into() },
                LogLine { level: "Error".into(), time: "22/12/26 20:53".into(), message: "Backup failed".into() },
            ],
            108 => vec![
                LogLine { level: "Info".into(), time: "22/12/26 19:28".into(), message: "Starting scheduled incremental file backup for pi-home...".into() },
                LogLine { level: "Info".into(), time: "22/12/26 19:28".into(), message: "Indexing of \"pi-home_boot\", \"etc\", \"var_lib_pi-home\" completed with 0 errors".into() },
                LogLine { level: "Info".into(), time: "22/12/26 19:29".into(), message: "Transferred 267.29 MB — Incremental file backup succeeded cleanly".into() },
            ],
            104 => vec![
                LogLine { level: "Info".into(), time: "21/12/26 17:52".into(), message: "Starting scheduled incremental file backup for workstation-02...".into() },
                LogLine { level: "Error".into(), time: "21/12/26 17:54".into(), message: "Cannot open locked file C:\\Users\\alex\\AppData\\Local\\Temp\\sess1.tmp (code: 32)".into() },
                LogLine { level: "Error".into(), time: "21/12/26 17:54".into(), message: "Cannot open locked file C:\\Users\\alex\\AppData\\Local\\Temp\\sess2.tmp (code: 32)".into() },
                LogLine { level: "Error".into(), time: "21/12/26 17:55".into(), message: "Cannot open locked file C:\\Users\\alex\\AppData\\Local\\Temp\\sess3.tmp (code: 32)".into() },
                LogLine { level: "Error".into(), time: "21/12/26 17:55".into(), message: "Cannot open locked file C:\\Users\\alex\\NTUSER.DAT.LOG1 (code: 32)".into() },
                LogLine { level: "Error".into(), time: "21/12/26 17:55".into(), message: "Cannot open locked file C:\\Users\\alex\\NTUSER.DAT.LOG2 (code: 32)".into() },
                LogLine { level: "Info".into(), time: "21/12/26 17:56".into(), message: "Backup completed with 5 skipped locked files".into() },
            ],
            105 => vec![
                LogLine { level: "Info".into(), time: "15/12/26 19:30".into(), message: "Starting scheduled full file backup for web-srv-01...".into() },
                LogLine { level: "Error".into(), time: "15/12/26 19:32".into(), message: "Skipping special socket file /var/run/docker.sock".into() },
                LogLine { level: "Error".into(), time: "15/12/26 19:33".into(), message: "Skipping special socket file /var/run/dbus/system_bus_socket".into() },
                LogLine { level: "Info".into(), time: "15/12/26 19:34".into(), message: "Transferred 4.82 GB — Full file backup completed".into() },
            ],
            106 => vec![
                LogLine { level: "Info".into(), time: "15/12/26 18:50".into(), message: "Starting scheduled full file backup for pi-home...".into() },
                LogLine { level: "Error".into(), time: "15/12/26 18:52".into(), message: "Permission denied reading /var/lib/mosquitto/mosquitto.db.new".into() },
                LogLine { level: "Error".into(), time: "15/12/26 18:53".into(), message: "Permission denied reading /var/lib/tailscale/tailscaled.state.tmp".into() },
                LogLine { level: "Error".into(), time: "15/12/26 18:54".into(), message: "Skipping special socket file /var/run/mosquitto.sock".into() },
                LogLine { level: "Info".into(), time: "15/12/26 18:55".into(), message: "Transferred 2.17 GB — Full file backup completed with 3 errors".into() },
            ],
            107 => vec![
                LogLine { level: "Info".into(), time: "11/12/26 09:12".into(), message: "Resuming full file backup for laptop-01...".into() },
                LogLine { level: "Warning".into(), time: "11/12/26 09:18".into(), message: "Symlink target outside backup scope: Users/alex/.cargo/bin (and 372 similar symlink/junction warnings)".into() },
                LogLine { level: "Warning".into(), time: "11/12/26 09:24".into(), message: "Reparse point skipped: Users/alex/AppData/Local/Application Data".into() },
                LogLine { level: "Error".into(), time: "11/12/26 09:31".into(), message: "Cannot read locked file C:\\Users\\alex\\AppData\\Local\\Microsoft\\Windows\\UsrClass.dat".into() },
                LogLine { level: "Error".into(), time: "11/12/26 09:34".into(), message: "Cannot read locked file C:\\Users\\alex\\NTUSER.DAT".into() },
                LogLine { level: "Info".into(), time: "11/12/26 09:37".into(), message: "Transferred 74.20 GB — Resumed full file backup completed (2 errors, 374 warnings)".into() },
            ],
            _ => vec![
                LogLine { level: "Info".into(), time: "22/12/26 19:29".into(), message: "Backup completed cleanly".into() },
            ],
        }
    }

    pub fn client_storage_series(&self, client: &Client) -> Vec<StoragePoint> {
        let ratio = (client.storage_pct / 100.0).max(0.02);
        self.storage_series_day
            .iter()
            .map(|p| StoragePoint {
                label: p.label.clone(),
                gb: (p.gb * ratio * 10.0).round() / 10.0,
            })
            .collect()
    }

    pub fn files_for_client_path(&self, client: &Client, clean_path: &str) -> Vec<FileEntry> {
        self.files_for_snapshot(client, 0, clean_path)
    }

    pub fn files_for_snapshot(
        &self,
        client: &Client,
        backup_id: u64,
        clean_path: &str,
    ) -> Vec<FileEntry> {
        let mk = |name: &str, path: &str, is_dir: bool, size_bytes: i64, mod_t: &str, mod_ts: i64| FileEntry {
            name: name.into(),
            path: path.into(),
            encoded_path: encode_uri_component(path),
            is_dir,
            size_bytes: if is_dir { 0 } else { size_bytes },
            size_human: if is_dir {
                "—".into()
            } else {
                crate::api::v2_5::dto::format_bytes(size_bytes)
            },
            created: "15/12/26 19:13".into(),
            modified: mod_t.into(),
            modified_ts: Some(mod_ts),
            accessed: "22/12/26 19:29".into(),
        };

        // Snapshot-specific variations in demo mode so Activity diffing displays real added/removed/modified files.
        let is_older_snapshot = matches!(backup_id, 43 | 39 | 21 | 38 | 19 | 24 | 31);

        if client.os_simple == "Windows" {
            match clean_path {
                "" => vec![
                    mk("Users", "Users", true, 0, "21/12/26 11:40", 1_797_853_200),
                    mk("Workspace", "Workspace", true, 0, "21/12/26 10:15", 1_797_848_100),
                    mk("Documents", "Documents", true, 0, "20/12/26 18:22", 1_797_790_920),
                ],
                "Users" => vec![
                    mk("alex", "Users/alex", true, 0, "21/12/26 11:40", 1_797_853_200),
                    mk("Public", "Users/Public", true, 0, "15/12/26 09:00", 1_797_325_200),
                ],
                "Users/alex" => {
                    let mut items = vec![
                        mk(".gemini", "Users/alex/.gemini", true, 0, "21/12/26 11:40", 1_797_853_200),
                        mk(".antigravity", "Users/alex/.antigravity", true, 0, "21/12/26 10:12", 1_797_847_920),
                        mk("Desktop", "Users/alex/Desktop", true, 0, "20/12/26 20:05", 1_797_797_100),
                        mk(".gitconfig", "Users/alex/.gitconfig", false, 1_147, "19/12/26 10:15", 1_797_675_300),
                    ];
                    if is_older_snapshot {
                        items.push(mk("notes.md", "Users/alex/notes.md", false, 12_400, "19/12/26 09:00", 1_797_670_800));
                        items.push(mk("draft-q3.docx", "Users/alex/draft-q3.docx", false, 245_760, "18/12/26 14:20", 1_797_603_600));
                    } else {
                        items.push(mk("notes.md", "Users/alex/notes.md", false, 15_155, "21/12/26 09:44", 1_797_846_240));
                        items.push(mk("report-2026.pdf", "Users/alex/report-2026.pdf", false, 4_823_040, "21/12/26 11:32", 1_797_852_720));
                    }
                    items
                }
                "Users/alex/Desktop" => {
                    if is_older_snapshot {
                        vec![
                            mk("todo.txt", "Users/alex/Desktop/todo.txt", false, 820, "19/12/26 11:00", 1_797_678_000),
                        ]
                    } else {
                        vec![
                            mk("todo.txt", "Users/alex/Desktop/todo.txt", false, 1_024, "21/12/26 08:15", 1_797_840_900),
                            mk("screenshot.png", "Users/alex/Desktop/screenshot.png", false, 1_480_210, "21/12/26 10:02", 1_797_847_320),
                        ]
                    }
                }
                _ => vec![
                    mk("settings.json", &format!("{clean_path}/settings.json"), false, 3_502, "20/12/26 14:02", 1_797_775_320),
                    mk("backup.log", &format!("{clean_path}/backup.log"), false, 29_286, "21/12/26 11:20", 1_797_852_000),
                ],
            }
        } else {
            match clean_path {
                "" => vec![
                    mk("pi-home_boot", "pi-home_boot", true, 0, "22/11/26 00:14", 1_795_306_440),
                    mk("pi-home_userdata", "pi-home_userdata", true, 0, "22/12/26 18:10", 1_797_963_000),
                    mk("etc", "etc", true, 0, "22/12/26 14:02", 1_797_948_120),
                    mk("home", "home", true, 0, "21/12/26 20:41", 1_797_885_660),
                    mk("var_lib_pi-home", "var_lib_pi-home", true, 0, "22/12/26 19:20", 1_797_967_200),
                    mk("var_lib_letsencrypt", "var_lib_letsencrypt", true, 0, "19/12/26 03:12", 1_797_649_920),
                    mk("var_lib_mosquitto", "var_lib_mosquitto", true, 0, "22/12/26 19:00", 1_797_966_000),
                    mk("var_lib_tailscale", "var_lib_tailscale", true, 0, "22/12/26 16:45", 1_797_957_900),
                    mk("www", "www", true, 0, "21/12/26 09:30", 1_797_845_400),
                ],
                "pi-home_boot" => vec![
                    mk("func", "pi-home_boot/func", true, 0, "22/11/26 00:14", 1_795_306_440),
                    mk("misc", "pi-home_boot/misc", true, 0, "22/11/26 00:14", 1_795_306_440),
                    mk(".pi-home-backup_inc_exc", "pi-home_boot/.pi-home-backup_inc_exc", false, 1_372, "22/11/26 00:14", 1_795_306_440),
                    mk(".pi-home-backup_settings", "pi-home_boot/.pi-home-backup_settings", false, 88, "22/11/26 00:14", 1_795_306_440),
                    mk("pi-home-autostart", "pi-home_boot/pi-home-autostart", false, 12_226, "22/11/26 00:14", 1_795_306_440),
                    mk("pi-home-config", "pi-home_boot/pi-home-config", false, 105_472, "22/11/26 00:14", 1_795_306_440),
                    mk("pi-home-software", "pi-home_boot/pi-home-software", false, 700_108, "22/11/26 00:14", 1_795_306_440),
                ],
                "etc" => {
                    if is_older_snapshot {
                        vec![
                            mk("fstab", "etc/fstab", false, 612, "15/12/26 12:00", 1_797_336_000),
                            mk("old-nginx.conf", "etc/old-nginx.conf", false, 3_210, "16/12/26 08:30", 1_797_409_800),
                        ]
                    } else {
                        vec![
                            mk("fstab", "etc/fstab", false, 612, "15/12/26 12:00", 1_797_336_000),
                            mk("caddy.conf", "etc/caddy.conf", false, 4_218, "22/12/26 14:02", 1_797_948_120),
                        ]
                    }
                }
                "var_lib_pi-home" => {
                    if is_older_snapshot {
                        vec![
                            mk("state.db", "var_lib_pi-home/state.db", false, 2_100_000, "21/12/26 19:10", 1_797_880_200),
                            mk("sensor-2026-12-21.csv", "var_lib_pi-home/sensor-2026-12-21.csv", false, 184_320, "21/12/26 19:15", 1_797_880_500),
                        ]
                    } else {
                        vec![
                            mk("state.db", "var_lib_pi-home/state.db", false, 2_600_468, "22/12/26 19:20", 1_797_967_200),
                            mk("sensor-2026-12-22.csv", "var_lib_pi-home/sensor-2026-12-22.csv", false, 212_992, "22/12/26 19:21", 1_797_967_260),
                        ]
                    }
                }
                _ => vec![
                    mk("config.conf", &format!("{clean_path}/config.conf"), false, 4_218, "22/12/26 14:02", 1_797_948_120),
                    mk("state.db", &format!("{clean_path}/state.db"), false, 2_600_468, "22/12/26 19:20", 1_797_967_200),
                ],
            }
        }
    }
}

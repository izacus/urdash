//! In-memory HttpOnly cookie session store mirroring UrBackup's upstream
//! sliding idle session lifetime (default 30 minutes).

use crate::api::AuthSession;
use axum::http::{header, HeaderMap, HeaderValue};
use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

pub const COOKIE_NAME: &str = "urdash_session";
/// Matches UrBackup Server's default 30-minute sliding idle session timeout.
pub const DEFAULT_IDLE_TTL_SECS: u64 = 1800;
/// Hard absolute session lifetime (24h) even if kept alive by auto-polling tabs.
const MAX_ABSOLUTE_LIFETIME: Duration = Duration::from_secs(24 * 3600);
const MAX_SESSIONS: usize = 1024;

#[derive(Debug, Clone)]
struct SessionEntry {
    auth: AuthSession,
    created_at: Instant,
    last_active: Instant,
}

pub struct SessionStore {
    sessions: RwLock<HashMap<String, SessionEntry>>,
    idle_ttl: Duration,
}

impl SessionStore {
    pub fn new() -> Self {
        Self::with_idle_ttl(Duration::from_secs(DEFAULT_IDLE_TTL_SECS))
    }

    pub fn with_idle_ttl(idle_ttl: Duration) -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            idle_ttl,
        }
    }

    pub fn idle_ttl_secs(&self) -> u64 {
        self.idle_ttl.as_secs()
    }

    pub fn insert(&self, auth: AuthSession) -> String {
        let mut bytes = [0u8; 24];
        getrandom::getrandom(&mut bytes).expect("OS CSPRNG unavailable");
        let mut id = String::with_capacity(48);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut id, "{b:02x}");
        }
        let now = Instant::now();
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        // Sweep expired entries before inserting
        guard.retain(|_, entry| {
            now.duration_since(entry.last_active) <= self.idle_ttl
                && now.duration_since(entry.created_at) <= MAX_ABSOLUTE_LIFETIME
        });
        if guard.len() >= MAX_SESSIONS {
            // Evict oldest-active entry if at cap
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, e)| e.last_active)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
        guard.insert(
            id.clone(),
            SessionEntry {
                auth,
                created_at: now,
                last_active: now,
            },
        );
        id
    }

    /// Retrieves a session if active, refreshing its sliding idle timer (mirroring UrBackup).
    /// Returns `None` and evicts the entry if it has exceeded `idle_ttl` or absolute lifetime.
    pub fn get(&self, cookie_id: &str) -> Option<AuthSession> {
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let expired = guard
            .get(cookie_id)
            .map(|e| {
                now.duration_since(e.last_active) > self.idle_ttl
                    || now.duration_since(e.created_at) > MAX_ABSOLUTE_LIFETIME
            })
            .unwrap_or(true);
        if expired {
            guard.remove(cookie_id);
            return None;
        }
        if let Some(entry) = guard.get_mut(cookie_id) {
            entry.last_active = now;
            return Some(entry.auth.clone());
        }
        None
    }

    pub fn remove(&self, cookie_id: &str) {
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        guard.remove(cookie_id);
    }

    pub fn len(&self) -> usize {
        self.sessions
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let target = name.as_bytes();
    for raw in headers.get_all(header::COOKIE).iter() {
        // Parse raw bytes so a non-ASCII sibling cookie on the same host never discards the whole header
        for pair in raw.as_bytes().split(|&b| b == b';') {
            let trimmed = trim_ascii_ws(pair);
            let Some(eq) = trimmed.iter().position(|&b| b == b'=') else {
                continue;
            };
            let k = trim_ascii_ws(&trimmed[..eq]);
            if k != target {
                continue;
            }
            let mut v = trim_ascii_ws(&trimmed[eq + 1..]);
            if v.len() >= 2 && v.first() == Some(&b'"') && v.last() == Some(&b'"') {
                v = &v[1..v.len() - 1];
            }
            if let Ok(s) = std::str::from_utf8(v) {
                if !s.is_empty() {
                    return Some(s.to_string());
                }
            }
        }
    }
    None
}

fn trim_ascii_ws(mut s: &[u8]) -> &[u8] {
    while let Some(&b) = s.first() {
        if b == b' ' || b == b'\t' {
            s = &s[1..];
        } else {
            break;
        }
    }
    while let Some(&b) = s.last() {
        if b == b' ' || b == b'\t' {
            s = &s[..s.len() - 1];
        } else {
            break;
        }
    }
    s
}

pub fn is_request_https(headers: &HeaderMap, server_tls: bool) -> bool {
    if server_tls {
        return true;
    }
    headers
        .get_all("x-forwarded-proto")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .next()
        .and_then(|s| s.split(',').next())
        .map(|s| s.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

pub fn set_session_cookie_header(cookie_id: &str, max_age_secs: u64, secure: bool) -> HeaderValue {
    // Strip any character outside safe cookie-value tokens so Set-Cookie can never panic or inject attributes
    let safe_id: String = cookie_id
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let secure_attr = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={safe_id}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}{secure_attr}"
    ))
    .expect("sanitized cookie header is always valid ASCII")
}

pub fn clear_session_cookie_header(secure: bool) -> HeaderValue {
    if secure {
        HeaderValue::from_static(
            "urdash_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0; Secure",
        )
    } else {
        HeaderValue::from_static("urdash_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_store_roundtrip_cookie_extraction_and_secure_flag() {
        let store = SessionStore::new();
        assert_eq!(store.idle_ttl_secs(), DEFAULT_IDLE_TTL_SECS);
        let cid = store.insert(AuthSession {
            ses: "ses_123".into(),
            username: "admin".into(),
        });
        assert_eq!(cid.len(), 48);
        assert_eq!(store.get(&cid).unwrap().ses, "ses_123");

        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("foo=bar; {COOKIE_NAME}={cid}; baz=1")).unwrap(),
        );
        assert_eq!(extract_cookie(&headers, COOKIE_NAME).as_deref(), Some(cid.as_str()));

        // HTTP/2 (RFC 9113) splits cookies across multiple separate `cookie` header values
        let mut h2_headers = HeaderMap::new();
        h2_headers.append(header::COOKIE, HeaderValue::from_static("other_site=abc"));
        h2_headers.append(
            header::COOKIE,
            HeaderValue::from_str(&format!("{COOKIE_NAME}={cid}")).unwrap(),
        );
        h2_headers.append(header::COOKIE, HeaderValue::from_static("baz=1"));
        assert_eq!(
            extract_cookie(&h2_headers, COOKIE_NAME).as_deref(),
            Some(cid.as_str())
        );

        let sec_cookie = set_session_cookie_header(&cid, 1800, true);
        let sec_str = sec_cookie.to_str().unwrap();
        assert!(sec_str.contains("HttpOnly"));
        assert!(sec_str.contains("SameSite=Lax"));
        assert!(sec_str.contains("Max-Age=1800"));
        assert!(sec_str.contains("; Secure"));

        store.remove(&cid);
        assert!(store.get(&cid).is_none());
    }

    #[test]
    fn session_expires_after_idle_ttl() {
        let store = SessionStore::with_idle_ttl(Duration::from_millis(25));
        let cid = store.insert(AuthSession {
            ses: "ses_short".into(),
            username: "admin".into(),
        });
        assert!(store.get(&cid).is_some());
        std::thread::sleep(Duration::from_millis(40));
        assert!(store.get(&cid).is_none());
    }

    #[test]
    fn session_store_enforces_max_sessions_cap() {
        let store = SessionStore::new();
        let mut first_id = String::new();
        let mut last_id = String::new();
        for i in 0..(MAX_SESSIONS + 25) {
            let cid = store.insert(AuthSession {
                ses: format!("ses_{i}"),
                username: "admin".into(),
            });
            if i == 0 {
                first_id = cid.clone();
            }
            last_id = cid;
            assert!(
                store.len() <= MAX_SESSIONS,
                "session store len {} exceeded MAX_SESSIONS {}",
                store.len(),
                MAX_SESSIONS
            );
        }
        assert_eq!(store.len(), MAX_SESSIONS);
        assert!(store.get(&first_id).is_none(), "oldest session should have been evicted");
        assert!(store.get(&last_id).is_some(), "newest session should remain");
    }
}

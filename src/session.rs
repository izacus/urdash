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
        if let Ok(mut guard) = self.sessions.write() {
            // Sweep expired entries before inserting
            guard.retain(|_, entry| now.duration_since(entry.last_active) <= self.idle_ttl);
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
        }
        id
    }

    /// Retrieves a session if active, refreshing its sliding idle timer (mirroring UrBackup).
    /// Returns `None` and evicts the entry if it has exceeded `idle_ttl`.
    pub fn get(&self, cookie_id: &str) -> Option<AuthSession> {
        let mut guard = self.sessions.write().ok()?;
        let now = Instant::now();
        let expired = guard
            .get(cookie_id)
            .map(|e| now.duration_since(e.last_active) > self.idle_ttl)
            .unwrap_or(true);
        if expired {
            guard.remove(cookie_id);
            return None;
        }
        if let Some(entry) = guard.get_mut(cookie_id) {
            entry.last_active = now;
            let _ = entry.created_at;
            return Some(entry.auth.clone());
        }
        None
    }

    pub fn remove(&self, cookie_id: &str) {
        if let Ok(mut guard) = self.sessions.write() {
            guard.remove(cookie_id);
        }
    }
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    for raw in headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
    {
        for pair in raw.split(';') {
            let mut parts = pair.trim().splitn(2, '=');
            let Some(k) = parts.next().map(str::trim) else {
                continue;
            };
            let Some(v) = parts.next().map(str::trim) else {
                continue;
            };
            if k == name && !v.is_empty() {
                return Some(v.to_string());
            }
        }
    }
    None
}

pub fn is_request_https(headers: &HeaderMap, server_tls: bool) -> bool {
    if server_tls {
        return true;
    }
    headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().eq_ignore_ascii_case("https"))
        .unwrap_or(false)
}

pub fn set_session_cookie_header(cookie_id: &str, max_age_secs: u64, secure: bool) -> HeaderValue {
    let secure_attr = if secure { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={cookie_id}; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age_secs}{secure_attr}"
    ))
    .expect("valid cookie header")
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
}

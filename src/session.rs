//! In-memory HttpOnly cookie session store mapping browser cookie IDs
//! to authenticated UrBackup `ses` tokens.

use crate::api::AuthSession;
use axum::http::{header, HeaderMap, HeaderValue};
use std::collections::HashMap;
use std::sync::RwLock;

pub const COOKIE_NAME: &str = "urui_session";

pub struct SessionStore {
    sessions: RwLock<HashMap<String, AuthSession>>,
}

impl SessionStore {
    pub fn new() -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
        }
    }

    pub fn insert(&self, auth: AuthSession) -> String {
        let mut bytes = [0u8; 24];
        getrandom::getrandom(&mut bytes).expect("OS CSPRNG unavailable");
        let mut id = String::with_capacity(48);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(&mut id, "{b:02x}");
        }
        if let Ok(mut guard) = self.sessions.write() {
            guard.insert(id.clone(), auth);
        }
        id
    }

    pub fn get(&self, cookie_id: &str) -> Option<AuthSession> {
        self.sessions
            .read()
            .ok()
            .and_then(|g| g.get(cookie_id).cloned())
    }

    pub fn remove(&self, cookie_id: &str) {
        if let Ok(mut guard) = self.sessions.write() {
            guard.remove(cookie_id);
        }
    }
}

pub fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for pair in raw.split(';') {
        let mut parts = pair.trim().splitn(2, '=');
        let k = parts.next()?.trim();
        let v = parts.next()?.trim();
        if k == name && !v.is_empty() {
            return Some(v.to_string());
        }
    }
    None
}

pub fn set_session_cookie_header(cookie_id: &str) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{COOKIE_NAME}={cookie_id}; HttpOnly; SameSite=Lax; Path=/"
    ))
    .expect("valid cookie header")
}

pub fn clear_session_cookie_header() -> HeaderValue {
    HeaderValue::from_static("urui_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_store_roundtrip_and_cookie_extraction() {
        let store = SessionStore::new();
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

        store.remove(&cid);
        assert!(store.get(&cid).is_none());
    }
}

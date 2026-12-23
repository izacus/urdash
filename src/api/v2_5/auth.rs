//! UrBackup 2.5.x challenge-response authentication (`a=salt` -> `a=login`).

use hmac::Hmac;
use md5::{Digest as Md5Digest, Md5};
use pbkdf2::pbkdf2;
use sha2::Sha256;

fn to_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn md5_hex(input: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(input);
    to_hex_lower(&hasher.finalize())
}

/// Computes UrBackup 2.5.x's challenge-response login password hash:
/// 1. `pw_hash = md5(salt + password)` (lowercase hex)
/// 2. If `pbkdf2_rounds > 0`:
///    `pw_hash = pbkdf2_hmac_sha256(pw_hash, salt, pbkdf2_rounds, 32)` (lowercase hex)
/// 3. `final = md5(rnd + pw_hash)` (lowercase hex)
pub fn compute_login_hash(
    password: &str,
    salt: &str,
    rnd: &str,
    pbkdf2_rounds: Option<u32>,
) -> String {
    let mut salted = String::with_capacity(salt.len() + password.len());
    salted.push_str(salt);
    salted.push_str(password);
    let mut pw_hash = md5_hex(salted.as_bytes());

    if let Some(rounds) = pbkdf2_rounds.filter(|r| *r > 0) {
        let mut dk = [0u8; 32];
        let _ = pbkdf2::<Hmac<Sha256>>(pw_hash.as_bytes(), salt.as_bytes(), rounds, &mut dk);
        pw_hash = to_hex_lower(&dk);
    }

    let mut challenge = String::with_capacity(rnd.len() + pw_hash.len());
    challenge.push_str(rnd);
    challenge.push_str(&pw_hash);
    md5_hex(challenge.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_legacy_md5_only_hash_deterministically() {
        let h1 = compute_login_hash("secret", "s0lt", "r99", None);
        let h2 = compute_login_hash("secret", "s0lt", "r99", Some(0));
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), 32);
        assert!(h1.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        // Independent check: md5("r99" + md5("s0ltsecret"))
        let inner = md5_hex(b"s0ltsecret");
        let expected = md5_hex(format!("r99{inner}").as_bytes());
        assert_eq!(h1, expected);
    }

    #[test]
    fn computes_pbkdf2_sha256_challenge_hash() {
        let h_pbkdf2 = compute_login_hash("secret", "s0lt", "r99", Some(1000));
        let h_legacy = compute_login_hash("secret", "s0lt", "r99", None);
        assert_ne!(h_pbkdf2, h_legacy);
        assert_eq!(h_pbkdf2.len(), 32);
    }
}

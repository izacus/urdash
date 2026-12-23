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

fn md5_raw(input: &[u8]) -> [u8; 16] {
    let mut hasher = Md5::new();
    hasher.update(input);
    hasher.finalize().into()
}

fn md5_hex(input: &[u8]) -> String {
    to_hex_lower(&md5_raw(input))
}

/// Computes UrBackup 2.5.x's challenge-response login password hash:
/// 1. `raw_md5 = md5(salt + password)` (raw 16 bytes)
/// 2. If `pbkdf2_rounds > 0`:
///    `pw_hex = pbkdf2_hmac_sha256(raw_md5, salt, pbkdf2_rounds, 32)` (lowercase hex)
///    Else:
///    `pw_hex = hex(raw_md5)` (lowercase hex)
/// 3. `final = md5(rnd + pw_hex)` (lowercase hex)
pub fn compute_login_hash(
    password: &str,
    salt: &str,
    rnd: &str,
    pbkdf2_rounds: Option<u32>,
) -> String {
    let mut salted = String::with_capacity(salt.len() + password.len());
    salted.push_str(salt);
    salted.push_str(password);
    let raw_md5 = md5_raw(salted.as_bytes());

    let pw_hex = if let Some(rounds) = pbkdf2_rounds.filter(|r| *r > 0) {
        let mut dk = [0u8; 32];
        let _ = pbkdf2::<Hmac<Sha256>>(&raw_md5, salt.as_bytes(), rounds, &mut dk);
        to_hex_lower(&dk)
    } else {
        to_hex_lower(&raw_md5)
    };

    let mut challenge = String::with_capacity(rnd.len() + pw_hex.len());
    challenge.push_str(rnd);
    challenge.push_str(&pw_hex);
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

        let inner = md5_hex(b"s0ltsecret");
        let expected = md5_hex(format!("r99{inner}").as_bytes());
        assert_eq!(h1, expected);
    }

    #[test]
    fn computes_pbkdf2_sha256_challenge_hash_from_raw_md5() {
        let h_pbkdf2 = compute_login_hash("secret", "s0lt", "r99", Some(1000));
        let h_legacy = compute_login_hash("secret", "s0lt", "r99", None);
        assert_ne!(h_pbkdf2, h_legacy);
        assert_eq!(h_pbkdf2.len(), 32);
    }
}

//! Minimal RFC 6238 TOTP implementation (SHA-1, 6 digits, 30-second period).

use std::time::{SystemTime, UNIX_EPOCH};

use data_encoding::BASE32_NOPAD;
use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;

pub const ISSUER: &str = "Dmail";
pub const PERIOD_SECONDS: u64 = 30;
pub const SECRET_BYTES: usize = 20;
const CODE_MODULO: u32 = 1_000_000;

type HmacSha1 = Hmac<Sha1>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpError {
    Random,
    Crypto,
    InvalidSecret,
    Clock,
}

impl std::fmt::Display for TotpError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Random => formatter.write_str("TOTP secret generation failed"),
            Self::Crypto => formatter.write_str("TOTP computation failed"),
            Self::InvalidSecret => formatter.write_str("TOTP secret is invalid"),
            Self::Clock => formatter.write_str("system clock is invalid"),
        }
    }
}

impl std::error::Error for TotpError {}

/// Generate a random 160-bit TOTP secret.
pub fn generate_secret() -> Result<[u8; SECRET_BYTES], TotpError> {
    let mut secret = [0_u8; SECRET_BYTES];
    getrandom::fill(&mut secret).map_err(|_| TotpError::Random)?;
    Ok(secret)
}

/// Encode a secret as uppercase base32 without padding, as expected by authenticator apps.
pub fn encode_base32(secret: &[u8]) -> String {
    BASE32_NOPAD.encode(secret)
}

/// Decode a base32 secret. Spaces and hyphens are ignored.
pub fn decode_base32(encoded: &str) -> Result<Vec<u8>, TotpError> {
    let normalized: String = encoded
        .chars()
        .filter(|character| !character.is_whitespace() && *character != '-')
        .map(|character| character.to_ascii_uppercase())
        .collect();

    BASE32_NOPAD
        .decode(normalized.as_bytes())
        .map_err(|_| TotpError::InvalidSecret)
}

/// Build the `otpauth://` provisioning URI used by authenticator apps.
pub fn provisioning_uri(account: &str, secret_base32: &str) -> String {
    let label = format!("{ISSUER}:{account}");
    let issuer = urlencoding::encode(ISSUER);
    format!(
        "otpauth://totp/{}?secret={}&issuer={}&algorithm=SHA1&digits=6&period={}",
        urlencoding::encode(&label),
        secret_base32,
        issuer,
        PERIOD_SECONDS
    )
}

/// Compute the 6-digit code for an absolute Unix timestamp.
pub fn code_at(secret: &[u8], unix_time: u64) -> Result<String, TotpError> {
    code_for_step(secret, unix_time / PERIOD_SECONDS)
}

/// Current Unix time in seconds.
pub fn current_unix_time() -> Result<u64, TotpError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| TotpError::Clock)
}

/// Verify a code against the current time using a +/- one-step window.
///
/// Returns the matched time step when valid. Callers must reject a matched step
/// that is not greater than the last successfully used step for the account to
/// prevent replay within the same window.
pub fn verify_at(secret: &[u8], code: &str, unix_time: u64) -> Result<Option<u64>, TotpError> {
    if code.len() != 6 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Ok(None);
    }

    let current_step = unix_time / PERIOD_SECONDS;
    let candidate_steps = [
        current_step.saturating_add(1),
        current_step,
        current_step.saturating_sub(1),
    ];

    for step in candidate_steps {
        let expected = code_for_step(secret, step)?;
        if bool::from(code.as_bytes().ct_eq(expected.as_bytes())) {
            return Ok(Some(step));
        }
    }

    Ok(None)
}

/// Verify a code against the current system time using a +/- one-step window.
pub fn verify(secret: &[u8], code: &str) -> Result<Option<u64>, TotpError> {
    verify_at(secret, code, current_unix_time()?)
}

fn code_for_step(secret: &[u8], step: u64) -> Result<String, TotpError> {
    let mut mac = HmacSha1::new_from_slice(secret).map_err(|_| TotpError::Crypto)?;
    mac.update(&step.to_be_bytes());
    let digest = mac.finalize().into_bytes();

    let offset = usize::from(digest[19] & 0x0f);
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);

    Ok(format!("{:06}", binary % CODE_MODULO))
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Appendix B uses the ASCII secret "12345678901234567890" for SHA-1.
    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn matches_rfc_6238_sha1_vectors_in_six_digit_form() {
        let vectors = [
            (59, "287082"),
            (1_111_111_109, "081804"),
            (1_234_567_890, "005924"),
            (2_000_000_000, "279037"),
            (20_000_000_000, "353130"),
        ];

        for (unix_time, expected) in vectors {
            assert_eq!(
                code_at(RFC_SECRET, unix_time).expect("code should compute"),
                expected,
                "unexpected code at timestamp {unix_time}"
            );
        }
    }

    #[test]
    fn accepts_previous_and_next_step_but_rejects_outside_window() {
        let now = 59;
        let current = code_at(RFC_SECRET, now).expect("code should compute");
        let next = code_at(RFC_SECRET, now + 30).expect("code should compute");
        let previous = code_at(RFC_SECRET, 29).expect("code should compute");
        let too_far = code_at(RFC_SECRET, now + 90).expect("code should compute");

        assert_eq!(
            verify_at(RFC_SECRET, &current, now).expect("verify should work"),
            Some(1)
        );
        assert_eq!(
            verify_at(RFC_SECRET, &next, now).expect("verify should work"),
            Some(2)
        );
        assert_eq!(
            verify_at(RFC_SECRET, &previous, now).expect("verify should work"),
            Some(0)
        );
        assert_eq!(
            verify_at(RFC_SECRET, &too_far, now).expect("verify should work"),
            None
        );
    }

    #[test]
    fn rejects_malformed_codes() {
        assert_eq!(
            verify_at(RFC_SECRET, "12345", 59).expect("verify should work"),
            None
        );
        assert_eq!(
            verify_at(RFC_SECRET, "abcdef", 59).expect("verify should work"),
            None
        );
        assert_eq!(
            verify_at(RFC_SECRET, "287083", 59).expect("verify should work"),
            None
        );
    }

    #[test]
    fn base32_roundtrip_and_uri() {
        let secret = generate_secret().expect("secret should generate");
        let encoded = encode_base32(&secret);
        assert_eq!(
            decode_base32(&encoded).expect("secret should decode"),
            secret
        );

        let uri = provisioning_uri("admin@example.com", &encoded);
        assert!(uri.starts_with("otpauth://totp/Dmail%3Aadmin%40example.com?"));
        assert!(uri.contains(&format!("secret={encoded}")));
        assert!(uri.contains("issuer=Dmail"));
        assert!(uri.contains("digits=6"));
        assert!(uri.contains("period=30"));
    }
}

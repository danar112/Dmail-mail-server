use argon2::{
    Argon2, PasswordHasher, PasswordVerifier,
    password_hash::{Error as PasswordHashError, phc::PasswordHash},
};

#[derive(Debug)]
pub enum PasswordError {
    Hash,
    #[allow(dead_code)] // Constructed by verify_password, which admin login will use.
    InvalidHash,
    Task,
}

impl std::fmt::Display for PasswordError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Hash => formatter.write_str("password hashing failed"),
            Self::InvalidHash => formatter.write_str("stored password hash is invalid"),
            Self::Task => formatter.write_str("password hashing task failed"),
        }
    }
}

impl std::error::Error for PasswordError {}

/// Hash a password with Argon2id using a fresh random salt.
///
/// The work runs on Tokio's blocking pool so CPU-bound hashing does not stall
/// the async runtime.
pub async fn hash_password(password: String) -> Result<String, PasswordError> {
    tokio::task::spawn_blocking(move || {
        Argon2::default()
            .hash_password(password.as_bytes())
            .map(|hash| hash.to_string())
            .map_err(|_| PasswordError::Hash)
    })
    .await
    .map_err(|_| PasswordError::Task)?
}

/// Verify a password against a stored Argon2id PHC string.
#[allow(dead_code)] // Used by admin login in the next authentication increment.
pub async fn verify_password(password: String, hash: String) -> Result<bool, PasswordError> {
    tokio::task::spawn_blocking(move || {
        let parsed = PasswordHash::new(&hash).map_err(|_| PasswordError::InvalidHash)?;
        match Argon2::default().verify_password(password.as_bytes(), &parsed) {
            Ok(()) => Ok(true),
            Err(PasswordHashError::PasswordInvalid) => Ok(false),
            Err(_) => Err(PasswordError::InvalidHash),
        }
    })
    .await
    .map_err(|_| PasswordError::Task)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn hashes_are_salted_and_verify_correctly() {
        let password = "correct horse battery staple".to_owned();

        let first = hash_password(password.clone())
            .await
            .expect("password should hash");
        let second = hash_password(password.clone())
            .await
            .expect("password should hash");

        assert!(first.starts_with("$argon2id$"));
        assert_ne!(first, second, "each hash must use a fresh salt");
        assert!(
            verify_password(password.clone(), first.clone())
                .await
                .expect("password should verify")
        );
        assert!(
            !verify_password("wrong password".to_owned(), first)
                .await
                .expect("wrong password should be rejected")
        );
    }

    #[tokio::test]
    async fn invalid_hash_is_an_error() {
        let result = verify_password("anything".to_owned(), "not-a-phc-hash".to_owned()).await;
        assert!(matches!(result, Err(PasswordError::InvalidHash)));
    }
}

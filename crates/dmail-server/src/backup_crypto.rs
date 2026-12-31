//! Client-side encryption for Dmail backup artifacts.
//!
//! Files are encrypted as `DMENC1` containers: an authenticated header followed
//! by independently authenticated 1 MiB chunks. The 32-byte key is supplied by
//! the operator (64 lowercase/uppercase hex characters) and is never embedded
//! in the artifacts.

use std::{
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use chacha20poly1305::{
    ChaCha20Poly1305,
    aead::{Aead, KeyInit, Payload},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::crypto::random_bytes;

const MAGIC: &[u8; 8] = b"DMENC1\0\0";
const HEADER_LEN: usize = 24;
const CHUNK_SIZE: usize = 1024 * 1024;
const TAG_SIZE: usize = 16;
const MAX_CHUNK_SIZE: usize = 16 * 1024 * 1024;

/// Parse a 64-character hexadecimal backup encryption key.
pub fn parse_backup_key(raw: &str) -> Result<[u8; 32], String> {
    let value = raw.trim();
    if value.len() != 64 {
        return Err("Backup encryption key must be exactly 64 hexadecimal characters.".to_owned());
    }
    let bytes = value.as_bytes();
    let mut key = [0_u8; 32];
    for (index, slot) in key.iter_mut().enumerate() {
        let high = hex_nibble(bytes[index * 2]).ok_or_else(|| {
            "Backup encryption key must contain only hexadecimal characters.".to_owned()
        })?;
        let low = hex_nibble(bytes[index * 2 + 1]).ok_or_else(|| {
            "Backup encryption key must contain only hexadecimal characters.".to_owned()
        })?;
        *slot = (high << 4) | low;
    }
    Ok(key)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Return true when a file begins with the Dmail encrypted backup magic.
pub async fn is_encrypted_backup(path: &Path) -> Result<bool, String> {
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|error| format!("Could not open backup file {}: {error}", path.display()))?;
    let mut header = [0_u8; 8];
    match file.read_exact(&mut header).await {
        Ok(_) => Ok(&header == MAGIC),
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(error) => Err(format!(
            "Could not read backup file {}: {error}",
            path.display()
        )),
    }
}

fn build_header(original_size: u64, chunk_size: u32, nonce_prefix: [u8; 4]) -> [u8; HEADER_LEN] {
    let mut header = [0_u8; HEADER_LEN];
    header[..8].copy_from_slice(MAGIC);
    header[8..16].copy_from_slice(&original_size.to_be_bytes());
    header[16..20].copy_from_slice(&chunk_size.to_be_bytes());
    header[20..24].copy_from_slice(&nonce_prefix);
    header
}

fn chunk_nonce(prefix: [u8; 4], index: u64) -> [u8; 12] {
    let mut nonce = [0_u8; 12];
    nonce[..4].copy_from_slice(&prefix);
    nonce[4..12].copy_from_slice(&index.to_be_bytes());
    nonce
}

fn chunk_aad(header: &[u8; HEADER_LEN], index: u64) -> [u8; HEADER_LEN + 8] {
    let mut aad = [0_u8; HEADER_LEN + 8];
    aad[..HEADER_LEN].copy_from_slice(header);
    aad[HEADER_LEN..].copy_from_slice(&index.to_be_bytes());
    aad
}

fn cipher(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(key.into())
}

#[cfg(unix)]
fn set_file_mode(path: &Path, mode: u32) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
        .map_err(|error| format!("Could not set permissions on {}: {error}", path.display()))
}

#[cfg(not(unix))]
fn set_file_mode(_path: &Path, _mode: u32) -> Result<(), String> {
    Ok(())
}

/// Encrypt `input` into a new `DMENC1` file at `output` and return its size.
pub async fn encrypt_backup_file(
    input: &Path,
    output: &Path,
    key: &[u8; 32],
) -> Result<u64, String> {
    let original_size = tokio::fs::metadata(input)
        .await
        .map_err(|error| format!("Could not read {} metadata: {error}", input.display()))?
        .len();
    let nonce_prefix =
        random_bytes::<4>().map_err(|error| format!("Could not generate nonce: {error}"))?;
    let header = build_header(original_size, CHUNK_SIZE as u32, nonce_prefix);
    let cipher = cipher(key);

    let mut source = tokio::fs::File::open(input)
        .await
        .map_err(|error| format!("Could not open {}: {error}", input.display()))?;
    let mut target = tokio::fs::File::create(output)
        .await
        .map_err(|error| format!("Could not create {}: {error}", output.display()))?;
    target
        .write_all(&header)
        .await
        .map_err(|error| format!("Could not write encrypted header: {error}"))?;

    let mut buffer = vec![0_u8; CHUNK_SIZE];
    let mut remaining = original_size;
    let mut index = 0_u64;
    while remaining > 0 {
        let length = usize::try_from(remaining.min(CHUNK_SIZE as u64))
            .map_err(|_| "Backup chunk length overflow.".to_owned())?;
        source
            .read_exact(&mut buffer[..length])
            .await
            .map_err(|error| format!("Could not read backup file: {error}"))?;
        let nonce = chunk_nonce(nonce_prefix, index);
        let aad = chunk_aad(&header, index);
        let encrypted = cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &buffer[..length],
                    aad: &aad,
                },
            )
            .map_err(|_| "Could not encrypt backup chunk.".to_owned())?;
        target
            .write_all(&encrypted)
            .await
            .map_err(|error| format!("Could not write encrypted backup chunk: {error}"))?;
        remaining -= length as u64;
        index += 1;
    }
    if index == 0 {
        // Authenticate the header and key even for an empty input file.
        let nonce = chunk_nonce(nonce_prefix, 0);
        let aad = chunk_aad(&header, 0);
        let encrypted = cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &[],
                    aad: &aad,
                },
            )
            .map_err(|_| "Could not encrypt backup chunk.".to_owned())?;
        target
            .write_all(&encrypted)
            .await
            .map_err(|error| format!("Could not write encrypted backup chunk: {error}"))?;
    }
    target
        .flush()
        .await
        .map_err(|error| format!("Could not flush encrypted backup: {error}"))?;
    drop(target);
    set_file_mode(output, 0o600)?;
    let encrypted_size = tokio::fs::metadata(output)
        .await
        .map_err(|error| format!("Could not read {} metadata: {error}", output.display()))?
        .len();
    Ok(encrypted_size)
}

/// Decrypt a `DMENC1` file at `input` into `output` and return plaintext size.
pub async fn decrypt_backup_file(
    input: &Path,
    output: &Path,
    key: &[u8; 32],
) -> Result<u64, String> {
    let mut source = tokio::fs::File::open(input).await.map_err(|error| {
        format!(
            "Could not open encrypted backup {}: {error}",
            input.display()
        )
    })?;
    let mut header = [0_u8; HEADER_LEN];
    source
        .read_exact(&mut header)
        .await
        .map_err(|_| "Encrypted backup is truncated (incomplete header).".to_owned())?;
    if &header[..8] != MAGIC {
        return Err("File is not a Dmail encrypted backup.".to_owned());
    }
    let original_size = u64::from_be_bytes(
        header[8..16]
            .try_into()
            .map_err(|_| "Invalid backup header.".to_owned())?,
    );
    let chunk_size = u32::from_be_bytes(
        header[16..20]
            .try_into()
            .map_err(|_| "Invalid backup header.".to_owned())?,
    ) as usize;
    if chunk_size == 0 || chunk_size > MAX_CHUNK_SIZE {
        return Err("Encrypted backup has an invalid chunk size.".to_owned());
    }
    let mut nonce_prefix = [0_u8; 4];
    nonce_prefix.copy_from_slice(&header[20..24]);
    let cipher = cipher(key);

    let mut target = tokio::fs::File::create(output)
        .await
        .map_err(|error| format!("Could not create {}: {error}", output.display()))?;
    let mut buffer = vec![0_u8; chunk_size + TAG_SIZE];
    let mut remaining = original_size;
    let mut index = 0_u64;
    while remaining > 0 {
        let plain_length = usize::try_from(remaining.min(chunk_size as u64))
            .map_err(|_| "Backup chunk length overflow.".to_owned())?;
        let cipher_length = plain_length + TAG_SIZE;
        source
            .read_exact(&mut buffer[..cipher_length])
            .await
            .map_err(|_| "Encrypted backup is truncated.".to_owned())?;
        let nonce = chunk_nonce(nonce_prefix, index);
        let aad = chunk_aad(&header, index);
        let plaintext = cipher
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: &buffer[..cipher_length],
                    aad: &aad,
                },
            )
            .map_err(|_| {
                "Encrypted backup authentication failed (wrong key or corrupt data).".to_owned()
            })?;
        if plaintext.len() != plain_length {
            return Err("Encrypted backup chunk has an unexpected size.".to_owned());
        }
        target
            .write_all(&plaintext)
            .await
            .map_err(|error| format!("Could not write decrypted backup: {error}"))?;
        remaining -= plain_length as u64;
        index += 1;
    }
    if original_size == 0 {
        source
            .read_exact(&mut buffer[..TAG_SIZE])
            .await
            .map_err(|_| "Encrypted backup is truncated.".to_owned())?;
        let nonce = chunk_nonce(nonce_prefix, 0);
        let aad = chunk_aad(&header, 0);
        let plaintext = cipher
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: &buffer[..TAG_SIZE],
                    aad: &aad,
                },
            )
            .map_err(|_| {
                "Encrypted backup authentication failed (wrong key or corrupt data).".to_owned()
            })?;
        if !plaintext.is_empty() {
            return Err("Encrypted backup chunk has an unexpected size.".to_owned());
        }
    }
    let mut trailing = [0_u8; 1];
    if source
        .read(&mut trailing)
        .await
        .map_err(|error| format!("Could not check encrypted backup end: {error}"))?
        != 0
    {
        return Err("Encrypted backup has unexpected trailing data.".to_owned());
    }
    target
        .flush()
        .await
        .map_err(|error| format!("Could not flush decrypted backup: {error}"))?;
    drop(target);
    set_file_mode(output, 0o600)?;
    Ok(original_size)
}

fn append_enc(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".enc");
    PathBuf::from(name)
}

fn temp_path_for(path: &Path, label: &str) -> Result<PathBuf, String> {
    let token = data_encoding::HEXLOWER.encode(
        &random_bytes::<8>().map_err(|error| format!("Could not generate temp name: {error}"))?,
    );
    Ok(path.with_file_name(format!(".dmail-{label}-{token}.tmp")))
}

pub(crate) fn list_backup_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    collect_directory_files(root)
}

fn collect_directory_files(root: &Path) -> Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let entries = std::fs::read_dir(&directory)
            .map_err(|error| format!("Could not read {}: {error}", directory.display()))?;
        let mut entries: Vec<_> = entries
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| format!("Could not read {}: {error}", directory.display()))?;
        entries.sort_by_key(|entry| entry.path());
        for entry in entries {
            let file_type = entry.file_type().map_err(|error| {
                format!("Could not inspect {}: {error}", entry.path().display())
            })?;
            if file_type.is_symlink() {
                return Err(format!(
                    "Refusing to process symlink in backup directory: {}",
                    entry.path().display()
                ));
            }
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                files.push(entry.path());
            } else {
                return Err(format!(
                    "Unsupported special file in backup directory: {}",
                    entry.path().display()
                ));
            }
        }
    }
    files.sort();
    Ok(files)
}

/// Encrypt every file in a Stalwart backup directory in place, appending
/// `.enc` to each file name and removing the plaintext original.
pub async fn encrypt_backup_directory(root: &Path, key: &[u8; 32]) -> Result<(u64, usize), String> {
    let files = collect_directory_files(root)?;
    if files.is_empty() {
        return Err("Backup directory contains no files to encrypt.".to_owned());
    }
    let mut total_size = 0_u64;
    for file in &files {
        let temp = temp_path_for(file, "enc")?;
        let result = async {
            let size = encrypt_backup_file(file, &temp, key).await?;
            tokio::fs::remove_file(file).await.map_err(|error| {
                format!(
                    "Could not remove plaintext backup file {}: {error}",
                    file.display()
                )
            })?;
            let encrypted = append_enc(file);
            tokio::fs::rename(&temp, &encrypted)
                .await
                .map_err(|error| {
                    format!(
                        "Could not finalize encrypted backup file {}: {error}",
                        encrypted.display()
                    )
                })?;
            Ok::<u64, String>(size)
        }
        .await;
        match result {
            Ok(size) => total_size += size,
            Err(error) => {
                let _ = tokio::fs::remove_file(&temp).await;
                return Err(error);
            }
        }
    }
    Ok((total_size, files.len()))
}

/// Decrypt a directory of `.enc` Stalwart backup files into a clean output
/// directory, restoring the original relative paths (without `.enc`).
pub async fn decrypt_backup_directory(
    input: &Path,
    output: &Path,
    key: &[u8; 32],
) -> Result<(u64, usize), String> {
    if output.exists() {
        let mut entries = tokio::fs::read_dir(output)
            .await
            .map_err(|error| format!("Could not inspect output directory: {error}"))?;
        if entries
            .next_entry()
            .await
            .map_err(|error| error.to_string())?
            .is_some()
        {
            return Err(format!(
                "Output directory {} must be empty or not exist.",
                output.display()
            ));
        }
    }
    tokio::fs::create_dir_all(output)
        .await
        .map_err(|error| format!("Could not create output directory: {error}"))?;
    set_file_mode(output, 0o700)?;
    let files = collect_directory_files(input)?;
    if files.is_empty() {
        return Err("Encrypted backup directory contains no files.".to_owned());
    }
    let mut total_size = 0_u64;
    for file in &files {
        let relative = file
            .strip_prefix(input)
            .map_err(|_| "Encrypted backup path traversal detected.".to_owned())?;
        let relative_text = relative
            .to_str()
            .ok_or_else(|| "Encrypted backup file names must be valid UTF-8.".to_owned())?;
        let plain_relative = relative_text.strip_suffix(".enc").ok_or_else(|| {
            format!("Encrypted backup file is missing .enc suffix: {relative_text}")
        })?;
        let destination = output.join(plain_relative);
        if let Some(parent) = destination.parent() {
            tokio::fs::create_dir_all(parent)
                .await
                .map_err(|error| format!("Could not create output directory: {error}"))?;
        }
        let size = decrypt_backup_file(file, &destination, key).await?;
        total_size += size;
    }
    Ok((total_size, files.len()))
}

/// Generate a unique temporary path in the same directory for safe restore or
/// encryption operations.
pub fn temporary_backup_path(directory: &Path) -> Result<PathBuf, String> {
    let epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    let token = data_encoding::HEXLOWER.encode(
        &random_bytes::<8>().map_err(|error| format!("Could not generate temp name: {error}"))?,
    );
    Ok(directory.join(format!(".dmail-tmp-{epoch}-{token}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "dmail-backup-crypto-{label}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("temp dir");
        path
    }

    #[test]
    fn parses_backup_keys() {
        let key = parse_backup_key(&"0a".repeat(32)).unwrap();
        assert_eq!(key[0], 0x0a);
        assert!(parse_backup_key("abcd").is_err());
        assert!(parse_backup_key(&"zz".repeat(32)).is_err());
    }

    #[tokio::test]
    async fn encrypts_and_decrypts_empty_and_multichunk_files() {
        let root = temp_dir("roundtrip");
        let key = parse_backup_key(&"11".repeat(32)).unwrap();
        let wrong = parse_backup_key(&"22".repeat(32)).unwrap();

        for (name, contents) in [
            ("empty.bin", Vec::new()),
            ("small.bin", b"hello backup".to_vec()),
            (
                "multi.bin",
                (0..(CHUNK_SIZE + 17)).map(|i| (i % 251) as u8).collect(),
            ),
        ] {
            let plain = root.join(name);
            std::fs::write(&plain, &contents).unwrap();
            let encrypted = root.join(format!("{name}.enc"));
            let decrypted = root.join(format!("{name}.out"));
            let encrypted_size = encrypt_backup_file(&plain, &encrypted, &key).await.unwrap();
            assert!(encrypted_size >= HEADER_LEN as u64 + TAG_SIZE as u64);
            let bytes = std::fs::read(&encrypted).unwrap();
            assert!(bytes.starts_with(MAGIC));
            assert!(is_encrypted_backup(&encrypted).await.unwrap());
            assert!(!is_encrypted_backup(&plain).await.unwrap());
            assert!(
                decrypt_backup_file(&encrypted, &root.join("wrong.out"), &wrong)
                    .await
                    .is_err()
            );
            let size = decrypt_backup_file(&encrypted, &decrypted, &key)
                .await
                .unwrap();
            assert_eq!(size, contents.len() as u64);
            assert_eq!(std::fs::read(&decrypted).unwrap(), contents);
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn rejects_tampered_truncated_and_trailing_encrypted_files() {
        let root = temp_dir("tamper");
        let key = parse_backup_key(&"33".repeat(32)).unwrap();
        let plain = root.join("plain.bin");
        std::fs::write(&plain, b"important backup content").unwrap();
        let encrypted = root.join("plain.enc");
        encrypt_backup_file(&plain, &encrypted, &key).await.unwrap();
        let original = std::fs::read(&encrypted).unwrap();

        let mut tampered = original.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        let tampered_path = root.join("tampered.enc");
        std::fs::write(&tampered_path, &tampered).unwrap();
        assert!(
            decrypt_backup_file(&tampered_path, &root.join("t.out"), &key)
                .await
                .is_err()
        );

        let truncated_path = root.join("truncated.enc");
        std::fs::write(&truncated_path, &original[..original.len() - 4]).unwrap();
        assert!(
            decrypt_backup_file(&truncated_path, &root.join("t.out"), &key)
                .await
                .is_err()
        );

        let mut trailing = original.clone();
        trailing.push(0);
        let trailing_path = root.join("trailing.enc");
        std::fs::write(&trailing_path, &trailing).unwrap();
        assert!(
            decrypt_backup_file(&trailing_path, &root.join("t.out"), &key)
                .await
                .is_err()
        );

        let mut bad_magic = original.clone();
        bad_magic[0] ^= 0xff;
        let bad_magic_path = root.join("bad.enc");
        std::fs::write(&bad_magic_path, &bad_magic).unwrap();
        assert!(
            decrypt_backup_file(&bad_magic_path, &root.join("t.out"), &key)
                .await
                .is_err()
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn encrypts_and_decrypts_directory_trees() {
        let root = temp_dir("tree");
        let source = root.join("source");
        std::fs::create_dir_all(source.join("data")).unwrap();
        std::fs::write(source.join("manifest.json"), b"{\"name\":\"backup\"}").unwrap();
        std::fs::write(source.join("data/chunk.bin"), [7_u8; 64]).unwrap();
        let key = parse_backup_key(&"44".repeat(32)).unwrap();
        let (encrypted_size, count) = encrypt_backup_directory(&source, &key).await.unwrap();
        assert_eq!(count, 2);
        assert!(encrypted_size > 0);
        assert!(!source.join("manifest.json").exists());
        assert!(source.join("manifest.json.enc").exists());
        assert!(source.join("data/chunk.bin.enc").exists());

        let output = root.join("decrypted");
        let (size, count) = decrypt_backup_directory(&source, &output, &key)
            .await
            .unwrap();
        assert_eq!(count, 2);
        assert!(size > 0);
        assert_eq!(
            std::fs::read(output.join("manifest.json")).unwrap(),
            b"{\"name\":\"backup\"}"
        );
        assert_eq!(
            std::fs::read(output.join("data/chunk.bin")).unwrap(),
            vec![7_u8; 64]
        );
        assert!(
            decrypt_backup_directory(&source, &output, &key)
                .await
                .is_err()
        );
        let _ = std::fs::remove_dir_all(root);
    }
}

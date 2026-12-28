//! Minimal S3-compatible client using AWS Signature Version 4.
//!
//! Used by Dmail to verify backup targets, upload SQLite snapshots, and apply
//! backup retention. Stalwart uses the same endpoint and credentials through
//! its native S3 backup target for mail data.

use std::{
    collections::HashSet,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};

use hmac::{Hmac, KeyInit, Mac};
use reqwest::{
    Body, Method, RequestBuilder, Url,
    header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, HOST},
};
use sha2::{Digest, Sha256};
use tokio::{
    fs::File,
    io::{AsyncReadExt, BufReader},
    sync::Semaphore,
    task::JoinSet,
};
use tokio_util::io::ReaderStream;

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const DELETE_CONCURRENCY: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum S3Error {
    InvalidConfiguration(String),
    Transport(String),
    Http { status: u16, detail: Option<String> },
    InvalidResponse(String),
}

impl std::fmt::Display for S3Error {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidConfiguration(message) => {
                write!(formatter, "invalid S3 configuration: {message}")
            }
            Self::Transport(message) => {
                write!(formatter, "S3 endpoint could not be reached: {message}")
            }
            Self::Http { status, detail } => match detail {
                Some(detail) => write!(formatter, "S3 returned HTTP {status}: {detail}"),
                None => write!(formatter, "S3 returned HTTP {status}"),
            },
            Self::InvalidResponse(message) => write!(formatter, "invalid S3 response: {message}"),
        }
    }
}

impl std::error::Error for S3Error {}

/// S3-compatible endpoint configuration. The secret is never included in debug output.
#[derive(Clone, PartialEq, Eq)]
pub struct S3Config {
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key: String,
    pub secret_key: String,
}

impl std::fmt::Debug for S3Config {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("S3Config")
            .field("endpoint", &self.endpoint)
            .field("region", &self.region)
            .field("bucket", &self.bucket)
            .field("access_key", &self.access_key)
            .field("secret_key", &"[redacted]")
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3Object {
    pub key: String,
    pub size: u64,
}

#[derive(Debug, Clone)]
struct S3ListPage {
    objects: Vec<S3Object>,
    prefixes: Vec<String>,
    next_token: Option<String>,
}

#[derive(Clone)]
pub struct S3Client {
    config: S3Config,
    endpoint: String,
    host: String,
    http: reqwest::Client,
}

impl std::fmt::Debug for S3Client {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("S3Client")
            .field("endpoint", &self.endpoint)
            .field("bucket", &self.config.bucket)
            .finish()
    }
}

impl S3Client {
    pub fn new(config: S3Config) -> Result<Self, S3Error> {
        let endpoint = validate_endpoint(&config.endpoint)?;
        let url = Url::parse(&endpoint)
            .map_err(|_| S3Error::InvalidConfiguration("endpoint URL is invalid.".to_owned()))?;
        let host_name = url
            .host_str()
            .filter(|host| !host.is_empty())
            .ok_or_else(|| S3Error::InvalidConfiguration("endpoint URL has no host.".to_owned()))?;
        let host = match url.port() {
            Some(port) => format!("{host_name}:{port}"),
            None => host_name.to_owned(),
        };
        let http = reqwest::Client::builder()
            .timeout(REQUEST_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| S3Error::Transport(error.to_string()))?;
        Ok(Self {
            config,
            endpoint,
            host,
            http,
        })
    }

    /// Check that the bucket is reachable and the credentials are accepted.
    pub async fn test_connection(&self) -> Result<(), S3Error> {
        let page = self.list_page("", Some("/"), None, Some(1)).await?;
        let _ = page;
        Ok(())
    }

    /// List every object under a prefix.
    pub async fn list_objects(&self, prefix: &str) -> Result<Vec<S3Object>, S3Error> {
        let mut objects = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let page = self.list_page(prefix, None, token.as_deref(), None).await?;
            objects.extend(page.objects);
            match page.next_token {
                Some(next) => token = Some(next),
                None => break,
            }
        }
        Ok(objects)
    }

    /// List immediate child prefixes under a prefix, treating `/` as delimiter.
    pub async fn list_prefixes(&self, prefix: &str) -> Result<Vec<String>, S3Error> {
        let mut prefixes = Vec::new();
        let mut token: Option<String> = None;
        loop {
            let page = self
                .list_page(prefix, Some("/"), token.as_deref(), None)
                .await?;
            prefixes.extend(page.prefixes);
            match page.next_token {
                Some(next) => token = Some(next),
                None => break,
            }
        }
        Ok(prefixes)
    }

    /// Upload a file with a precomputed payload hash and a streaming body.
    pub async fn put_file(&self, key: &str, path: &Path) -> Result<u64, S3Error> {
        let (size, payload_hash) = hash_file(path).await?;
        let file = File::open(path).await.map_err(|error| {
            S3Error::InvalidConfiguration(format!("could not open file for upload: {error}"))
        })?;
        let body = Body::wrap_stream(ReaderStream::new(BufReader::new(file)));
        let request = self
            .signed_request(Method::PUT, key, &[], &payload_hash)?
            .header(CONTENT_TYPE, "application/octet-stream")
            .header(CONTENT_LENGTH, size)
            .body(body);
        self.send_expect_success(request).await?;
        Ok(size)
    }

    /// Delete one object; deleting a missing object is treated as success.
    pub async fn delete_object(&self, key: &str) -> Result<(), S3Error> {
        let request = self.signed_request(Method::DELETE, key, &[], EMPTY_SHA256)?;
        let response = request
            .send()
            .await
            .map_err(|error| S3Error::Transport(error.to_string()))?;
        let status = response.status();
        if status.is_success() || status.as_u16() == 404 {
            return Ok(());
        }
        Err(self.http_error(response).await)
    }

    /// Delete every object under a prefix with bounded concurrency.
    pub async fn delete_prefix(&self, prefix: &str) -> Result<usize, S3Error> {
        let objects = self.list_objects(prefix).await?;
        let keys: Vec<String> = objects.into_iter().map(|object| object.key).collect();
        if keys.is_empty() {
            return Ok(0);
        }
        let semaphore = Arc::new(Semaphore::new(DELETE_CONCURRENCY));
        let mut tasks = JoinSet::new();
        let mut keys = keys.into_iter();
        let mut deleted = 0_usize;
        let mut first_error: Option<S3Error> = None;

        loop {
            while tasks.len() < DELETE_CONCURRENCY {
                let Some(key) = keys.next() else {
                    break;
                };
                let client = self.clone();
                let permit = semaphore
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|error| S3Error::InvalidResponse(error.to_string()))?;
                tasks.spawn(async move {
                    let _permit = permit;
                    client.delete_object(&key).await
                });
            }
            let Some(result) = tasks.join_next().await else {
                break;
            };
            match result {
                Ok(Ok(())) => deleted += 1,
                Ok(Err(error)) => {
                    if first_error.is_none() {
                        first_error = Some(error);
                    }
                }
                Err(error) => {
                    if first_error.is_none() {
                        first_error = Some(S3Error::InvalidResponse(format!(
                            "S3 delete task failed: {error}"
                        )));
                    }
                }
            }
            if first_error.is_some() && keys.len() > 0 {
                // Finish remaining tasks but stop scheduling new work.
                keys = Vec::new().into_iter();
            }
        }
        if let Some(error) = first_error {
            return Err(error);
        }
        Ok(deleted)
    }

    async fn list_page(
        &self,
        prefix: &str,
        delimiter: Option<&str>,
        continuation_token: Option<&str>,
        max_keys: Option<u32>,
    ) -> Result<S3ListPage, S3Error> {
        let mut query: Vec<(String, String)> = vec![
            ("list-type".to_owned(), "2".to_owned()),
            ("prefix".to_owned(), prefix.to_owned()),
        ];
        if let Some(delimiter) = delimiter {
            query.push(("delimiter".to_owned(), delimiter.to_owned()));
        }
        if let Some(token) = continuation_token {
            query.push(("continuation-token".to_owned(), token.to_owned()));
        }
        if let Some(max_keys) = max_keys {
            query.push(("max-keys".to_owned(), max_keys.to_string()));
        }
        // Query strings are fixed by Dmail; keep the canonical ordering deterministic.
        let request = self.signed_bucket_request(Method::GET, &query, EMPTY_SHA256)?;
        let response = request
            .send()
            .await
            .map_err(|error| S3Error::Transport(error.to_string()))?;
        if !response.status().is_success() {
            return Err(self.http_error(response).await);
        }
        let body = response
            .bytes()
            .await
            .map_err(|error| S3Error::Transport(error.to_string()))?;
        if body.len() > MAX_RESPONSE_BYTES {
            return Err(S3Error::InvalidResponse(
                "bucket listing response is too large".to_owned(),
            ));
        }
        let text = String::from_utf8_lossy(&body);
        parse_list_response(&text)
    }

    fn signed_request(
        &self,
        method: Method,
        key: &str,
        query: &[(String, String)],
        payload_hash: &str,
    ) -> Result<RequestBuilder, S3Error> {
        let canonical_uri = format!(
            "/{}/{}",
            aws_encode(&self.config.bucket),
            encode_key_path(key)
        );
        self.build_signed(method, canonical_uri, query, payload_hash)
    }

    fn signed_bucket_request(
        &self,
        method: Method,
        query: &[(String, String)],
        payload_hash: &str,
    ) -> Result<RequestBuilder, S3Error> {
        let canonical_uri = format!("/{}", aws_encode(&self.config.bucket));
        self.build_signed(method, canonical_uri, query, payload_hash)
    }

    fn build_signed(
        &self,
        method: Method,
        canonical_uri: String,
        query: &[(String, String)],
        payload_hash: &str,
    ) -> Result<RequestBuilder, S3Error> {
        let mut encoded_query: Vec<(String, String)> = query
            .iter()
            .map(|(key, value)| (aws_encode(key), aws_encode(value)))
            .collect();
        encoded_query.sort();
        let canonical_query = encoded_query
            .iter()
            .map(|(key, value)| format!("{key}={value}"))
            .collect::<Vec<_>>()
            .join("&");

        let now = SystemTime::now();
        let rfc3339 = crate::doctor::format_rfc3339(now);
        let amz_date = format!(
            "{}{}{}T{}{}{}Z",
            &rfc3339[0..4],
            &rfc3339[5..7],
            &rfc3339[8..10],
            &rfc3339[11..13],
            &rfc3339[14..16],
            &rfc3339[17..19]
        );
        let date_stamp = format!("{}{}{}", &rfc3339[0..4], &rfc3339[5..7], &rfc3339[8..10]);

        let canonical_headers = format!(
            "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
            self.host, payload_hash, amz_date
        );
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method.as_str(),
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash
        );
        let scope = format!("{date_stamp}/{}/s3/aws4_request", self.config.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );
        let signing_key = signing_key(&self.config.secret_key, &date_stamp, &self.config.region);
        let signature = hex_lower(&hmac_sha256(&signing_key, string_to_sign.as_bytes()));
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            self.config.access_key
        );

        let url = if canonical_query.is_empty() {
            format!("{}{}", self.endpoint, canonical_uri)
        } else {
            format!("{}{}?{}", self.endpoint, canonical_uri, canonical_query)
        };
        let request = self
            .http
            .request(method, url)
            .header(HOST, &self.host)
            .header("x-amz-content-sha256", payload_hash)
            .header("x-amz-date", amz_date)
            .header(AUTHORIZATION, authorization)
            .header("accept", "application/xml");
        Ok(request)
    }

    async fn send_expect_success(
        &self,
        request: RequestBuilder,
    ) -> Result<reqwest::Response, S3Error> {
        let response = request
            .send()
            .await
            .map_err(|error| S3Error::Transport(error.to_string()))?;
        if !response.status().is_success() {
            return Err(self.http_error(response).await);
        }
        Ok(response)
    }

    async fn http_error(&self, response: reqwest::Response) -> S3Error {
        let status = response.status().as_u16();
        let body = response.bytes().await.unwrap_or_default();
        let text = String::from_utf8_lossy(&body);
        let code = extract_tag(&text, "Code");
        let message = extract_tag(&text, "Message");
        let detail = match (code, message) {
            (Some(code), Some(message)) => {
                let summary = format!("{code}: {message}");
                Some(summary.chars().take(240).collect())
            }
            (Some(code), None) => Some(code.chars().take(120).collect()),
            (None, Some(message)) => Some(message.chars().take(240).collect()),
            (None, None) => None,
        };
        S3Error::Http { status, detail }
    }
}

fn signing_key(secret: &str, date: &str, region: &str) -> Vec<u8> {
    let initial = format!("AWS4{secret}");
    let date_key = hmac_sha256(initial.as_bytes(), date.as_bytes());
    let region_key = hmac_sha256(&date_key, region.as_bytes());
    let service_key = hmac_sha256(&region_key, b"s3");
    hmac_sha256(&service_key, b"aws4_request")
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex_lower(&digest)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn encode_key_path(key: &str) -> String {
    key.split('/').map(aws_encode).collect::<Vec<_>>().join("/")
}

fn aws_encode(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char);
            }
            _ => {
                encoded.push('%');
                encoded.push_str(&format!("{byte:02X}"));
            }
        }
    }
    encoded
}

pub(crate) fn normalize_endpoint(raw: &str) -> Result<String, S3Error> {
    validate_endpoint(raw)
}

fn validate_endpoint(raw: &str) -> Result<String, S3Error> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(S3Error::InvalidConfiguration(
            "endpoint URL is required.".to_owned(),
        ));
    }
    let url = Url::parse(trimmed)
        .map_err(|_| S3Error::InvalidConfiguration("endpoint URL is invalid.".to_owned()))?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err(S3Error::InvalidConfiguration(
            "endpoint URL must use http or https.".to_owned(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(S3Error::InvalidConfiguration(
            "endpoint URL must not contain credentials.".to_owned(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(S3Error::InvalidConfiguration(
            "endpoint URL must not contain a query string or fragment.".to_owned(),
        ));
    }
    if url.path() != "/" && !url.path().is_empty() {
        return Err(S3Error::InvalidConfiguration(
            "endpoint URL must not contain a path.".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

async fn hash_file(path: &Path) -> Result<(u64, String), S3Error> {
    let mut file = File::open(path).await.map_err(|error| {
        S3Error::InvalidConfiguration(format!("could not open snapshot for upload: {error}"))
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024];
    let mut size = 0_u64;
    loop {
        let read = file.read(&mut buffer).await.map_err(|error| {
            S3Error::Transport(format!("could not read snapshot for upload: {error}"))
        })?;
        if read == 0 {
            break;
        }
        size += read as u64;
        hasher.update(&buffer[..read]);
    }
    Ok((size, hex_lower(&hasher.finalize())))
}

fn parse_list_response(xml: &str) -> Result<S3ListPage, S3Error> {
    let mut objects = Vec::new();
    for block in extract_blocks(xml, "Contents") {
        let Some(key) = extract_tag(block, "Key") else {
            continue;
        };
        let size = extract_tag(block, "Size")
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or(0);
        objects.push(S3Object { key, size });
    }
    let mut prefixes = Vec::new();
    let mut seen = HashSet::new();
    for block in extract_blocks(xml, "CommonPrefixes") {
        if let Some(prefix) = extract_tag(block, "Prefix")
            && seen.insert(prefix.clone())
        {
            prefixes.push(prefix);
        }
    }
    let truncated =
        extract_tag(xml, "IsTruncated").is_some_and(|value| value.eq_ignore_ascii_case("true"));
    let next_token = if truncated {
        let token = extract_tag(xml, "NextContinuationToken").ok_or_else(|| {
            S3Error::InvalidResponse(
                "truncated bucket listing has no continuation token".to_owned(),
            )
        })?;
        Some(token)
    } else {
        None
    };
    Ok(S3ListPage {
        objects,
        prefixes,
        next_token,
    })
}

fn extract_blocks<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut blocks = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find(&open) {
        let after_open = &rest[start + open.len()..];
        let Some(end) = after_open.find(&close) else {
            break;
        };
        blocks.push(&after_open[..end]);
        rest = &after_open[end + close.len()..];
    }
    blocks
}

fn extract_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    Some(unescape_xml(&xml[start..end]))
}

fn unescape_xml(value: &str) -> String {
    value
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_s3_paths_and_query_values() {
        assert_eq!(aws_encode("a b/c~d"), "a%20b%2Fc~d");
        assert_eq!(
            encode_key_path("dmail/stalwart/backup-1/chunk 1.bin"),
            "dmail/stalwart/backup-1/chunk%201.bin"
        );
    }

    #[test]
    fn signing_key_is_deterministic_and_region_specific() {
        let key = signing_key(
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "20130524",
            "us-east-1",
        );
        assert_eq!(key.len(), 32);
        assert_eq!(hex_lower(&key).len(), 64);
        assert_ne!(
            key,
            signing_key(
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
                "20130524",
                "eu-west-1"
            )
        );
    }

    #[test]
    fn parses_bucket_listings_and_prefixes() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>token&amp;2</NextContinuationToken>
  <Contents><Key>dmail/a%20b</Key><Size>42</Size></Contents>
  <CommonPrefixes><Prefix>dmail/stalwart/backup-1/</Prefix></CommonPrefixes>
</ListBucketResult>"#;
        let page = parse_list_response(xml).unwrap();
        assert_eq!(
            page.objects,
            vec![S3Object {
                key: "dmail/a%20b".to_owned(),
                size: 42
            }]
        );
        assert_eq!(page.prefixes, vec!["dmail/stalwart/backup-1/"]);
        assert_eq!(page.next_token.as_deref(), Some("token&2"));
    }
    #[test]
    fn validates_endpoint_urls() {
        assert_eq!(
            validate_endpoint("http://127.0.0.1:9000/").unwrap(),
            "http://127.0.0.1:9000"
        );
        assert!(validate_endpoint("ftp://example.test").is_err());
        assert!(validate_endpoint("https://user:pass@example.test").is_err());
        assert!(validate_endpoint("https://example.test/path").is_err());
    }
}

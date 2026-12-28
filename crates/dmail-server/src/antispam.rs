//! Global antispam settings and domain allow/deny lists backed by Stalwart.

use std::collections::HashSet;

use axum::{
    Json,
    extract::{State, rejection::JsonRejection},
    http::HeaderMap,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sqlx::{Row, SqlitePool};

use crate::{
    AppState,
    admin::{map_stalwart_error, require_stalwart},
    auth::{AuditEntry, VerifiedAdmin, insert_audit, verify_csrf},
    error::ApiError,
    stalwart::{SpamSettingsConfig, StalwartClient, normalize_domain_name},
};

const MAX_LIST_DOMAINS: usize = 100;
const MAX_SCORE: f64 = 100.0;
const BLOCKED_NAMESPACE: &str = "blocked-domains";
const TRUSTED_NAMESPACE: &str = "trusted-domains";

#[derive(Debug, Serialize)]
pub(crate) struct AntispamResponse {
    enabled: bool,
    score_spam: f64,
    score_reject: f64,
    score_discard: f64,
    trust_contacts: bool,
    trust_replies: bool,
    blocked_domains: Vec<String>,
    trusted_domains: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub(crate) struct UpdateAntispamRequest {
    enabled: bool,
    score_spam: f64,
    score_reject: f64,
    score_discard: f64,
    trust_contacts: bool,
    trust_replies: bool,
    #[serde(default)]
    blocked_domains: Vec<String>,
    #[serde(default)]
    trusted_domains: Vec<String>,
}

struct ValidatedAntispam {
    settings: SpamSettingsConfig,
    blocked_domains: Vec<String>,
    trusted_domains: Vec<String>,
}

struct StoredDomain {
    id: i64,
    list: String,
    domain: String,
    stalwart_id: String,
}

pub(crate) async fn get_antispam(
    State(state): State<AppState>,
    _admin: VerifiedAdmin,
) -> Result<Json<AntispamResponse>, ApiError> {
    let client = require_stalwart(&state)?;
    let settings = client
        .get_spam_settings()
        .await
        .map_err(map_stalwart_error)?;
    let blocked_domains = load_domains(&state.db, "blocked").await?;
    let trusted_domains = load_domains(&state.db, "trusted").await?;
    Ok(Json(response(settings, blocked_domains, trusted_domains)))
}

pub(crate) async fn update_antispam(
    State(state): State<AppState>,
    admin: VerifiedAdmin,
    headers: HeaderMap,
    payload: Result<Json<UpdateAntispamRequest>, JsonRejection>,
) -> Result<Json<AntispamResponse>, ApiError> {
    verify_csrf(&headers)?;
    let Json(payload) =
        payload.map_err(|_| ApiError::bad_request("Request body must be valid JSON."))?;
    let validated = validate_antispam(payload)?;
    let client = require_stalwart(&state)?;
    client
        .update_spam_settings(&validated.settings)
        .await
        .map_err(map_stalwart_error)?;
    client.reload_settings().await.map_err(map_stalwart_error)?;
    sync_domains(
        &state,
        client,
        &validated.blocked_domains,
        &validated.trusted_domains,
    )
    .await?;
    let metadata = json!({
        "enabled": validated.settings.enabled,
        "score_spam": validated.settings.score_spam,
        "score_reject": validated.settings.score_reject,
        "score_discard": validated.settings.score_discard,
        "trust_contacts": validated.settings.trust_contacts,
        "trust_replies": validated.settings.trust_replies,
        "blocked_domains": validated.blocked_domains.len(),
        "trusted_domains": validated.trusted_domains.len(),
    })
    .to_string();
    let mut transaction = state.db.begin().await?;
    insert_audit(
        &mut transaction,
        AuditEntry {
            actor_type: "admin",
            actor_id: Some(admin.admin_id),
            action: "antispam.updated",
            target_type: "antispam",
            target_id: "1",
            result: "success",
            metadata: Some(&metadata),
        },
    )
    .await?;
    transaction.commit().await?;
    Ok(Json(response(
        validated.settings,
        validated.blocked_domains,
        validated.trusted_domains,
    )))
}

fn response(
    settings: SpamSettingsConfig,
    blocked_domains: Vec<String>,
    trusted_domains: Vec<String>,
) -> AntispamResponse {
    AntispamResponse {
        enabled: settings.enabled,
        score_spam: settings.score_spam,
        score_reject: settings.score_reject,
        score_discard: settings.score_discard,
        trust_contacts: settings.trust_contacts,
        trust_replies: settings.trust_replies,
        blocked_domains,
        trusted_domains,
    }
}

fn validate_antispam(payload: UpdateAntispamRequest) -> Result<ValidatedAntispam, ApiError> {
    for (label, value) in [
        ("Spam threshold", payload.score_spam),
        ("Reject threshold", payload.score_reject),
        ("Discard threshold", payload.score_discard),
    ] {
        if !value.is_finite() || value > MAX_SCORE {
            return Err(ApiError::bad_request(format!(
                "{label} must be a finite number no higher than {MAX_SCORE}."
            )));
        }
    }
    if payload.score_spam <= 0.0 {
        return Err(ApiError::bad_request(
            "Spam threshold must be greater than 0.",
        ));
    }
    if payload.score_reject < 0.0 || payload.score_discard < 0.0 {
        return Err(ApiError::bad_request(
            "Reject and discard thresholds must be 0 (disabled) or positive.",
        ));
    }
    if payload.score_reject > 0.0 && payload.score_reject < payload.score_spam {
        return Err(ApiError::bad_request(
            "Reject threshold must be 0 (disabled) or at least the spam threshold.",
        ));
    }
    if payload.score_discard > 0.0 && payload.score_discard < payload.score_spam {
        return Err(ApiError::bad_request(
            "Discard threshold must be 0 (disabled) or at least the spam threshold.",
        ));
    }
    let blocked_domains = normalize_domain_list(&payload.blocked_domains, "Blocked domains")?;
    let trusted_domains = normalize_domain_list(&payload.trusted_domains, "Trusted domains")?;
    if let Some(domain) = blocked_domains
        .iter()
        .find(|domain| trusted_domains.contains(domain))
    {
        return Err(ApiError::bad_request(format!(
            "Domain `{domain}` cannot be both blocked and trusted."
        )));
    }
    Ok(ValidatedAntispam {
        settings: SpamSettingsConfig {
            enabled: payload.enabled,
            score_spam: payload.score_spam,
            score_reject: payload.score_reject,
            score_discard: payload.score_discard,
            trust_contacts: payload.trust_contacts,
            trust_replies: payload.trust_replies,
        },
        blocked_domains,
        trusted_domains,
    })
}

fn normalize_domain_list(raw: &[String], label: &str) -> Result<Vec<String>, ApiError> {
    if raw.len() > MAX_LIST_DOMAINS {
        return Err(ApiError::bad_request(format!(
            "{label} can contain at most {MAX_LIST_DOMAINS} entries."
        )));
    }
    let mut seen = HashSet::new();
    let mut result = Vec::new();
    for entry in raw {
        let normalized = normalize_list_domain(entry)
            .map_err(|message| ApiError::bad_request(format!("{label}: {message}")))?;
        if seen.insert(normalized.clone()) {
            result.push(normalized);
        }
    }
    Ok(result)
}

fn normalize_list_domain(raw: &str) -> Result<String, String> {
    let value = raw.trim().to_ascii_lowercase();
    if value.is_empty() {
        return Err("domain cannot be empty.".to_owned());
    }
    let (wildcard, base) = match value.strip_prefix("*.") {
        Some(rest) => (true, rest),
        None => (false, value.as_str()),
    };
    if base.is_empty() {
        return Err(format!("`{raw}` is not a valid domain."));
    }
    let normalized = normalize_domain_name(base)?;
    let result = if wildcard {
        format!("*.{normalized}")
    } else {
        normalized
    };
    if result.len() > 255 {
        return Err(format!("`{raw}` is too long."));
    }
    Ok(result)
}

async fn load_domains(db: &SqlitePool, list: &str) -> Result<Vec<String>, ApiError> {
    let rows = sqlx::query("SELECT domain FROM antispam_domains WHERE list = ? ORDER BY id ASC")
        .bind(list)
        .fetch_all(db)
        .await?;
    Ok(rows
        .iter()
        .map(|row| row.try_get::<String, _>("domain"))
        .collect::<Result<Vec<_>, _>>()?)
}

async fn sync_domains(
    state: &AppState,
    client: &StalwartClient,
    blocked_domains: &[String],
    trusted_domains: &[String],
) -> Result<(), ApiError> {
    let existing_rows = sqlx::query(
        "SELECT id, list, domain, stalwart_id
         FROM antispam_domains
         ORDER BY id ASC",
    )
    .fetch_all(&state.db)
    .await?;
    let existing = existing_rows
        .iter()
        .map(|row| {
            Ok(StoredDomain {
                id: row.try_get("id")?,
                list: row.try_get("list")?,
                domain: row.try_get("domain")?,
                stalwart_id: row.try_get("stalwart_id")?,
            })
        })
        .collect::<Result<Vec<_>, sqlx::Error>>()?;

    let mut transaction = state.db.begin().await?;
    let mut lookup_changed = false;
    for stored in existing {
        let desired = match stored.list.as_str() {
            "blocked" => blocked_domains,
            "trusted" => trusted_domains,
            _ => continue,
        };
        if !desired.iter().any(|domain| domain == &stored.domain) {
            client
                .delete_lookup_key(&stored.stalwart_id)
                .await
                .map_err(map_stalwart_error)?;
            sqlx::query("DELETE FROM antispam_domains WHERE id = ?")
                .bind(stored.id)
                .execute(&mut *transaction)
                .await?;
            lookup_changed = true;
        }
    }

    for (list, namespace, domains) in [
        ("blocked", BLOCKED_NAMESPACE, blocked_domains),
        ("trusted", TRUSTED_NAMESPACE, trusted_domains),
    ] {
        let existing_domains = load_stored_domains_tx(&mut transaction, list).await?;
        for domain in domains {
            if existing_domains.iter().any(|stored| stored == domain) {
                continue;
            }
            let stalwart_id = client
                .create_lookup_key(namespace, domain, domain.starts_with("*."))
                .await
                .map_err(map_stalwart_error)?;
            sqlx::query(
                "INSERT INTO antispam_domains (list, domain, stalwart_id) VALUES (?, ?, ?)",
            )
            .bind(list)
            .bind(domain)
            .bind(&stalwart_id)
            .execute(&mut *transaction)
            .await?;
            lookup_changed = true;
        }
    }
    if lookup_changed {
        client
            .reload_lookup_stores()
            .await
            .map_err(map_stalwart_error)?;
    }
    transaction.commit().await?;
    Ok(())
}

async fn load_stored_domains_tx(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    list: &str,
) -> Result<Vec<String>, ApiError> {
    let rows = sqlx::query("SELECT domain FROM antispam_domains WHERE list = ?")
        .bind(list)
        .fetch_all(&mut **transaction)
        .await?;
    Ok(rows
        .iter()
        .map(|row| row.try_get::<String, _>("domain"))
        .collect::<Result<Vec<_>, _>>()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_thresholds_and_domain_lists() {
        let base = || UpdateAntispamRequest {
            enabled: true,
            score_spam: 5.0,
            score_reject: 15.0,
            score_discard: 0.0,
            trust_contacts: true,
            trust_replies: true,
            blocked_domains: vec![" Bad.Example ".to_owned(), "bad.example".to_owned()],
            trusted_domains: vec!["*.Trusted.Example".to_owned()],
        };
        let validated = validate_antispam(base()).unwrap();
        assert_eq!(validated.blocked_domains, vec!["bad.example"]);
        assert_eq!(validated.trusted_domains, vec!["*.trusted.example"]);

        let mut invalid_reject = base();
        invalid_reject.score_reject = 3.0;
        assert!(validate_antispam(invalid_reject).is_err());

        let mut invalid_spam = base();
        invalid_spam.score_spam = 0.0;
        assert!(validate_antispam(invalid_spam).is_err());

        let mut conflict = base();
        conflict.trusted_domains = vec!["bad.example".to_owned()];
        assert!(validate_antispam(conflict).is_err());

        let mut invalid_domain = base();
        invalid_domain.blocked_domains = vec!["not a domain".to_owned()];
        assert!(validate_antispam(invalid_domain).is_err());

        let mut too_many = base();
        too_many.blocked_domains = (0..101)
            .map(|index| format!("bad{index}.example"))
            .collect();
        assert!(validate_antispam(too_many).is_err());
    }
}

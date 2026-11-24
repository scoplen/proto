// SPDX-License-Identifier: Apache-2.0
//! D-175 Organization governance administration wire contract.

use std::fmt;

use scoplen_crypto::SecretVec;
use serde::Serialize;
use serde_json::Value;
use uuid::Uuid;

use crate::{
    account_browser::AccountBrowserAccessOperation as Operation,
    auth_connection::ExpectedRevision,
    auth_connection_draft::DraftRequestError as RequestError,
    organization::{
        OrganizationCodecError as Error, encode, object, take_string, take_uuid, valid_uuid,
        validate_cache_headers,
    },
};

/// Complete encoded enablement body limit.
pub const MAX_GOVERNANCE_REQUEST_BYTES: usize = 2_048;
/// Complete encoded public setting limit.
pub const MAX_GOVERNANCE_RESPONSE_BYTES: usize = 4_096;
const MAX_KEY_BYTES: usize = 1_024;

/// An explicit choice to arm an Organization against a reviewed login revision.
#[derive(Eq, PartialEq)]
pub struct GovernanceCandidate {
    /// Exact active login revision under review.
    pub connection_revision: Uuid,
    /// Dedicated, separately scoped Auth credential.
    pub api_key: SecretVec,
}

impl fmt::Debug for GovernanceCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GovernanceCandidate").finish_non_exhaustive()
    }
}

impl GovernanceCandidate {
    /// Decode the complete enablement body.
    ///
    /// # Errors
    /// Rejects ambiguous JSON, invalid credentials or a noncanonical revision.
    pub fn from_json(body: &[u8]) -> Result<Self, Error> {
        let mut fields = object(body, MAX_GOVERNANCE_REQUEST_BYTES)?;
        let api_key = SecretVec::new(take_string(&mut fields, "api_key")?.into_bytes());
        let connection_revision = take_uuid(&mut fields, "connection_revision")?;
        if !fields.is_empty() {
            return Err(Error::InvalidField("governance request members"));
        }
        validate_key(&api_key)?;
        Ok(Self { connection_revision, api_key })
    }

    /// Encode the complete request in a redacting, zeroizing buffer.
    ///
    /// # Errors
    /// Rejects invalid fields or an oversized request.
    pub fn to_json(&self) -> Result<SecretVec, Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            connection_revision: String,
            api_key: &'a str,
        }
        valid_uuid(self.connection_revision, "connection_revision")?;
        Ok(SecretVec::new(encode(
            &Wire {
                connection_revision: self.connection_revision.to_string(),
                api_key: validate_key(&self.api_key)?,
            },
            MAX_GOVERNANCE_REQUEST_BYTES,
        )?))
    }
}

fn validate_key(key: &SecretVec) -> Result<&str, Error> {
    const INVALID_KEY: Error = Error::InvalidField("api_key");
    let value = std::str::from_utf8(key.as_bytes()).map_err(|_| INVALID_KEY)?;
    let (prefix, secret) =
        value.strip_prefix("ply_sk_").and_then(|tail| tail.split_once('.')).ok_or(INVALID_KEY)?;
    let valid_segment = |value: &str| {
        !value.is_empty()
            && value.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
    };
    if value.len() > MAX_KEY_BYTES || !valid_segment(prefix) || !valid_segment(secret) {
        return Err(INVALID_KEY);
    }
    Ok(value)
}

/// Accepted syntax after exact route matching. Authentication and authority remain server checks.
#[derive(Debug, Eq, PartialEq)]
pub enum GovernanceRequest {
    /// Read the current setting.
    Read,
    /// Enable or replace the current setting after verification.
    Enable {
        /// Original slot precondition.
        expected: ExpectedRevision,
        /// Reviewed input, including the dedicated credential.
        candidate: GovernanceCandidate,
    },
    /// Disable the exact current setting.
    Disable(Uuid),
}

impl GovernanceRequest {
    /// Parse the original individual headers and complete body.
    ///
    /// # Errors
    /// Rejects unsupported methods, missing or inconsistent conditions and invalid bodies.
    pub fn from_http<'a>(
        operation: Operation,
        query: Option<&str>,
        headers: impl IntoIterator<Item = (&'a str, &'a str)>,
        body: &[u8],
    ) -> Result<Self, RequestError> {
        use RequestError::{Invalid, MediaType, TooLarge};
        if query.is_some() {
            return Err(Invalid);
        }
        let (mut matched, mut empty, mut content) = (None, None, None);
        for (name, value) in headers {
            let target = if name.eq_ignore_ascii_case("If-Match") {
                &mut matched
            } else if name.eq_ignore_ascii_case("If-None-Match") {
                &mut empty
            } else if name.eq_ignore_ascii_case("Content-Type") {
                &mut content
            } else if [
                "Cookie",
                "Idempotency-Key",
                "If-Range",
                "If-Modified-Since",
                "If-Unmodified-Since",
            ]
            .iter()
            .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
            {
                return Err(Invalid);
            } else {
                continue;
            };
            if target.replace(value).is_some() {
                return Err(Invalid);
            }
        }
        if operation == Operation::AuthGovernanceEnable {
            let expected = ExpectedRevision::from_headers(matched, empty)?;
            if body.len() > MAX_GOVERNANCE_REQUEST_BYTES {
                return Err(TooLarge);
            }
            if !matches!(content, Some("application/json" | "application/json; charset=utf-8")) {
                return Err(MediaType);
            }
            let candidate = GovernanceCandidate::from_json(body).map_err(|_| Invalid)?;
            return Ok(Self::Enable { expected, candidate });
        }
        if !body.is_empty() || content.is_some() || empty.is_some() {
            return Err(Invalid);
        }
        match operation {
            Operation::AuthGovernanceRead if matched.is_none() => Ok(Self::Read),
            Operation::AuthGovernanceDisable => {
                match ExpectedRevision::from_headers(matched, None)? {
                    ExpectedRevision::Current(id) => Ok(Self::Disable(id)),
                    ExpectedRevision::Empty => Err(Invalid),
                }
            }
            _ => Err(Invalid),
        }
    }
}

/// A reviewed application installation and its exact connection revision.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewedGovernanceBinding {
    /// Login revision against which enablement was reviewed.
    pub connection_revision: Uuid,
    /// Verified application ID.
    pub application_id: String,
    /// Verified app installation ID.
    pub installation_id: String,
}

/// Public governance state. A retired binding preserves the requirement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GovernanceStatus {
    /// Issuance requires the reviewed binding.
    Enabled(ReviewedGovernanceBinding),
    /// Issuance remains guarded while the binding awaits review.
    NeedsReview(ReviewedGovernanceBinding),
    /// The Owner explicitly disabled the requirement.
    Disabled,
}

/// Public setting returned to an authorized Owner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GovernanceSetting {
    /// Organization that owns the setting.
    pub organization_id: Uuid,
    /// Current immutable setting revision.
    pub revision: Uuid,
    /// Public requirement state without credential material.
    pub status: GovernanceStatus,
}

fn check_id(value: &str, prefix: &str, field: &'static str) -> Result<(), Error> {
    if value.len() <= 128
        && value.strip_prefix(prefix).is_some_and(|suffix| {
            !suffix.is_empty() && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
    {
        Ok(())
    } else {
        Err(Error::InvalidField(field))
    }
}

impl GovernanceSetting {
    fn validate(&self) -> Result<(), Error> {
        valid_uuid(self.organization_id, "organization_id")?;
        valid_uuid(self.revision, "revision")?;
        if let GovernanceStatus::Enabled(binding) | GovernanceStatus::NeedsReview(binding) =
            &self.status
        {
            valid_uuid(binding.connection_revision, "connection_revision")?;
            check_id(&binding.application_id, "app_", "application_id")?;
            check_id(&binding.installation_id, "ins_", "installation_id")?;
        }
        Ok(())
    }

    /// Exact strong `ETag` for the current governance revision.
    #[must_use]
    pub fn etag(&self) -> String {
        format!("\"{}\"", self.revision)
    }

    /// Encode only the public setting fields.
    ///
    /// # Errors
    /// Reject invalid identifiers or output outside its size bound.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            organization_id: String,
            revision: String,
            status: &'static str,
            connection_revision: Option<String>,
            application_id: Option<&'a str>,
            installation_id: Option<&'a str>,
        }
        self.validate()?;
        let (status, binding) = match &self.status {
            GovernanceStatus::Enabled(binding) => ("enabled", Some(binding)),
            GovernanceStatus::NeedsReview(binding) => ("needs_review", Some(binding)),
            GovernanceStatus::Disabled => ("disabled", None),
        };
        encode(
            &Wire {
                organization_id: self.organization_id.to_string(),
                revision: self.revision.to_string(),
                status,
                connection_revision: binding.map(|value| value.connection_revision.to_string()),
                application_id: binding.map(|value| value.application_id.as_str()),
                installation_id: binding.map(|value| value.installation_id.as_str()),
            },
            MAX_GOVERNANCE_RESPONSE_BYTES,
        )
    }

    /// Decode and validate the exact selected Organization, revision tag and caching headers.
    ///
    /// # Errors
    /// Rejects foreign settings, wrong headers, invalid state and extra fields.
    pub fn from_http_json(
        bytes: &[u8],
        organization: Uuid,
        etag: Option<&str>,
        cache_control: Option<&str>,
        pragma: Option<&str>,
    ) -> Result<Self, Error> {
        validate_cache_headers(cache_control, pragma)?;
        let mut fields = object(bytes, MAX_GOVERNANCE_RESPONSE_BYTES)?;
        let organization_id = take_uuid(&mut fields, "organization_id")?;
        let revision = take_uuid(&mut fields, "revision")?;
        let status = take_string(&mut fields, "status")?;
        let status = match status.as_str() {
            "enabled" | "needs_review" => {
                let binding = ReviewedGovernanceBinding {
                    connection_revision: take_uuid(&mut fields, "connection_revision")?,
                    application_id: take_string(&mut fields, "application_id")?,
                    installation_id: take_string(&mut fields, "installation_id")?,
                };
                if status == "enabled" {
                    GovernanceStatus::Enabled(binding)
                } else {
                    GovernanceStatus::NeedsReview(binding)
                }
            }
            "disabled" => {
                for key in ["connection_revision", "application_id", "installation_id"] {
                    if fields.remove(key) != Some(Value::Null) {
                        return Err(Error::InvalidField(key));
                    }
                }
                GovernanceStatus::Disabled
            }
            _ => return Err(Error::InvalidField("status")),
        };
        if !fields.is_empty() {
            return Err(Error::InvalidField("governance setting members"));
        }
        let setting = Self { organization_id, revision, status };
        setting.validate()?;
        if organization_id != organization || etag != Some(setting.etag().as_str()) {
            return Err(Error::HttpMetadata);
        }
        Ok(setting)
    }
}

// SPDX-License-Identifier: Apache-2.0
//! D-177 native Organization confirmation for an isolated hosted Team allocation.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use scoplen_crypto::SecretVec;
use serde::{Serialize, Serializer};
use serde_json::{Map, Value};
use url::Url;
use uuid::Uuid;

use crate::{
    audit::{format_audit_timestamp, parse_audit_timestamp},
    organization::{
        OrganizationCodecError as Error, encode, object, take_string, take_uuid, valid_uuid,
    },
};

pub mod reference;

/// Maximum complete start body size, including whitespace.
pub const MAX_HOSTED_TEAM_START_BYTES: usize = 1_024;
/// Maximum complete Attempt, Receipt or Problem body size.
pub const MAX_HOSTED_TEAM_RESPONSE_BYTES: usize = 4_096;
/// Native Console entry for the binding UUID carried in a browser-only fragment.
pub const HOSTED_TEAM_BINDING_CONSOLE_PATH: &str = "/bind-team";
const ATTEMPT_LIFETIME_MILLIS: i64 = 300_000;
const START_CLOCK_TOLERANCE_MILLIS: i64 = 30_000;

/// The two routes that accept the dedicated hosted service credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedTeamServiceOperation {
    /// Start the attempt using its Cloud-generated ID.
    Start,
    /// Redeem the original reviewed attempt.
    Redeem,
}

impl HostedTeamServiceOperation {
    /// Exact mounted template. Neither template uses a browser or Device credential.
    #[must_use]
    pub const fn route_template(self) -> &'static str {
        match self {
            Self::Start => "/api/v1/hosting/team-bindings",
            Self::Redeem => "/api/v1/hosting/team-bindings/{attempt}/redeem",
        }
    }
}

/// Parse the syntactic service credential. Current generation and digest checks are server work.
///
/// # Errors
/// Rejects an invalid prefix, noncanonical encoding or a length other than 32 decoded bytes.
pub fn parse_hosted_team_credential(value: &str) -> Result<SecretVec, Error> {
    const INVALID: Error = Error::InvalidField("hosting credential");
    let encoded =
        value.strip_prefix("sph_").filter(|encoded| encoded.len() == 43).ok_or(INVALID)?;
    let decoded = SecretVec::new(URL_SAFE_NO_PAD.decode(encoded).map_err(|_| INVALID)?);
    if decoded.as_bytes().len() != 32 {
        return Err(INVALID);
    }
    Ok(decoded)
}

/// The complete service request to create or recover the original pending attempt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HostedTeamBindingStart {
    /// Cloud-generated `UUIDv7` whose timestamp fixes the lifetime, even on retry.
    #[serde(serialize_with = "serialize_uuid")]
    pub id: Uuid,
    /// Exact opaque Cloud account identifier selected by the service.
    pub cloud_account_id: String,
}

impl HostedTeamBindingStart {
    /// Decode an unambiguous bounded start body.
    ///
    /// # Errors
    /// Rejects invalid identifiers, extra fields, duplicate keys and oversized bodies.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        let mut fields = object(bytes, MAX_HOSTED_TEAM_START_BYTES)?;
        let id = take_uuid(&mut fields, "id")?;
        let cloud_account_id = take_identifier(&mut fields, "cloud_account_id")?;
        require_empty(&fields)?;
        Ok(Self { id, cloud_account_id })
    }

    /// Validate and encode the complete request.
    ///
    /// # Errors
    /// Rejects invalid identifiers or oversized output.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        valid_uuid(self.id, "id")?;
        validate_identifier(&self.cloud_account_id, "cloud_account_id")?;
        encode(self, MAX_HOSTED_TEAM_START_BYTES)
    }

    /// Compute the fixed expiry and enforce the accepted start time window.
    ///
    /// # Errors
    /// Rejects an invalid ID, an expired attempt or excessive forward clock skew.
    pub fn expires_at_start(&self, now_unix_millis: i64) -> Result<i64, Error> {
        let created_at = creation_millis(self.id)?;
        let expires_at = created_at + ATTEMPT_LIFETIME_MILLIS;
        if now_unix_millis >= expires_at
            || created_at > now_unix_millis.saturating_add(START_CLOCK_TOLERANCE_MILLIS)
        {
            return Err(Error::InvalidField("attempt time"));
        }
        Ok(expires_at)
    }
}

/// Exact context both consumers can compare with their original allocation and attempt.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HostedTeamBindingContext {
    /// Cloud-generated attempt `UUIDv7`.
    #[serde(serialize_with = "serialize_uuid")]
    pub id: Uuid,
    /// Configured HTTPS Cloud origin.
    pub cloud_origin: String,
    /// Configured HTTPS Scoplen runtime origin.
    pub deployment_origin: String,
    /// Configured dedicated Team allocation.
    pub allocation_id: String,
    /// Cloud Account supplied in the original request.
    pub cloud_account_id: String,
}

impl HostedTeamBindingContext {
    fn take(fields: &mut Map<String, Value>) -> Result<Self, Error> {
        let result = Self {
            id: take_uuid(fields, "id")?,
            cloud_origin: take_string(fields, "cloud_origin")?,
            deployment_origin: take_string(fields, "deployment_origin")?,
            allocation_id: take_string(fields, "allocation_id")?,
            cloud_account_id: take_string(fields, "cloud_account_id")?,
        };
        result.validate()?;
        Ok(result)
    }

    fn validate(&self) -> Result<(), Error> {
        valid_uuid(self.id, "id")?;
        validate_origin(&self.cloud_origin, "cloud_origin")?;
        validate_origin(&self.deployment_origin, "deployment_origin")?;
        validate_identifier(&self.allocation_id, "allocation_id")?;
        validate_identifier(&self.cloud_account_id, "cloud_account_id")
    }
}

/// Public attempt status. A future status cannot establish a binding in an older consumer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum HostedTeamBindingStatus {
    /// The native Owner has not confirmed.
    Pending,
    /// The native Owner confirmed the selected Organization.
    Approved,
    /// The runtime committed the original receipt.
    Redeemed,
}

/// Public bounded attempt state returned by the runtime.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HostedTeamBindingAttempt {
    /// Exact attempt and allocation context.
    #[serde(flatten)]
    pub context: HostedTeamBindingContext,
    /// Current runtime status.
    pub status: HostedTeamBindingStatus,
    /// Fixed expiry in normalized UTC at integer millisecond precision.
    pub expires_at: String,
}

impl HostedTeamBindingAttempt {
    /// Decode the status and ensure expiry agrees with the attempt ID.
    ///
    /// # Errors
    /// Rejects invalid context, status, expiry or added fields.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        let mut fields = object(bytes, MAX_HOSTED_TEAM_RESPONSE_BYTES)?;
        let context = HostedTeamBindingContext::take(&mut fields)?;
        let status = match take_string(&mut fields, "status")?.as_str() {
            "pending" => HostedTeamBindingStatus::Pending,
            "approved" => HostedTeamBindingStatus::Approved,
            "redeemed" => HostedTeamBindingStatus::Redeemed,
            _ => return Err(Error::InvalidField("status")),
        };
        let expires_at = take_string(&mut fields, "expires_at")?;
        require_empty(&fields)?;
        let result = Self { context, status, expires_at };
        result.validate_expiry()?;
        Ok(result)
    }

    /// Encode the complete response and validate its expiry.
    ///
    /// # Errors
    /// Rejects invalid context, expiry or oversized output.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        self.context.validate()?;
        self.validate_expiry()?;
        encode(self, MAX_HOSTED_TEAM_RESPONSE_BYTES)
    }

    fn validate_expiry(&self) -> Result<(), Error> {
        let expected = creation_millis(self.context.id)? + ATTEMPT_LIFETIME_MILLIS;
        let canonical =
            format_audit_timestamp(expected).map_err(|_| Error::InvalidField("expires_at"))?;
        if self.expires_at != canonical {
            return Err(Error::InvalidField("expires_at"));
        }
        Ok(())
    }
}

/// The exact immutable result of native confirmation for one hosted allocation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HostedTeamBindingReceipt {
    /// Exact attempt and allocation context.
    #[serde(flatten)]
    pub context: HostedTeamBindingContext,
    /// Organization the native Owner confirmed.
    #[serde(serialize_with = "serialize_uuid")]
    pub organization_id: Uuid,
    /// Original committed redemption time in normalized UTC.
    pub redeemed_at: String,
}

impl HostedTeamBindingReceipt {
    /// Decode a receipt for the exact original context. Network trust and live authority
    /// remain checks for the calling service.
    ///
    /// # Errors
    /// Rejects a context mismatch, invalid receipt or added fields.
    pub fn from_json(bytes: &[u8], expected: &HostedTeamBindingContext) -> Result<Self, Error> {
        let mut fields = object(bytes, MAX_HOSTED_TEAM_RESPONSE_BYTES)?;
        let context = HostedTeamBindingContext::take(&mut fields)?;
        if &context != expected {
            return Err(Error::InvalidField("binding context"));
        }
        let organization_id = take_uuid(&mut fields, "organization_id")?;
        let redeemed_at = take_string(&mut fields, "redeemed_at")?;
        require_empty(&fields)?;
        let result = Self { context, organization_id, redeemed_at };
        result.validate_redemption()?;
        Ok(result)
    }

    /// Encode the bounded credential-free receipt.
    ///
    /// # Errors
    /// Rejects an invalid context, invalid Organization or redemption time, or oversized output.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        self.context.validate()?;
        valid_uuid(self.organization_id, "organization_id")?;
        self.validate_redemption()?;
        encode(self, MAX_HOSTED_TEAM_RESPONSE_BYTES)
    }

    fn validate_redemption(&self) -> Result<(), Error> {
        let created_at = creation_millis(self.context.id)?;
        let redeemed_at = parse_audit_timestamp(&self.redeemed_at)
            .map_err(|_| Error::InvalidField("redeemed_at"))?;
        if !(created_at - START_CLOCK_TOLERANCE_MILLIS..created_at + ATTEMPT_LIFETIME_MILLIS)
            .contains(&redeemed_at)
        {
            return Err(Error::InvalidField("redeemed_at"));
        }
        Ok(())
    }
}

fn creation_millis(id: Uuid) -> Result<i64, Error> {
    valid_uuid(id, "id")?;
    let mut packed = [0_u8; 8];
    packed[2..].copy_from_slice(&id.as_bytes()[..6]);
    Ok(i64::from_be_bytes(packed))
}

fn serialize_uuid<S: Serializer>(id: &Uuid, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&id.to_string())
}

fn validate_origin(value: &str, key: &'static str) -> Result<(), Error> {
    if value.len() <= 253
        && Url::parse(value)
            .is_ok_and(|url| url.scheme() == "https" && url.origin().ascii_serialization() == value)
    {
        return Ok(());
    }
    Err(Error::InvalidField(key))
}

fn validate_identifier(value: &str, key: &'static str) -> Result<(), Error> {
    let valid_first =
        value.bytes().next().is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit());
    if valid_first
        && value.len() <= 96
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"_-".contains(&byte))
    {
        return Ok(());
    }
    Err(Error::InvalidField(key))
}

fn take_identifier(fields: &mut Map<String, Value>, key: &'static str) -> Result<String, Error> {
    let value = take_string(fields, key)?;
    validate_identifier(&value, key)?;
    Ok(value)
}

fn require_empty(fields: &Map<String, Value>) -> Result<(), Error> {
    if fields.is_empty() { Ok(()) } else { Err(Error::InvalidField("binding members")) }
}

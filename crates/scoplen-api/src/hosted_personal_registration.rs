// SPDX-License-Identifier: Apache-2.0
//! D-182 first Personal Account registration authorized by a registered hosting service.
//!
//! These codecs validate transport values. Credential scope, current generation, grant
//! admission and atomic consumption belong to the runtime transaction.

use std::fmt;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use scoplen_crypto::SecretVec;
use serde::{Serialize, Serializer};
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::{
    account_admission::{
        AccountAdmissionCodecError, AccountRequestChallengeRequest, AccountRequestIntent,
        AccountRequestKind, object as sensitive_object, take_text,
    },
    audit::{format_audit_timestamp, parse_audit_timestamp},
    hosted_team_binding::{
        creation_millis, serialize_uuid, take_identifier, validate_identifier, validate_origin,
    },
    organization::{
        OrganizationCodecError as Error, encode, object, parse_uuid, take_string, take_uuid,
        valid_uuid,
    },
};

pub mod reference;

/// Maximum complete service issue or native challenge request body.
pub const MAX_HOSTED_PERSONAL_REQUEST_BYTES: usize = 1_024;
/// Maximum complete service success or problem body.
pub const MAX_HOSTED_PERSONAL_RESPONSE_BYTES: usize = 4_096;
/// Maximum complete native D-128 challenge success body.
pub const MAX_HOSTED_PERSONAL_CHALLENGE_RESPONSE_BYTES: usize = 1_024;
/// Maximum complete native Personal setup file.
pub const MAX_HOSTED_PERSONAL_SETUP_FILE_BYTES: usize = 1_024;
/// Maximum live pending registration grants per native deployment.
pub const MAX_HOSTED_PERSONAL_PENDING_GRANTS: usize = 4_096;
/// Native challenge route. It accepts the grant secret in the body and no bearer credential.
pub const HOSTED_PERSONAL_REGISTRATION_CHALLENGE_ROUTE: &str =
    "/api/v1/auth/accounts/hosted-registration-challenges";
const GRANTS_ROUTE: &str = "/api/v1/hosting/personal-registration-grants";
const GRANT_LIFETIME_MILLIS: i64 = 600_000;
const SETUP_FILE_VERSION: u64 = 1;
const START_CLOCK_TOLERANCE_MILLIS: i64 = 30_000;

/// The three operations authorized by the dedicated service credential.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostedPersonalServiceOperation {
    /// Issue or recover the original pending grant.
    Start,
    /// Read a pending grant or the original committed receipt.
    Read,
    /// Cancel a pending grant or recover an exact live cancellation.
    Cancel,
}

impl HostedPersonalServiceOperation {
    /// Exact HTTP method for this operation.
    #[must_use]
    pub const fn http_method(self) -> &'static str {
        match self {
            Self::Start => "POST",
            Self::Read => "GET",
            Self::Cancel => "DELETE",
        }
    }

    /// Exact mounted service path template.
    #[must_use]
    pub const fn route_template(self) -> &'static str {
        match self {
            Self::Start => GRANTS_ROUTE,
            Self::Read | Self::Cancel => "/api/v1/hosting/personal-registration-grants/{grant}",
        }
    }

    /// Match an exact method and path with a canonical grant UUID where required.
    #[must_use]
    pub fn from_route(method: &str, path: &str) -> Option<Self> {
        if method == "POST" && path == GRANTS_ROUTE {
            return Some(Self::Start);
        }
        let id = path.strip_prefix(GRANTS_ROUTE)?.strip_prefix('/')?;
        parse_hosted_personal_grant_id(id).ok()?;
        match method {
            "GET" => Some(Self::Read),
            "DELETE" => Some(Self::Cancel),
            _ => None,
        }
    }
}

/// Decode the raw bytes of a dedicated `spr_` service credential.
///
/// # Errors
/// Rejects any other credential prefix, encoding or decoded size.
pub fn parse_hosted_personal_credential(value: &str) -> Result<SecretVec, Error> {
    const FIELD: &str = "hosting credential";
    let encoded = value.strip_prefix("spr_").ok_or(Error::InvalidField(FIELD))?;
    decode_32(encoded.as_bytes(), FIELD)
}

/// Decode a canonical 32-byte digest used in the service registry or a grant request.
///
/// # Errors
/// Rejects noncanonical base64url and incorrect lengths.
pub fn parse_hosted_personal_digest(value: &str) -> Result<[u8; 32], Error> {
    let bytes = decode_32(value.as_bytes(), "grant_digest")?;
    bytes.as_bytes().try_into().map_err(|_| Error::InvalidField("grant_digest"))
}

/// Decode the canonical `UUIDv7` in a service route's grant parameter.
///
/// # Errors
/// Rejects alternate spellings or versions.
pub fn parse_hosted_personal_grant_id(value: &str) -> Result<Uuid, Error> {
    parse_uuid(value, "grant_id")
}

/// Service issue request. The digest is the SHA-256 of the independent raw grant secret.
#[derive(Clone, Eq, PartialEq, Serialize)]
pub struct HostedPersonalGrantStart {
    /// Service-generated grant `UUIDv7`.
    #[serde(serialize_with = "serialize_uuid")]
    pub id: Uuid,
    /// Opaque tenant in this hosting service.
    pub hosting_tenant_id: String,
    /// Opaque allocation in this hosting service.
    pub allocation_id: String,
    /// Digest of the native registration grant secret.
    #[serde(serialize_with = "serialize_digest")]
    pub grant_digest: [u8; 32],
}

impl fmt::Debug for HostedPersonalGrantStart {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HostedPersonalGrantStart")
            .field("id", &self.id)
            .field("hosting_tenant_id", &self.hosting_tenant_id)
            .field("allocation_id", &self.allocation_id)
            .field("grant_digest", &"[REDACTED]")
            .finish()
    }
}

impl HostedPersonalGrantStart {
    /// Decode the exact bounded issue request.
    ///
    /// # Errors
    /// Rejects malformed, duplicate, extra, noncanonical or oversized input.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        let mut fields = object(bytes, MAX_HOSTED_PERSONAL_REQUEST_BYTES)?;
        let id = take_uuid(&mut fields, "id")?;
        let hosting_tenant_id = take_identifier(&mut fields, "hosting_tenant_id")?;
        let allocation_id = take_identifier(&mut fields, "allocation_id")?;
        let grant_digest =
            parse_hosted_personal_digest(&take_string(&mut fields, "grant_digest")?)?;
        require_empty(&fields)?;
        Ok(Self { id, hosting_tenant_id, allocation_id, grant_digest })
    }

    /// Encode the exact bounded issue request after validating its identifiers.
    ///
    /// # Errors
    /// Rejects invalid identifiers or oversized output.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        encode(self, MAX_HOSTED_PERSONAL_REQUEST_BYTES)
    }

    /// Resolve the fixed expiry using the durable time sample at issue.
    ///
    /// # Errors
    /// Rejects an invalid ID, expired grant or more than 30 seconds of future clock skew.
    pub fn expires_at_start(&self, now_unix_millis: i64) -> Result<i64, Error> {
        let created_at = creation_millis(self.id)?;
        let expires_at = created_at + GRANT_LIFETIME_MILLIS;
        if now_unix_millis >= expires_at
            || created_at > now_unix_millis.saturating_add(START_CLOCK_TOLERANCE_MILLIS)
        {
            return Err(Error::InvalidField("grant time"));
        }
        Ok(expires_at)
    }

    fn validate(&self) -> Result<(), Error> {
        valid_uuid(self.id, "id")?;
        validate_identifier(&self.hosting_tenant_id, "hosting_tenant_id")?;
        validate_identifier(&self.allocation_id, "allocation_id")
    }
}

/// Exact grant identity and immutable service, deployment, tenant and allocation scope.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HostedPersonalGrantContext {
    /// Original grant `UUIDv7`.
    #[serde(serialize_with = "serialize_uuid")]
    pub id: Uuid,
    /// Canonical HTTPS origin of the registered service.
    pub hosting_origin: String,
    /// Canonical HTTPS origin of the native deployment.
    pub deployment_origin: String,
    /// Tenant identifier bound at issue.
    pub hosting_tenant_id: String,
    /// Allocation identifier bound at issue.
    pub allocation_id: String,
}

impl HostedPersonalGrantContext {
    fn take(fields: &mut Map<String, Value>) -> Result<Self, Error> {
        let result = Self {
            id: take_uuid(fields, "id")?,
            hosting_origin: take_string(fields, "hosting_origin")?,
            deployment_origin: take_string(fields, "deployment_origin")?,
            hosting_tenant_id: take_identifier(fields, "hosting_tenant_id")?,
            allocation_id: take_identifier(fields, "allocation_id")?,
        };
        validate_origin(&result.hosting_origin, "hosting_origin")?;
        validate_origin(&result.deployment_origin, "deployment_origin")?;
        Ok(result)
    }

    fn validate(&self) -> Result<(), Error> {
        valid_uuid(self.id, "id")?;
        validate_origin(&self.hosting_origin, "hosting_origin")?;
        validate_origin(&self.deployment_origin, "deployment_origin")?;
        validate_identifier(&self.hosting_tenant_id, "hosting_tenant_id")?;
        validate_identifier(&self.allocation_id, "allocation_id")
    }
}

/// Public pending grant with its UUID-bound expiry and no credential material.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HostedPersonalGrant {
    /// Original bound context. Consumers must compare it to their saved issue and registry.
    #[serde(flatten)]
    pub context: HostedPersonalGrantContext,
    /// Fixed Unix milliseconds, encoded as normalized UTC on the wire.
    #[serde(serialize_with = "serialize_timestamp")]
    pub expires_at: i64,
}

impl HostedPersonalGrant {
    /// Decode the exact pending grant and validate its UUID-bound expiry.
    ///
    /// # Errors
    /// Rejects a noncanonical context, a wrong expiry or unexpected members.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        let mut fields = object(bytes, MAX_HOSTED_PERSONAL_RESPONSE_BYTES)?;
        let grant = Self::take(&mut fields)?;
        require_empty(&fields)?;
        Ok(grant)
    }

    /// Encode the exact bounded pending grant.
    ///
    /// # Errors
    /// Rejects invalid context, expiry or oversized output.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        self.context.validate()?;
        self.validate_expiry()?;
        encode(self, MAX_HOSTED_PERSONAL_RESPONSE_BYTES)
    }

    fn take(fields: &mut Map<String, Value>) -> Result<Self, Error> {
        let grant = Self {
            context: HostedPersonalGrantContext::take(fields)?,
            expires_at: take_timestamp(fields, "expires_at")?,
        };
        grant.validate_expiry()?;
        Ok(grant)
    }

    fn validate_expiry(&self) -> Result<(), Error> {
        if self.expires_at != creation_millis(self.context.id)? + GRANT_LIFETIME_MILLIS {
            return Err(Error::InvalidField("expires_at"));
        }
        Ok(())
    }
}

/// Immutable confirmation of the native Account created for the hosted allocation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct HostedPersonalReceipt {
    /// Original grant context and fixed expiry.
    #[serde(flatten)]
    pub grant: HostedPersonalGrant,
    /// Native Account created by the bound registration.
    #[serde(serialize_with = "serialize_uuid")]
    pub account_id: Uuid,
    /// Original registration time in Unix milliseconds, encoded as normalized UTC.
    #[serde(serialize_with = "serialize_timestamp")]
    pub registered_at: i64,
}

impl HostedPersonalReceipt {
    /// Decode the committed receipt and verify the exact original scope.
    ///
    /// # Errors
    /// Rejects scope mismatch, bad timestamps or IDs and unexpected members.
    pub fn from_json(bytes: &[u8], expected: &HostedPersonalGrantContext) -> Result<Self, Error> {
        let mut fields = object(bytes, MAX_HOSTED_PERSONAL_RESPONSE_BYTES)?;
        let grant = HostedPersonalGrant::take(&mut fields)?;
        if &grant.context != expected {
            return Err(Error::InvalidField("grant context"));
        }
        let receipt = Self {
            grant,
            account_id: take_uuid(&mut fields, "account_id")?,
            registered_at: take_timestamp(&mut fields, "registered_at")?,
        };
        require_empty(&fields)?;
        receipt.validate_registration()?;
        Ok(receipt)
    }

    /// Encode the exact bounded receipt with its original registration time.
    ///
    /// # Errors
    /// Rejects invalid scope, Account, expiry, registration time or oversized output.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        self.grant.context.validate()?;
        self.grant.validate_expiry()?;
        valid_uuid(self.account_id, "account_id")?;
        self.validate_registration()?;
        encode(self, MAX_HOSTED_PERSONAL_RESPONSE_BYTES)
    }

    fn validate_registration(&self) -> Result<(), Error> {
        if self.registered_at >= self.grant.expires_at {
            return Err(Error::InvalidField("registered_at"));
        }
        Ok(())
    }
}

/// Version-one native setup file for first Personal registration on the selected deployment.
///
/// The raw grant stays in native code. Use the deployment origin and derived grant expiry for
/// review, then supply the secret to the bound native registration challenge.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostedPersonalSetupFile {
    /// Exact canonical HTTPS origin of the native deployment.
    pub deployment_origin: String,
    /// Hosted grant identified by its canonical version-seven UUID.
    pub grant_id: Uuid,
    /// Raw 32-byte grant secret. Debug output is redacted.
    pub grant_secret: SecretVec,
}

impl HostedPersonalSetupFile {
    /// Decode one bounded version-one setup file.
    ///
    /// # Errors
    /// Rejects unsupported versions, duplicate or unexpected fields, noncanonical values,
    /// malformed JSON and oversized files.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        let mut fields = sensitive_object(bytes, MAX_HOSTED_PERSONAL_SETUP_FILE_BYTES)
            .map_err(sensitive_json_error)?;
        if fields.get("version").and_then(Value::as_u64) != Some(SETUP_FILE_VERSION) {
            return Err(Error::InvalidField("version"));
        }
        fields.remove("version");
        let deployment_origin = take_sensitive_string(&mut fields, "deployment_origin")?;
        validate_origin(&deployment_origin, "deployment_origin")?;
        let grant_id = parse_uuid(&take_sensitive_string(&mut fields, "grant_id")?, "grant_id")?;
        let grant_secret = take_grant_secret(&mut fields)?;
        require_empty(&fields)?;
        Ok(Self { deployment_origin, grant_id, grant_secret })
    }

    /// Encode the version-one setup file in a bounded, zeroizing buffer.
    ///
    /// # Errors
    /// Rejects invalid origins, grant IDs, secret lengths and oversized output.
    pub fn to_json(&self) -> Result<SecretVec, Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            version: u64,
            deployment_origin: &'a str,
            #[serde(serialize_with = "serialize_uuid")]
            grant_id: Uuid,
            grant_secret: &'a str,
        }
        validate_origin(&self.deployment_origin, "deployment_origin")?;
        valid_uuid(self.grant_id, "grant_id")?;
        let encoded = encode_grant_secret(&self.grant_secret)?;
        let grant_secret = std::str::from_utf8(encoded.as_bytes())
            .map_err(|_| Error::InvalidField("grant_secret"))?;
        let file = Wire {
            version: SETUP_FILE_VERSION,
            deployment_origin: &self.deployment_origin,
            grant_id: self.grant_id,
            grant_secret,
        };
        encode_secret_json(&file, MAX_HOSTED_PERSONAL_SETUP_FILE_BYTES)
    }

    /// Return the fixed expiry in Unix milliseconds for native review.
    ///
    /// # Errors
    /// Rejects a grant ID outside the required UUID version and variant.
    pub fn expires_at(&self) -> Result<i64, Error> {
        Ok(creation_millis(self.grant_id)? + GRANT_LIFETIME_MILLIS)
    }
}

/// Native request to bind a fresh D-128 register/submit challenge to a hosted grant.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostedRegistrationChallengeRequest {
    /// Grant issued for the allocation.
    pub grant_id: Uuid,
    /// Canonical 32 raw grant bytes. Debug output is redacted.
    pub grant_secret: SecretVec,
    /// Native registration operation represented in the possession proof.
    pub operation_id: Uuid,
    /// First Device represented in the possession proof.
    pub device_id: Uuid,
}

impl HostedRegistrationChallengeRequest {
    /// Match only the exact native POST; service credentials do not authorize it.
    #[must_use]
    pub fn is_route(method: &str, path: &str) -> bool {
        method == "POST" && path == HOSTED_PERSONAL_REGISTRATION_CHALLENGE_ROUTE
    }

    /// Decode the bounded native request without retaining its secret strings.
    ///
    /// # Errors
    /// Rejects noncanonical IDs or secret, duplicate names, extra fields or excess bytes.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        let mut fields = sensitive_object(bytes, MAX_HOSTED_PERSONAL_REQUEST_BYTES)
            .map_err(sensitive_json_error)?;
        let grant_id = parse_uuid(&take_sensitive_string(&mut fields, "grant_id")?, "grant_id")?;
        let grant_secret = take_grant_secret(&mut fields)?;
        let operation_id =
            parse_uuid(&take_sensitive_string(&mut fields, "operation_id")?, "operation_id")?;
        let device_id = parse_uuid(&take_sensitive_string(&mut fields, "device_id")?, "device_id")?;
        require_empty(&fields)?;
        Ok(Self { grant_id, grant_secret, operation_id, device_id })
    }

    /// Encode the bounded native request in a zeroizing buffer containing the grant secret.
    ///
    /// # Errors
    /// Rejects invalid IDs, a secret of the wrong length or oversized output.
    pub fn to_json(&self) -> Result<SecretVec, Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            #[serde(serialize_with = "serialize_uuid")]
            grant_id: Uuid,
            grant_secret: &'a str,
            #[serde(serialize_with = "serialize_uuid")]
            operation_id: Uuid,
            #[serde(serialize_with = "serialize_uuid")]
            device_id: Uuid,
        }
        valid_uuid(self.grant_id, "grant_id")?;
        valid_uuid(self.operation_id, "operation_id")?;
        valid_uuid(self.device_id, "device_id")?;
        let encoded = encode_grant_secret(&self.grant_secret)?;
        let grant_secret = std::str::from_utf8(encoded.as_bytes())
            .map_err(|_| Error::InvalidField("grant_secret"))?;
        let request = Wire {
            grant_id: self.grant_id,
            grant_secret,
            operation_id: self.operation_id,
            device_id: self.device_id,
        };
        encode_secret_json(&request, MAX_HOSTED_PERSONAL_REQUEST_BYTES)
    }

    /// The exact native D-128 domain, intent, operation ID and Device ID to associate.
    #[must_use]
    pub const fn native_request(&self) -> AccountRequestChallengeRequest {
        AccountRequestChallengeRequest {
            kind: AccountRequestKind::Register,
            intent: AccountRequestIntent::Submit,
            operation_id: self.operation_id,
            device_id: self.device_id,
        }
    }
}

fn sensitive_json_error(error: AccountAdmissionCodecError) -> Error {
    match error {
        AccountAdmissionCodecError::TooLarge => Error::TooLarge,
        _ => Error::InvalidJson,
    }
}

fn take_sensitive_string(
    fields: &mut Map<String, Value>,
    name: &'static str,
) -> Result<String, Error> {
    take_text(fields, name).map_err(|_| Error::InvalidField(name))
}

fn take_grant_secret(fields: &mut Map<String, Value>) -> Result<SecretVec, Error> {
    let encoded = SecretVec::new(take_sensitive_string(fields, "grant_secret")?.into_bytes());
    decode_32(encoded.as_bytes(), "grant_secret")
}

fn encode_grant_secret(secret: &SecretVec) -> Result<SecretVec, Error> {
    if secret.len() != 32 {
        return Err(Error::InvalidField("grant_secret"));
    }
    Ok(SecretVec::new(URL_SAFE_NO_PAD.encode(secret.as_bytes()).into_bytes()))
}

fn encode_secret_json(value: &impl Serialize, limit: usize) -> Result<SecretVec, Error> {
    // Reserve the complete envelope bound before writing any encoded secret bytes.
    let mut bytes = Vec::with_capacity(limit);
    let encoded = serde_json::to_writer(&mut bytes, value);
    let bytes = SecretVec::new(bytes);
    encoded.map_err(|_| Error::InvalidJson)?;
    if bytes.len() > limit {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}

fn decode_32(value: &[u8], name: &'static str) -> Result<SecretVec, Error> {
    let invalid = Error::InvalidField(name);
    if value.len() != 43 {
        return Err(invalid);
    }
    let mut decoded = vec![0; 33];
    if URL_SAFE_NO_PAD.decode_slice(value, &mut decoded) != Ok(32) {
        drop(SecretVec::new(decoded));
        return Err(invalid);
    }
    decoded.truncate(32);
    Ok(SecretVec::new(decoded))
}

fn require_empty(fields: &Map<String, Value>) -> Result<(), Error> {
    if fields.is_empty() { Ok(()) } else { Err(Error::InvalidField("grant members")) }
}

fn take_timestamp(fields: &mut Map<String, Value>, name: &'static str) -> Result<i64, Error> {
    parse_audit_timestamp(&take_string(fields, name)?).map_err(|_| Error::InvalidField(name))
}

fn serialize_digest<S: Serializer>(value: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&URL_SAFE_NO_PAD.encode(value))
}

#[cfg_attr(
    target_pointer_width = "64",
    expect(clippy::trivially_copy_pass_by_ref, reason = "serde passes the field by reference")
)]
fn serialize_timestamp<S: Serializer>(value: &i64, serializer: S) -> Result<S::Ok, S::Error> {
    let text = format_audit_timestamp(*value).map_err(serde::ser::Error::custom)?;
    serializer.serialize_str(&text)
}

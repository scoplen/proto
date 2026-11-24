// SPDX-License-Identifier: Apache-2.0
//! K-4 sync wire messages and canonical change-feed query parameters.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

use scoplen_model::{
    cbor::{self, Value},
    validate_uuid_v7,
};
use thiserror::Error;
use uuid::Uuid;

use crate::ProblemDetails;

mod organization_view;
mod shared_object_author;
mod shared_vault_key_delivery;
mod shared_vault_recipients;
pub use organization_view::{
    SyncOrganizationAckRequest, SyncOrganizationAckResponse, SyncOrganizationViewQuery,
    SyncOrganizationViewResponse,
};
pub use shared_object_author::{MAX_SYNC_SHARED_OBJECT_AUTHOR_BYTES, SyncSharedObjectAuthor};
pub use shared_vault_key_delivery::{
    SyncSharedVaultKey, SyncSharedVaultKeyDelivery, SyncSharedVaultKeyPublication,
};
pub use shared_vault_recipients::{
    MAX_SYNC_VAULT_RECIPIENTS, MAX_SYNC_VAULT_RECIPIENTS_BODY_BYTES, SyncVaultRecipient,
    SyncVaultRecipientsResponse,
};

/// Default maximum number of writes accepted in one atomic batch.
pub const MAX_SYNC_BATCH_OBJECTS: usize = 500;
/// Default maximum encoded size of one write request body.
pub const MAX_SYNC_BATCH_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum opaque payload in a write or current conflict change.
pub const MAX_SYNC_CONFLICT_PAYLOAD_BYTES: usize = 260 * 1024;
/// Default maximum payload in one change, snapshot, or version-history entry.
pub const MAX_SYNC_READ_ENVELOPE_BYTES: usize = 260 * 1024;
/// Default maximum complete encoded change, snapshot, or version-history response.
pub const MAX_SYNC_READ_BODY_BYTES: usize = 266_295_039;
/// Maximum raw `after`/`limit` query size for changes and snapshot reads.
pub const MAX_SYNC_PAGE_QUERY_BYTES: usize = 37;
/// Maximum complete deterministic CBOR acknowledgement request.
pub const MAX_SYNC_ACK_REQUEST_BYTES: usize = 17;
/// Maximum raw Organization view query with three canonical decimal parameters.
pub const MAX_SYNC_ORGANIZATION_VIEW_QUERY_BYTES: usize = 67;
/// Maximum complete Organization acknowledgement request.
pub const MAX_SYNC_ORGANIZATION_ACK_REQUEST_BYTES: usize = 40;
/// Maximum complete encoded session request.
pub const MAX_SYNC_SESSION_REQUEST_BYTES: usize = 4 * 1024;
/// Default maximum complete encoded session response.
pub const MAX_SYNC_SESSION_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum encoded size of a conflict problem, including its required extension.
pub const MAX_SYNC_CONFLICT_BODY_BYTES: usize = 128 * 1024 * 1024;
/// Maximum number of retained historical versions in addition to the current version.
pub const MAX_SYNC_RETAINED_VERSIONS: usize = 20;
/// Maximum size of one opaque account-key artifact in the K-4 key-bundle codecs.
pub const MAX_SYNC_KEY_ARTIFACT_BYTES: usize = 64 * 1024;
/// Maximum number of device ARK wraps in one K-4 account-key update.
pub const MAX_SYNC_KEY_DEVICE_WRAPS: usize = 1_000;
/// Maximum encoded size of an account-key request or response body.
pub const MAX_SYNC_KEY_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Fixed Ed25519 signature size carried by an account-key update.
pub const SYNC_KEY_SIGNATURE_BYTES: usize = 64;
/// Domain separator covered by an account-key update signature.
pub const SYNC_KEYS_SIGNATURE_DOMAIN: &[u8] = b"spl-sync-keys-v1";
/// Maximum size of the opaque wrapped shared-vault key in the creation request.
pub const MAX_SYNC_VAULT_KEY_BYTES: usize = 64 * 1024;
/// Maximum encoded size of a shared-vault creation request.
pub const MAX_SYNC_VAULT_CREATE_BODY_BYTES: usize = MAX_SYNC_VAULT_KEY_BYTES + 256;
/// Maximum number of non-retired shared-vault key epochs returned by one response.
pub const MAX_SYNC_VAULT_KEY_EPOCHS: usize = 64;
/// Maximum encoded size of a shared-vault key retrieval response.
pub const MAX_SYNC_VAULT_KEYS_BODY_BYTES: usize = MAX_SYNC_KEY_BODY_BYTES;
/// Maximum number of member wraps accepted when publishing one shared-vault epoch.
pub const MAX_SYNC_VAULT_EPOCH_WRAPS: usize = 1_000;
/// Maximum encoded size of a shared-vault epoch publication request or response.
pub const MAX_SYNC_VAULT_EPOCH_BODY_BYTES: usize = MAX_SYNC_KEY_BODY_BYTES;
/// Maximum number of currently served epochs accepted for a new member.
pub const MAX_SYNC_VAULT_MEMBER_EPOCHS: usize = MAX_SYNC_VAULT_KEY_EPOCHS;
/// Maximum encoded size of a shared-vault member request or response.
pub const MAX_SYNC_VAULT_MEMBER_BODY_BYTES: usize = MAX_SYNC_KEY_BODY_BYTES;
/// Maximum size of a complete K-4 notification WebSocket application message.
pub const MAX_SYNC_NOTIFICATION_BODY_BYTES: usize = 16 * 1024;
/// Maximum length of a notification access-token compact JWS.
pub const MAX_SYNC_NOTIFICATION_ACCESS_TOKEN_BYTES: usize = 4 * 1024;
/// Maximum length of a notification `DPoP` proof compact JWS.
pub const MAX_SYNC_NOTIFICATION_DPOP_PROOF_BYTES: usize = 8 * 1024;
/// Time from the opening handshake to complete notification authentication.
pub const SYNC_NOTIFICATION_AUTH_DEADLINE_SECS: u64 = 10;

/// Errors at the K-4 sync wire boundary.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum SyncCodecError {
    /// The CBOR was malformed or not deterministic.
    #[error("invalid deterministic CBOR: {0}")]
    Cbor(#[from] cbor::Error),
    /// A required field was missing or invalid.
    #[error("invalid sync session: {0}")]
    Invalid(String),
}

/// Request body for `POST /sync/v1/session`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncSessionRequest {
    /// Client release version.
    pub client_version: String,
    /// Highest object-model version the client understands.
    pub model_version: u64,
    /// Enrolled device making the request.
    pub device_id: Uuid,
}

impl SyncSessionRequest {
    /// Validate the required fields before a request is sent.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty release version, zero model version, or non-v7 device id.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        nonempty(&self.client_version, "client_version")?;
        positive(self.model_version, "model_version")?;
        valid_uuid(self.device_id, "device_id")?;
        let size = session_request_body_bytes(self.client_version.len(), self.model_version)?;
        if size > MAX_SYNC_SESSION_REQUEST_BYTES {
            return Err(invalid("session request exceeds the encoded-body limit"));
        }
        Ok(())
    }

    /// Encode the request as deterministic CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error if fields are invalid or cannot be encoded canonically.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        encode_map(vec![
            ("client_version", Value::Text(self.client_version.clone())),
            ("model_version", Value::UInt(self.model_version)),
            ("device_id", Value::Bytes(self.device_id.as_bytes().to_vec())),
        ])
    }

    /// Decode a deterministic CBOR request. Unknown request fields are rejected.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed CBOR or invalid required fields.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        if input.len() > MAX_SYNC_SESSION_REQUEST_BYTES {
            return Err(invalid("session request exceeds the encoded-body limit"));
        }
        let mut fields = decode_map(input)?;
        let request = Self {
            client_version: take_text(&mut fields, "client_version")?,
            model_version: take_uint(&mut fields, "model_version")?,
            device_id: take_uuid(&mut fields, "device_id")?,
        };
        if !fields.is_empty() {
            return Err(invalid("unknown request field"));
        }
        request.validate()?;
        Ok(request)
    }
}

/// Limits announced by the sync server for this deployment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncLimits {
    pub max_envelope_bytes: u64,
    pub max_batch_objects: u64,
    pub max_batch_bytes: u64,
    pub max_objects_per_vault: u64,
    pub max_shared_vaults_per_account: u64,
    pub max_members_per_shared_vault: u64,
    pub write_requests_per_second: u64,
    pub write_burst: u64,
}

impl SyncLimits {
    fn validate(&self) -> Result<(), SyncCodecError> {
        for (name, value) in [
            ("max_envelope_bytes", self.max_envelope_bytes),
            ("max_batch_objects", self.max_batch_objects),
            ("max_batch_bytes", self.max_batch_bytes),
            ("max_objects_per_vault", self.max_objects_per_vault),
            ("max_shared_vaults_per_account", self.max_shared_vaults_per_account),
            ("max_members_per_shared_vault", self.max_members_per_shared_vault),
            ("write_requests_per_second", self.write_requests_per_second),
            ("write_burst", self.write_burst),
        ] {
            positive(value, name)?;
        }
        Ok(())
    }

    fn into_value(self) -> Value {
        map(vec![
            ("max_envelope_bytes", Value::UInt(self.max_envelope_bytes)),
            ("max_batch_objects", Value::UInt(self.max_batch_objects)),
            ("max_batch_bytes", Value::UInt(self.max_batch_bytes)),
            ("max_objects_per_vault", Value::UInt(self.max_objects_per_vault)),
            ("max_shared_vaults_per_account", Value::UInt(self.max_shared_vaults_per_account)),
            ("max_members_per_shared_vault", Value::UInt(self.max_members_per_shared_vault)),
            ("write_requests_per_second", Value::UInt(self.write_requests_per_second)),
            ("write_burst", Value::UInt(self.write_burst)),
        ])
    }

    fn from_value(value: Value) -> Result<Self, SyncCodecError> {
        let mut fields = expect_map(value)?;
        let limits = Self {
            max_envelope_bytes: take_uint(&mut fields, "max_envelope_bytes")?,
            max_batch_objects: take_uint(&mut fields, "max_batch_objects")?,
            max_batch_bytes: take_uint(&mut fields, "max_batch_bytes")?,
            max_objects_per_vault: take_uint(&mut fields, "max_objects_per_vault")?,
            max_shared_vaults_per_account: take_uint(&mut fields, "max_shared_vaults_per_account")?,
            max_members_per_shared_vault: take_uint(&mut fields, "max_members_per_shared_vault")?,
            write_requests_per_second: take_uint(&mut fields, "write_requests_per_second")?,
            write_burst: take_uint(&mut fields, "write_burst")?,
        };
        limits.validate()?;
        Ok(limits)
    }
}

/// Caller-selected resource limits for a complete K-4 atomic write exchange.
///
/// Select these from deployment/session limits and a local resource budget. Do not allocate
/// an advertised maximum merely because it appeared in a session response. Key-management and
/// notification limits, and the fixed complete-conflict body cap, are independent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncWriteLimits {
    /// Maximum opaque payload in a write or conflict current change.
    pub max_envelope_bytes: usize,
    /// Maximum writes, assignments, or conflicts in one exchange.
    pub max_batch_objects: usize,
    /// Maximum complete encoded write-request body.
    pub max_batch_bytes: usize,
}

impl Default for SyncWriteLimits {
    fn default() -> Self {
        Self {
            max_envelope_bytes: MAX_SYNC_CONFLICT_PAYLOAD_BYTES,
            max_batch_objects: MAX_SYNC_BATCH_OBJECTS,
            max_batch_bytes: MAX_SYNC_BATCH_BYTES,
        }
    }
}

impl TryFrom<&SyncLimits> for SyncWriteLimits {
    type Error = SyncCodecError;

    /// Convert advertised values after the caller has selected an acceptable local budget.
    fn try_from(limits: &SyncLimits) -> Result<Self, Self::Error> {
        limits.validate()?;
        let selected = Self {
            max_envelope_bytes: usize::try_from(limits.max_envelope_bytes)
                .map_err(|_| invalid("max_envelope_bytes does not fit this platform"))?,
            max_batch_objects: usize::try_from(limits.max_batch_objects)
                .map_err(|_| invalid("max_batch_objects does not fit this platform"))?,
            max_batch_bytes: usize::try_from(limits.max_batch_bytes)
                .map_err(|_| invalid("max_batch_bytes does not fit this platform"))?,
        };
        selected.validate()?;
        Ok(selected)
    }
}

impl SyncWriteLimits {
    /// Check positive limits and the derived assignment-response body budget.
    ///
    /// # Errors
    ///
    /// Returns an error for zero values or an unrepresentable derived body bound.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        if self.max_envelope_bytes == 0 || self.max_batch_objects == 0 || self.max_batch_bytes == 0
        {
            return Err(invalid("write limits must be positive"));
        }
        self.assignment_body_bytes()?;
        Ok(())
    }

    fn assignment_body_bytes(self) -> Result<usize, SyncCodecError> {
        self.max_batch_objects
            .checked_mul(29)
            .and_then(|size| size.checked_add(9))
            .ok_or_else(|| invalid("assignment body bound overflows this platform"))
    }
}

/// Caller-selected local acceptance budgets for K-4 change, snapshot, and history reads.
///
/// The session's advertised write limit is not authority to allocate a read response. Stored
/// history may also predate the deployment's current write limit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncReadLimits {
    /// Maximum payload in one response entry, including an organization object.
    pub max_envelope_bytes: usize,
    /// Maximum complete encoded response body, including unknown fields on decode.
    pub max_body_bytes: usize,
}

impl Default for SyncReadLimits {
    fn default() -> Self {
        Self {
            max_envelope_bytes: MAX_SYNC_READ_ENVELOPE_BYTES,
            max_body_bytes: MAX_SYNC_READ_BODY_BYTES,
        }
    }
}

impl SyncReadLimits {
    /// Check positive budgets and that the largest page bound fits this platform.
    ///
    /// # Errors
    ///
    /// Returns an error for zero budgets or an unrepresentable derived page size.
    pub fn validate(self) -> Result<(), SyncCodecError> {
        if self.max_envelope_bytes == 0 || self.max_body_bytes == 0 {
            return Err(invalid("read limits must be positive"));
        }
        let payload_header = length_argument_bytes(self.max_envelope_bytes)?;
        self.max_envelope_bytes
            .checked_add(50)
            .and_then(|size| size.checked_add(payload_header))
            .and_then(|size| size.checked_mul(1_000))
            .and_then(|size| size.checked_add(39))
            .ok_or_else(|| invalid("read page size bound overflows this platform"))?;
        Ok(())
    }
}

/// The kind of a vault returned by the server.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum VaultKind {
    Personal,
    /// An encrypted Shared vault owned by this Organization.
    Shared {
        organization: Uuid,
    },
    Organization,
    /// An additive future kind that this version must not write to.
    Unknown(String),
}

impl VaultKind {
    fn parse(value: String, fields: &mut BTreeMap<String, Value>) -> Result<Self, SyncCodecError> {
        nonempty(&value, "kind")?;
        Ok(match value.as_str() {
            "personal" => Self::Personal,
            "shared" => {
                if fields.contains_key("view_revision") {
                    return Err(invalid("Shared vault cannot carry an inventory view revision"));
                }
                Self::Shared { organization: take_uuid(fields, "organization")? }
            }
            "organization" => Self::Organization,
            _ => Self::Unknown(value),
        })
    }

    fn as_str(&self) -> &str {
        match self {
            Self::Personal => "personal",
            Self::Shared { .. } => "shared",
            Self::Organization => "organization",
            Self::Unknown(value) => value,
        }
    }
}

/// One vault descriptor in the session response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionVault {
    pub id: Uuid,
    pub kind: VaultKind,
    pub seq: u64,
    pub key_epoch: u64,
    pub rotation_pending: bool,
    /// Inventory view context, required only for Organization vaults.
    /// A Shared vault's owner is carried by its kind.
    pub organization: Option<OrganizationVaultContext>,
}

/// Durable Organization owner and current full-view equality fence.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrganizationVaultContext {
    pub organization: Uuid,
    pub view_revision: u64,
}

impl OrganizationVaultContext {
    fn validate(self) -> Result<(), SyncCodecError> {
        valid_uuid(self.organization, "organization")?;
        positive(self.view_revision, "view_revision")
    }
}

impl SessionVault {
    fn validate(&self) -> Result<(), SyncCodecError> {
        valid_uuid(self.id, "vault id")?;
        nonempty(self.kind.as_str(), "kind")?;
        positive(self.key_epoch, "key_epoch")?;
        match (&self.kind, self.organization) {
            (VaultKind::Organization, Some(context)) => context.validate(),
            (VaultKind::Organization, None) => Err(invalid("missing Organization vault context")),
            (_, Some(_)) => Err(invalid("Organization context requires organization kind")),
            (VaultKind::Shared { organization }, None) => valid_uuid(*organization, "organization"),
            (VaultKind::Unknown(kind), None)
                if matches!(kind.as_str(), "personal" | "shared" | "organization") =>
            {
                Err(invalid("known vault kind requires its typed descriptor"))
            }
            (_, None) => Ok(()),
        }
    }

    fn into_value(self) -> Value {
        let mut fields = vec![
            ("id", Value::Bytes(self.id.as_bytes().to_vec())),
            ("kind", Value::Text(self.kind.as_str().to_owned())),
            ("seq", Value::UInt(self.seq)),
            ("key_epoch", Value::UInt(self.key_epoch)),
            ("rotation_pending", Value::Bool(self.rotation_pending)),
        ];
        if let Some(context) = self.organization {
            fields.push(("organization", Value::Bytes(context.organization.as_bytes().to_vec())));
            fields.push(("view_revision", Value::UInt(context.view_revision)));
        } else if let VaultKind::Shared { organization } = self.kind {
            fields.push(("organization", Value::Bytes(organization.as_bytes().to_vec())));
        }
        map(fields)
    }

    fn from_value(value: Value) -> Result<Self, SyncCodecError> {
        let mut fields = expect_map(value)?;
        let kind = VaultKind::parse(take_text(&mut fields, "kind")?, &mut fields)?;
        let organization = if kind == VaultKind::Organization {
            Some(OrganizationVaultContext {
                organization: take_uuid(&mut fields, "organization")?,
                view_revision: take_uint(&mut fields, "view_revision")?,
            })
        } else {
            None
        };
        let vault = Self {
            id: take_uuid(&mut fields, "id")?,
            kind,
            seq: take_uint(&mut fields, "seq")?,
            key_epoch: take_uint(&mut fields, "key_epoch")?,
            rotation_pending: take_bool(&mut fields, "rotation_pending")?,
            organization,
        };
        vault.validate()?;
        Ok(vault)
    }
}

/// Request body for `POST /sync/v1/vaults`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncCreateVaultRequest {
    /// Explicit owning Organization.
    pub organization: Uuid,
    /// Client-chosen shared-vault identifier.
    pub vault_id: Uuid,
    /// Reviewed revision of the creator's Account key publication.
    pub creator_key_revision: u64,
    /// Opaque account-bound wrap of the epoch-1 vault key.
    pub wrapped_vault_key: Vec<u8>,
}

impl SyncCreateVaultRequest {
    /// Validate the identifiers, key revision and bounded opaque key wrap.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-UUIDv7 identifier, zero revision or invalid wrap size.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        valid_uuid(self.organization, "organization")?;
        valid_uuid(self.vault_id, "vault id")?;
        positive(self.creator_key_revision, "creator_key_revision")?;
        if self.wrapped_vault_key.is_empty() {
            return Err(invalid("wrapped_vault_key must not be empty"));
        }
        if self.wrapped_vault_key.len() > MAX_SYNC_VAULT_KEY_BYTES {
            return Err(invalid(format!(
                "wrapped_vault_key exceeds {MAX_SYNC_VAULT_KEY_BYTES} bytes"
            )));
        }
        Ok(())
    }

    /// Encode the exact request map as deterministic CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error when validation fails or the encoded body exceeds its bound.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        let encoded = encode_map(vec![
            ("organization", Value::Bytes(self.organization.as_bytes().to_vec())),
            ("vault_id", Value::Bytes(self.vault_id.as_bytes().to_vec())),
            ("creator_key_revision", Value::UInt(self.creator_key_revision)),
            ("wrapped_vault_key", Value::Bytes(self.wrapped_vault_key.clone())),
        ])?;
        enforce_vault_create_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode a strict deterministic request map. Unknown request fields are rejected.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed CBOR, unknown fields, or invalid values.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_vault_create_body_limit(input)?;
        let mut fields = decode_map(input)?;
        let request = Self {
            organization: take_uuid(&mut fields, "organization")?,
            vault_id: take_uuid(&mut fields, "vault_id")?,
            creator_key_revision: take_uint(&mut fields, "creator_key_revision")?,
            wrapped_vault_key: take_bytes(&mut fields, "wrapped_vault_key")?,
        };
        if !fields.is_empty() {
            return Err(invalid("unknown shared-vault creation field"));
        }
        request.validate()?;
        Ok(request)
    }
}

/// Successful response from `POST /sync/v1/vaults`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncCreateVaultResponse {
    /// The newly-created shared vault at epoch 1.
    pub vault: SessionVault,
}

impl SyncCreateVaultResponse {
    /// Validate the initial shared-vault descriptor.
    ///
    /// # Errors
    ///
    /// Returns an error when the descriptor is not the required epoch-1 shared-vault state.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        self.vault.validate()?;
        if !matches!(self.vault.kind, VaultKind::Shared { .. })
            || self.vault.seq != 0
            || self.vault.key_epoch != 1
            || self.vault.rotation_pending
        {
            return Err(invalid("shared-vault creation response has invalid initial state"));
        }
        Ok(())
    }

    /// Validate the created vault against its request before applying local metadata.
    ///
    /// # Errors
    ///
    /// Returns an error when either message is invalid or its vault or owner differs.
    pub fn validate_for_request(
        &self,
        request: &SyncCreateVaultRequest,
    ) -> Result<(), SyncCodecError> {
        request.validate()?;
        self.validate()?;
        if self.vault.id != request.vault_id {
            return Err(invalid("created vault id does not match request"));
        }
        if !matches!(self.vault.kind, VaultKind::Shared { organization } if organization == request.organization)
        {
            return Err(invalid("created vault owner does not match request"));
        }
        Ok(())
    }

    /// Encode the response as `{vault}` with deterministic nested descriptor fields.
    ///
    /// # Errors
    ///
    /// Returns an error when the descriptor is invalid or CBOR encoding fails.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        encode_map(vec![("vault", self.vault.clone().into_value())])
    }

    /// Decode the response, ignoring additive extension fields.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed CBOR, a missing descriptor, or an invalid initial state.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        let mut fields = decode_map(input)?;
        let response = Self {
            vault: SessionVault::from_value(
                fields.remove("vault").ok_or_else(|| invalid("missing vault"))?,
            )?,
        };
        response.validate()?;
        Ok(response)
    }
}

/// One opaque account wrap for a shared-vault key epoch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncVaultKey {
    /// Positive non-retired key epoch.
    pub epoch: u64,
    /// Account-bound opaque wrap of the vault key for this epoch.
    pub wrapped_vault_key: Vec<u8>,
}

impl SyncVaultKey {
    fn validate(&self) -> Result<(), SyncCodecError> {
        positive(self.epoch, "epoch")?;
        validate_key_artifact(&self.wrapped_vault_key, "wrapped_vault_key")
    }

    fn into_value(self) -> Value {
        map(vec![
            ("epoch", Value::UInt(self.epoch)),
            ("wrapped_vault_key", Value::Bytes(self.wrapped_vault_key)),
        ])
    }

    fn from_value(value: Value, strict: bool) -> Result<Self, SyncCodecError> {
        let mut fields = expect_map(value)?;
        let key = Self {
            epoch: take_uint(&mut fields, "epoch")?,
            wrapped_vault_key: take_bytes(&mut fields, "wrapped_vault_key")?,
        };
        if strict && !fields.is_empty() {
            return Err(invalid("unknown shared-vault epoch key request field"));
        }
        key.validate()?;
        Ok(key)
    }
}

/// Opaque Personal key response. Organization-owned Shared keys use [`SyncSharedVaultKeyDelivery`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncVaultKeysResponse {
    /// Non-retired wrapped keys, sorted by ascending epoch.
    pub keys: Vec<SyncVaultKey>,
}

impl SyncVaultKeysResponse {
    /// Validate bounds and strict epoch ordering.
    ///
    /// # Errors
    ///
    /// Returns an error when the response is empty, exceeds the epoch count, contains an invalid
    /// wrap, or is not strictly ordered by epoch.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        if self.keys.is_empty() {
            return Err(invalid("shared-vault key response must contain at least one key"));
        }
        if self.keys.len() > MAX_SYNC_VAULT_KEY_EPOCHS {
            return Err(invalid(format!(
                "shared-vault key response exceeds {MAX_SYNC_VAULT_KEY_EPOCHS} entries"
            )));
        }
        let mut previous = 0;
        for key in &self.keys {
            key.validate()?;
            if key.epoch <= previous {
                return Err(invalid("shared-vault key epochs must be strictly ascending"));
            }
            previous = key.epoch;
        }
        Ok(())
    }

    /// Encode the deterministic `{keys}` response map.
    ///
    /// # Errors
    ///
    /// Returns an error when validation fails, canonical CBOR encoding fails, or the body exceeds
    /// its bound.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        let encoded = encode_map(vec![(
            "keys",
            Value::Array(self.keys.iter().cloned().map(SyncVaultKey::into_value).collect()),
        )])?;
        enforce_vault_keys_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode a response while ignoring additive extension fields.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed CBOR, missing or invalid keys, non-canonical input, or an
    /// oversized response body.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_vault_keys_body_limit(input)?;
        let mut fields = decode_map(input)?;
        let keys = match fields.remove("keys") {
            Some(Value::Array(values)) => values
                .into_iter()
                .map(|value| SyncVaultKey::from_value(value, false))
                .collect::<Result<Vec<_>, SyncCodecError>>()?,
            Some(_) => return Err(invalid("keys must be an array")),
            None => return Err(invalid("missing keys")),
        };
        let response = Self { keys };
        response.validate()?;
        Ok(response)
    }
}

/// One member-specific opaque wrap in a shared-vault epoch publication.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncVaultEpochWrap {
    /// Current member account identifier.
    pub account_id: Uuid,
    /// Exact current Organization Membership of the recipient.
    pub membership_id: Uuid,
    /// Reviewed Account key publication for the recipient.
    pub recipient_key_revision: u64,
    /// Account-bound opaque wrap of the new vault key.
    pub wrapped_vault_key: Vec<u8>,
}

impl SyncVaultEpochWrap {
    fn validate(&self) -> Result<(), SyncCodecError> {
        validate_recipient_binding(
            self.account_id,
            self.membership_id,
            self.recipient_key_revision,
        )?;
        validate_key_artifact(&self.wrapped_vault_key, "wrapped_vault_key")
    }

    fn into_value(self) -> Value {
        map(vec![
            ("account_id", Value::Bytes(self.account_id.as_bytes().to_vec())),
            ("membership_id", Value::Bytes(self.membership_id.as_bytes().to_vec())),
            ("recipient_key_revision", Value::UInt(self.recipient_key_revision)),
            ("wrapped_vault_key", Value::Bytes(self.wrapped_vault_key)),
        ])
    }

    fn from_value(value: Value) -> Result<Self, SyncCodecError> {
        let mut fields = expect_map(value)?;
        let wrap = Self {
            account_id: take_uuid(&mut fields, "account_id")?,
            membership_id: take_uuid(&mut fields, "membership_id")?,
            recipient_key_revision: take_uint(&mut fields, "recipient_key_revision")?,
            wrapped_vault_key: take_bytes(&mut fields, "wrapped_vault_key")?,
        };
        if !fields.is_empty() {
            return Err(invalid("unknown shared-vault epoch wrap field"));
        }
        wrap.validate()?;
        Ok(wrap)
    }
}

/// Request body for `POST /sync/v1/vaults/{vault}/epochs`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncPublishVaultEpochRequest {
    /// The next shared-vault key epoch.
    pub epoch: u64,
    /// Exactly one wrap for every current member, sorted by account id.
    pub wrapped_keys: Vec<SyncVaultEpochWrap>,
}

impl SyncPublishVaultEpochRequest {
    /// Validate the epoch and exact-shape member wraps.
    ///
    /// # Errors
    ///
    /// Returns an error for a zero epoch, an empty or oversized wrap list, invalid wraps, or
    /// unsorted Account identifiers, duplicate Account or Membership identifiers, or invalid
    /// reviewed key revisions.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        positive(self.epoch, "epoch")?;
        if self.wrapped_keys.is_empty() {
            return Err(invalid("wrapped_keys must not be empty"));
        }
        if self.wrapped_keys.len() > MAX_SYNC_VAULT_EPOCH_WRAPS {
            return Err(invalid(format!(
                "wrapped_keys exceeds {MAX_SYNC_VAULT_EPOCH_WRAPS} entries"
            )));
        }
        let mut previous = None;
        let mut memberships = BTreeSet::new();
        for wrap in &self.wrapped_keys {
            wrap.validate()?;
            if let Some(previous) = previous {
                match wrap.account_id.as_bytes().cmp(previous) {
                    std::cmp::Ordering::Greater => {}
                    std::cmp::Ordering::Equal => {
                        return Err(invalid("wrapped_keys contains duplicate account_id"));
                    }
                    std::cmp::Ordering::Less => {
                        return Err(invalid("wrapped_keys must be sorted by account_id"));
                    }
                }
            }
            if !memberships.insert(wrap.membership_id) {
                return Err(invalid("wrapped_keys contains duplicate membership_id"));
            }
            previous = Some(wrap.account_id.as_bytes());
        }
        Ok(())
    }

    /// Encode the deterministic epoch publication request map.
    ///
    /// # Errors
    ///
    /// Returns an error when validation fails, canonical CBOR encoding fails, or the body exceeds
    /// its bound.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        let encoded = encode_map(vec![
            ("epoch", Value::UInt(self.epoch)),
            (
                "wrapped_keys",
                Value::Array(
                    self.wrapped_keys.iter().cloned().map(SyncVaultEpochWrap::into_value).collect(),
                ),
            ),
        ])?;
        enforce_vault_epoch_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode a strict epoch publication request. Unknown request fields are rejected.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or non-canonical CBOR, unknown fields, invalid wraps, or an
    /// oversized request body.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_vault_epoch_body_limit(input)?;
        let mut fields = decode_map(input)?;
        let wrapped_keys = match fields.remove("wrapped_keys") {
            Some(Value::Array(values)) => values
                .into_iter()
                .map(SyncVaultEpochWrap::from_value)
                .collect::<Result<Vec<_>, SyncCodecError>>()?,
            Some(_) => return Err(invalid("wrapped_keys must be an array")),
            None => return Err(invalid("missing wrapped_keys")),
        };
        let request = Self { epoch: take_uint(&mut fields, "epoch")?, wrapped_keys };
        if !fields.is_empty() {
            return Err(invalid("unknown shared-vault epoch request field"));
        }
        request.validate()?;
        Ok(request)
    }
}

/// Successful response from `POST /sync/v1/vaults/{vault}/epochs`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncPublishVaultEpochResponse {
    /// The committed epoch.
    pub epoch: u64,
}

impl SyncPublishVaultEpochResponse {
    /// Validate the committed epoch.
    ///
    /// # Errors
    ///
    /// Returns an error when the epoch is zero.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        positive(self.epoch, "epoch")
    }

    /// Validate the committed epoch against its publication request.
    ///
    /// # Errors
    ///
    /// Returns an error when either message is invalid or the epochs differ.
    pub fn validate_for_request(
        &self,
        request: &SyncPublishVaultEpochRequest,
    ) -> Result<(), SyncCodecError> {
        request.validate()?;
        self.validate()?;
        if self.epoch != request.epoch {
            return Err(invalid("published epoch does not match request"));
        }
        Ok(())
    }

    /// Encode the deterministic `{epoch}` response map.
    ///
    /// # Errors
    ///
    /// Returns an error when validation or canonical CBOR encoding fails.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        let encoded = encode_map(vec![("epoch", Value::UInt(self.epoch))])?;
        enforce_vault_epoch_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode a response while ignoring additive extension fields.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or oversized CBOR, a missing epoch, or a zero epoch.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_vault_epoch_body_limit(input)?;
        let mut fields = decode_map(input)?;
        let response = Self { epoch: take_uint(&mut fields, "epoch")? };
        response.validate()?;
        Ok(response)
    }
}

/// Successful response from `POST /sync/v1/vaults/{vault}/epochs/{epoch}/retire`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncRetireVaultEpochResponse {
    /// The retired shared-vault key epoch.
    pub epoch: u64,
}

impl SyncRetireVaultEpochResponse {
    /// Validate the retired epoch.
    ///
    /// # Errors
    ///
    /// Returns an error when the epoch is zero.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        positive(self.epoch, "epoch")
    }

    /// Validate the retired epoch against the typed path epoch.
    ///
    /// # Errors
    ///
    /// Returns an error when the response or path epoch is invalid, or the epochs differ.
    pub fn validate_for_epoch(&self, epoch: u64) -> Result<(), SyncCodecError> {
        positive(epoch, "path epoch")?;
        self.validate()?;
        if self.epoch != epoch {
            return Err(invalid("retired epoch does not match path"));
        }
        Ok(())
    }

    /// Encode the deterministic `{epoch}` response map.
    ///
    /// # Errors
    ///
    /// Returns an error when validation or canonical CBOR encoding fails.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        let encoded = encode_map(vec![("epoch", Value::UInt(self.epoch))])?;
        enforce_vault_epoch_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode a response while ignoring additive extension fields.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or oversized CBOR, a missing epoch, or a zero epoch.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_vault_epoch_body_limit(input)?;
        let mut fields = decode_map(input)?;
        let response = Self { epoch: take_uint(&mut fields, "epoch")? };
        response.validate()?;
        Ok(response)
    }
}

/// Request body for `POST /sync/v1/vaults/{vault}/members`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncAddVaultMemberRequest {
    /// Account being added to the vault.
    pub account_id: Uuid,
    /// Exact reviewed Organization Membership of the recipient.
    pub membership_id: Uuid,
    /// Reviewed Account key publication for the recipient.
    pub recipient_key_revision: u64,
    /// One wrap for every currently served epoch, sorted by epoch.
    pub wrapped_keys: Vec<SyncVaultKey>,
}

impl SyncAddVaultMemberRequest {
    /// Validate the reviewed recipient and exact-shape epoch list.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid Account or Membership, zero key revision, invalid wraps or
    /// invalid epoch count or order.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        validate_recipient_binding(
            self.account_id,
            self.membership_id,
            self.recipient_key_revision,
        )?;
        if self.wrapped_keys.is_empty() || self.wrapped_keys.len() > MAX_SYNC_VAULT_MEMBER_EPOCHS {
            return Err(invalid(format!(
                "wrapped_keys must contain 1..{MAX_SYNC_VAULT_MEMBER_EPOCHS} entries"
            )));
        }
        let mut previous = 0;
        for key in &self.wrapped_keys {
            key.validate()?;
            if key.epoch <= previous {
                return Err(invalid("wrapped_keys epochs must be strictly ascending"));
            }
            previous = key.epoch;
        }
        Ok(())
    }

    /// Encode the deterministic member-addition request map.
    ///
    /// # Errors
    ///
    /// Returns an error when validation fails, canonical encoding fails, or the body exceeds its
    /// bound.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        let encoded = encode_map(vec![
            ("account_id", Value::Bytes(self.account_id.as_bytes().to_vec())),
            ("membership_id", Value::Bytes(self.membership_id.as_bytes().to_vec())),
            ("recipient_key_revision", Value::UInt(self.recipient_key_revision)),
            (
                "wrapped_keys",
                Value::Array(
                    self.wrapped_keys.iter().cloned().map(SyncVaultKey::into_value).collect(),
                ),
            ),
        ])?;
        enforce_vault_member_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode a strict member-addition request. Unknown fields are rejected.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed CBOR, unknown fields, invalid values, or an oversized body.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_vault_member_body_limit(input)?;
        let mut fields = decode_map(input)?;
        let account_id = take_uuid(&mut fields, "account_id")?;
        let membership_id = take_uuid(&mut fields, "membership_id")?;
        let recipient_key_revision = take_uint(&mut fields, "recipient_key_revision")?;
        let wrapped_keys = match fields.remove("wrapped_keys") {
            Some(Value::Array(values)) => values
                .into_iter()
                .map(|value| SyncVaultKey::from_value(value, true))
                .collect::<Result<Vec<_>, SyncCodecError>>()?,
            Some(_) => return Err(invalid("wrapped_keys must be an array")),
            None => return Err(invalid("missing wrapped_keys")),
        };
        if !fields.is_empty() {
            return Err(invalid("unknown shared-vault member field"));
        }
        let request = Self { account_id, membership_id, recipient_key_revision, wrapped_keys };
        request.validate()?;
        Ok(request)
    }
}

/// Successful response from `POST /sync/v1/vaults/{vault}/members`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncAddVaultMemberResponse {
    /// Account added to the vault.
    pub account_id: Uuid,
    /// Exact Organization Membership added to the vault.
    pub membership_id: Uuid,
}

impl SyncAddVaultMemberResponse {
    /// Validate the added Account and Membership identifiers.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-UUIDv7 identifier.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        valid_uuid(self.account_id, "account_id")?;
        valid_uuid(self.membership_id, "membership_id")
    }

    /// Validate the added Account and Membership against the request.
    ///
    /// # Errors
    ///
    /// Returns an error when either message is invalid or either identifier differs.
    pub fn validate_for_request(
        &self,
        request: &SyncAddVaultMemberRequest,
    ) -> Result<(), SyncCodecError> {
        request.validate()?;
        self.validate()?;
        if self.account_id != request.account_id {
            return Err(invalid("added account_id does not match request"));
        }
        if self.membership_id != request.membership_id {
            return Err(invalid("added membership_id does not match request"));
        }
        Ok(())
    }

    /// Encode the deterministic `{account_id, membership_id}` response map.
    ///
    /// # Errors
    ///
    /// Returns an error when validation or canonical encoding fails.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        let encoded = encode_map(vec![
            ("account_id", Value::Bytes(self.account_id.as_bytes().to_vec())),
            ("membership_id", Value::Bytes(self.membership_id.as_bytes().to_vec())),
        ])?;
        enforce_vault_member_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode a response while ignoring additive extension fields.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed CBOR, missing or invalid ids, or an oversized body.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_vault_member_body_limit(input)?;
        let mut fields = decode_map(input)?;
        let response = Self {
            account_id: take_uuid(&mut fields, "account_id")?,
            membership_id: take_uuid(&mut fields, "membership_id")?,
        };
        response.validate()?;
        Ok(response)
    }
}

/// Successful response from `DELETE /sync/v1/vaults/{vault}/members/{account}`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncRemoveVaultMemberResponse {
    /// Account removed from the vault.
    pub account_id: Uuid,
    /// Whether the vault needs a new key epoch before normal sync resumes.
    pub rotation_pending: bool,
}

impl SyncRemoveVaultMemberResponse {
    /// Validate the removed account and pending marker.
    ///
    /// # Errors
    ///
    /// Returns an error for a non-UUIDv7 account identifier or a false pending marker.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        valid_uuid(self.account_id, "account_id")?;
        if !self.rotation_pending {
            return Err(invalid("rotation_pending must be true"));
        }
        Ok(())
    }

    /// Validate the removed account against the typed path account.
    ///
    /// # Errors
    ///
    /// Returns an error when the response or path account is invalid, or the ids differ.
    pub fn validate_for_account(&self, account_id: Uuid) -> Result<(), SyncCodecError> {
        valid_uuid(account_id, "path account_id")?;
        self.validate()?;
        if self.account_id != account_id {
            return Err(invalid("removed account_id does not match path"));
        }
        Ok(())
    }

    /// Encode the deterministic removal response map.
    ///
    /// # Errors
    ///
    /// Returns an error when validation or canonical encoding fails.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        let encoded = encode_map(vec![
            ("account_id", Value::Bytes(self.account_id.as_bytes().to_vec())),
            ("rotation_pending", Value::Bool(self.rotation_pending)),
        ])?;
        enforce_vault_member_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode a response while ignoring additive extension fields.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed CBOR, a missing or invalid account id, a false pending
    /// marker, or an oversized body.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_vault_member_body_limit(input)?;
        let mut fields = decode_map(input)?;
        let response = Self {
            account_id: take_uuid(&mut fields, "account_id")?,
            rotation_pending: take_bool(&mut fields, "rotation_pending")?,
        };
        response.validate()?;
        Ok(response)
    }
}

/// Response body for `POST /sync/v1/session`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncSessionResponse {
    pub server_version: String,
    pub max_model_version: u64,
    pub limits: SyncLimits,
    pub vaults: Vec<SessionVault>,
}

/// The opening HTTP method reported by the K-4 notification WebSocket server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncNotificationMethod {
    Get,
    Connect,
}

impl SyncNotificationMethod {
    /// Return the exact `DPoP` `htm` value for this opening method.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Connect => "CONNECT",
        }
    }
}

/// Server context sent before the client generates a notification `DPoP` proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncNotificationContext {
    pub htm: SyncNotificationMethod,
}

impl SyncNotificationContext {
    /// Encode the context as deterministic CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error if the complete message exceeds the notification bound.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        let encoded = encode_map(vec![("htm", Value::Text(self.htm.as_str().into()))])?;
        enforce_notification_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode a context, ignoring unknown response extensions.
    ///
    /// # Errors
    ///
    /// Returns an error for an oversized, invalid, or mixed protocol message.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_notification_body_limit(input)?;
        let mut fields = decode_map(input)?;
        reject_notification_fields(&fields, &NOTIFICATION_CONTEXT_FORBIDDEN)?;
        let htm = match take_text(&mut fields, "htm")?.as_str() {
            "GET" => SyncNotificationMethod::Get,
            "CONNECT" => SyncNotificationMethod::Connect,
            _ => return Err(invalid("notification htm must be GET or CONNECT")),
        };
        Ok(Self { htm })
    }
}

/// Client's first notification WebSocket application message.
///
/// This codec checks only bounded compact-JWS syntax. Token signatures, claims, device state,
/// `DPoP` key binding, and replay are verified by the consumer.
#[derive(Clone, Eq, PartialEq)]
pub struct SyncNotificationAuth {
    pub access_token: String,
    pub dpop_proof: String,
}

impl fmt::Debug for SyncNotificationAuth {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SyncNotificationAuth")
            .field("access_token", &"[REDACTED]")
            .field("dpop_proof", &"[REDACTED]")
            .finish()
    }
}

impl SyncNotificationAuth {
    /// Validate compact-JWS lexical form and field bounds without authenticating credentials.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty, malformed, or oversized field.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        validate_notification_jws(
            &self.access_token,
            MAX_SYNC_NOTIFICATION_ACCESS_TOKEN_BYTES,
            "access_token",
        )?;
        validate_notification_jws(
            &self.dpop_proof,
            MAX_SYNC_NOTIFICATION_DPOP_PROOF_BYTES,
            "dpop_proof",
        )
    }

    /// Encode the strict two-field authentication message as deterministic CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid credentials' lexical form or an oversized message.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        let encoded = encode_map(vec![
            ("access_token", Value::Text(self.access_token.clone())),
            ("dpop_proof", Value::Text(self.dpop_proof.clone())),
        ])?;
        enforce_notification_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode a strict two-field authentication message.
    ///
    /// # Errors
    ///
    /// Returns an error for an oversized, malformed, non-canonical, or mixed message.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_notification_body_limit(input)?;
        let mut fields = decode_map(input)?;
        let auth = Self {
            access_token: take_text(&mut fields, "access_token")?,
            dpop_proof: take_text(&mut fields, "dpop_proof")?,
        };
        if !fields.is_empty() {
            return Err(invalid("unknown notification authentication field"));
        }
        auth.validate()?;
        Ok(auth)
    }
}

/// Server acknowledgement sent after successful notification authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncNotificationReady;

impl SyncNotificationReady {
    /// Encode the acknowledgement as deterministic CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error if deterministic CBOR encoding fails.
    pub fn to_cbor(self) -> Result<Vec<u8>, SyncCodecError> {
        let encoded = encode_map(vec![("authenticated", Value::Bool(true))])?;
        enforce_notification_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode an acknowledgement, ignoring unknown response extensions.
    ///
    /// # Errors
    ///
    /// Returns an error for an oversized, invalid, or mixed protocol message.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_notification_body_limit(input)?;
        let mut fields = decode_map(input)?;
        reject_notification_fields(&fields, &NOTIFICATION_READY_FORBIDDEN)?;
        if !take_bool(&mut fields, "authenticated")? {
            return Err(invalid("authenticated must be true"));
        }
        Ok(Self)
    }
}

const NOTIFICATION_CONTEXT_FORBIDDEN: [&str; 11] = [
    "access_token",
    "dpop_proof",
    "authenticated",
    "vault",
    "seq",
    "rotation_pending",
    "device_revoked",
    "organization",
    "view_revision",
    "organization_view_changed",
    "memberships_changed",
];
const NOTIFICATION_READY_FORBIDDEN: [&str; 11] = [
    "htm",
    "access_token",
    "dpop_proof",
    "vault",
    "seq",
    "rotation_pending",
    "device_revoked",
    "organization",
    "view_revision",
    "organization_view_changed",
    "memberships_changed",
];
const NOTIFICATION_EVENT_FORBIDDEN: [&str; 4] =
    ["htm", "access_token", "dpop_proof", "authenticated"];

fn reject_notification_fields(
    fields: &BTreeMap<String, Value>,
    forbidden: &[&str],
) -> Result<(), SyncCodecError> {
    if forbidden.iter().any(|key| fields.contains_key(*key)) {
        return Err(invalid("notification message has fields from another message type"));
    }
    Ok(())
}

fn validate_notification_jws(
    value: &str,
    max_bytes: usize,
    field: &str,
) -> Result<(), SyncCodecError> {
    if value.len() > max_bytes {
        return Err(invalid(format!("{field} exceeds {max_bytes} bytes")));
    }
    let mut segments = value.split('.');
    if (0..3).any(|_| {
        !segments.next().is_some_and(|segment| {
            !segment.is_empty()
                && segment.len() % 4 != 1
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
    }) || segments.next().is_some()
    {
        return Err(invalid(format!("{field} must be compact JWS syntax")));
    }
    Ok(())
}

fn enforce_notification_body_limit(input: &[u8]) -> Result<(), SyncCodecError> {
    if input.len() > MAX_SYNC_NOTIFICATION_BODY_BYTES {
        return Err(invalid(format!(
            "notification message exceeds {MAX_SYNC_NOTIFICATION_BODY_BYTES} bytes"
        )));
    }
    Ok(())
}

/// A content-free event delivered on the K-4 notification WebSocket.
///
/// Notifications only tell a client which follow-up action is needed. Object content is never
/// sent on this channel; a vault advancement is followed by a change-feed pull, and a pending
/// rotation is followed by key retrieval. The `device_revoked` marker is intentionally a boolean
/// until the protocol specifies a device identifier or other payload for that event.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SyncNotification {
    /// A vault has a newer change sequence.
    VaultAdvanced { vault: Uuid, seq: u64 },
    /// A vault needs key rotation before the next sync operation.
    RotationPending { vault: Uuid },
    /// The authenticated device was revoked.
    DeviceRevoked,
    /// A currently accessible team's complete view must be refreshed.
    OrganizationViewChanged { organization: Uuid, vault: Uuid, view_revision: u64 },
    /// Rediscover current teams without disclosing an inaccessible team or vault id.
    MembershipsChanged,
}

impl SyncNotification {
    /// Validate the event fields independent of the WebSocket session.
    ///
    /// # Errors
    ///
    /// Returns an error when a vault is not `UUIDv7` or an advancement sequence is zero.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        match self {
            Self::VaultAdvanced { vault, seq } => {
                valid_uuid(*vault, "notification vault")?;
                positive(*seq, "notification sequence")
            }
            Self::RotationPending { vault } => valid_uuid(*vault, "notification vault"),
            Self::DeviceRevoked | Self::MembershipsChanged => Ok(()),
            Self::OrganizationViewChanged { organization, vault, view_revision } => {
                valid_uuid(*organization, "notification organization")?;
                valid_uuid(*vault, "notification vault")?;
                positive(*view_revision, "notification view_revision")
            }
        }
    }

    /// Encode a notification as deterministic CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error when event fields are invalid, encoding fails, or the message is oversized.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        let value = match self {
            Self::VaultAdvanced { vault, seq } => map(vec![
                ("vault", Value::Bytes(vault.as_bytes().to_vec())),
                ("seq", Value::UInt(*seq)),
            ]),
            Self::RotationPending { vault } => map(vec![
                ("rotation_pending", Value::Bool(true)),
                ("vault", Value::Bytes(vault.as_bytes().to_vec())),
            ]),
            Self::DeviceRevoked => map(vec![("device_revoked", Value::Bool(true))]),
            Self::OrganizationViewChanged { organization, vault, view_revision } => map(vec![
                ("organization_view_changed", Value::Bool(true)),
                ("organization", Value::Bytes(organization.as_bytes().to_vec())),
                ("vault", Value::Bytes(vault.as_bytes().to_vec())),
                ("view_revision", Value::UInt(*view_revision)),
            ]),
            Self::MembershipsChanged => map(vec![("memberships_changed", Value::Bool(true))]),
        };
        let encoded = cbor::encode(&value)?;
        enforce_notification_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode a deterministic CBOR notification, ignoring additive response fields.
    ///
    /// The event marker is required to be unambiguous. Known fields from a different event are
    /// rejected, while unknown extension fields are ignored as required for response messages.
    ///
    /// # Errors
    ///
    /// Returns an error for an oversized message, malformed CBOR, an unknown or ambiguous event,
    /// wrong field types, an invalid UUID, or a zero advancement sequence.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_notification_body_limit(input)?;
        let mut fields = decode_map(input)?;
        reject_notification_fields(&fields, &NOTIFICATION_EVENT_FORBIDDEN)?;
        if fields.contains_key("organization_view_changed")
            || fields.contains_key("memberships_changed")
        {
            let view = fields.remove("organization_view_changed");
            let memberships = fields.remove("memberships_changed");
            reject_notification_fields(&fields, &["seq", "rotation_pending", "device_revoked"])?;
            let event = match (view, memberships) {
                (Some(Value::Bool(true)), None) => Self::OrganizationViewChanged {
                    organization: take_uuid(&mut fields, "organization")?,
                    vault: take_uuid(&mut fields, "vault")?,
                    view_revision: take_uint(&mut fields, "view_revision")?,
                },
                (None, Some(Value::Bool(true))) => {
                    reject_notification_fields(
                        &fields,
                        &["organization", "vault", "view_revision"],
                    )?;
                    Self::MembershipsChanged
                }
                _ => return Err(invalid("invalid or ambiguous Organization notification marker")),
            };
            event.validate()?;
            return Ok(event);
        }
        reject_notification_fields(&fields, &["organization", "view_revision"])?;
        let device_revoked = fields.remove("device_revoked");
        let rotation_pending = fields.remove("rotation_pending");
        let seq = fields.remove("seq");
        let vault = fields.remove("vault");
        let markers = usize::from(device_revoked.is_some())
            + usize::from(rotation_pending.is_some())
            + usize::from(seq.is_some());
        if markers > 1 {
            return Err(invalid("notification event is ambiguous"));
        }
        match (device_revoked, rotation_pending, seq, vault) {
            (Some(value), None, None, None) => {
                if !decode_bool(&value, "device_revoked")? {
                    return Err(invalid("device_revoked must be true"));
                }
                Ok(Self::DeviceRevoked)
            }
            (None, Some(value), None, Some(vault)) => {
                if !decode_bool(&value, "rotation_pending")? {
                    return Err(invalid("rotation_pending must be true"));
                }
                Ok(Self::RotationPending { vault: decode_uuid(vault, "notification vault")? })
            }
            (None, None, Some(seq), Some(vault)) => {
                let seq = decode_uint(&seq, "notification sequence")?;
                positive(seq, "notification sequence")?;
                Ok(Self::VaultAdvanced { vault: decode_uuid(vault, "notification vault")?, seq })
            }
            (Some(_), _, _, _) => {
                Err(invalid("device_revoked notification has extra known fields"))
            }
            (None, Some(_), _, _) => {
                Err(invalid("rotation_pending notification requires only a vault"))
            }
            (None, None, Some(_), _) => {
                Err(invalid("vault advanced notification requires a vault"))
            }
            (None, None, None, Some(_) | None) => {
                Err(invalid("notification is missing an event marker"))
            }
        }
    }
}

impl SyncSessionResponse {
    /// Validate the response, including uniqueness of vault identifiers.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid required fields or duplicate vault identifiers.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        self.validate_with_body_limit(MAX_SYNC_SESSION_RESPONSE_BYTES)
    }

    /// Validate the response against a caller-selected complete-body budget.
    ///
    /// # Errors
    ///
    /// Returns an error for a zero budget, an oversized body, or invalid required fields.
    pub fn validate_with_body_limit(&self, body_limit: usize) -> Result<(), SyncCodecError> {
        if body_limit == 0 {
            return Err(invalid("session response body limit must be positive"));
        }
        if session_response_body_bytes(self)? > body_limit {
            return Err(invalid("session response exceeds the encoded-body limit"));
        }
        nonempty(&self.server_version, "server_version")?;
        positive(self.max_model_version, "max_model_version")?;
        self.limits.validate()?;
        let mut seen = BTreeSet::new();
        for vault in &self.vaults {
            vault.validate()?;
            if !seen.insert(vault.id) {
                return Err(invalid("duplicate vault id"));
            }
        }
        Ok(())
    }

    /// Encode the response as deterministic CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error if fields are invalid or cannot be encoded canonically.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.to_cbor_with_body_limit(MAX_SYNC_SESSION_RESPONSE_BYTES)
    }

    /// Preflight the exact encoded body before copying version strings or vaults.
    ///
    /// # Errors
    ///
    /// Returns an error for a zero budget, an oversized body, or invalid required fields.
    pub fn to_cbor_with_body_limit(&self, body_limit: usize) -> Result<Vec<u8>, SyncCodecError> {
        self.validate_with_body_limit(body_limit)?;
        encode_map(vec![
            ("server_version", Value::Text(self.server_version.clone())),
            ("max_model_version", Value::UInt(self.max_model_version)),
            ("limits", self.limits.clone().into_value()),
            (
                "vaults",
                Value::Array(self.vaults.iter().cloned().map(SessionVault::into_value).collect()),
            ),
        ])
    }

    /// Decode a deterministic CBOR response. Unknown extension fields are ignored.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed CBOR or invalid required fields.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        Self::from_cbor_with_body_limit(input, MAX_SYNC_SESSION_RESPONSE_BYTES)
    }

    /// Check the complete response budget, including ignored extensions, before CBOR decoding.
    ///
    /// # Errors
    ///
    /// Returns an error for a zero budget, oversized input, or invalid required fields.
    pub fn from_cbor_with_body_limit(
        input: &[u8],
        body_limit: usize,
    ) -> Result<Self, SyncCodecError> {
        if body_limit == 0 {
            return Err(invalid("session response body limit must be positive"));
        }
        if input.len() > body_limit {
            return Err(invalid("session response exceeds the encoded-body limit"));
        }
        let mut fields = decode_map(input)?;
        let vaults = match fields.remove("vaults") {
            Some(Value::Array(values)) => {
                values.into_iter().map(SessionVault::from_value).collect::<Result<Vec<_>, _>>()?
            }
            _ => return Err(invalid("vaults must be an array")),
        };
        let limits = SyncLimits::from_value(
            fields.remove("limits").ok_or_else(|| invalid("missing limits"))?,
        )?;
        let response = Self {
            server_version: take_text(&mut fields, "server_version")?,
            max_model_version: take_uint(&mut fields, "max_model_version")?,
            limits,
            vaults,
        };
        response.validate_with_body_limit(body_limit)?;
        Ok(response)
    }
}

fn session_text_bytes(length: usize) -> Result<usize, SyncCodecError> {
    length
        .checked_add(length_argument_bytes(length)?)
        .ok_or_else(|| invalid("session text encoded size overflows this platform"))
}

fn session_request_body_bytes(
    version_len: usize,
    model_version: u64,
) -> Result<usize, SyncCodecError> {
    // Three-entry map, text keys, and the 16-byte device-id bstr occupy 57 bytes.
    57usize
        .checked_add(session_text_bytes(version_len)?)
        .and_then(|size| size.checked_add(argument_bytes(model_version)))
        .ok_or_else(|| invalid("session request encoded size overflows this platform"))
}

fn session_response_body_bytes(response: &SyncSessionResponse) -> Result<usize, SyncCodecError> {
    // Four-entry map and its text keys occupy 48 bytes.
    let limits_bytes = cbor::encode(&response.limits.clone().into_value())?.len();
    let vaults_header = length_argument_bytes(response.vaults.len())?;
    let mut size = 48usize
        .checked_add(session_text_bytes(response.server_version.len())?)
        .and_then(|size| size.checked_add(argument_bytes(response.max_model_version)))
        .and_then(|size| size.checked_add(limits_bytes))
        .and_then(|size| size.checked_add(vaults_header))
        .ok_or_else(|| invalid("session response encoded size overflows this platform"))?;
    for vault in &response.vaults {
        let entry =
            session_vault_body_bytes(vault.kind.as_str().len(), vault.seq, vault.key_epoch)?;
        let owner_bytes = match (&vault.kind, vault.organization) {
            (_, Some(context)) => 44 + argument_bytes(context.view_revision),
            (VaultKind::Shared { .. }, None) => 30,
            (_, None) => 0,
        };
        size = size
            .checked_add(entry)
            .and_then(|size| size.checked_add(owner_bytes))
            .ok_or_else(|| invalid("session response encoded size overflows this platform"))?;
    }
    Ok(size)
}

fn session_vault_body_bytes(
    kind_len: usize,
    seq: u64,
    key_epoch: u64,
) -> Result<usize, SyncCodecError> {
    // Five-entry map, text keys, UUID bstr, and boolean occupy 58 bytes.
    58usize
        .checked_add(session_text_bytes(kind_len)?)
        .and_then(|size| size.checked_add(argument_bytes(seq)))
        .and_then(|size| size.checked_add(argument_bytes(key_epoch)))
        .ok_or_else(|| invalid("session vault encoded size overflows this platform"))
}

#[cfg(test)]
mod session_size_tests {
    use super::{session_request_body_bytes, session_text_bytes, session_vault_body_bytes};

    #[test]
    fn synthetic_unrepresentable_text_lengths_fail_without_allocation() {
        assert!(session_text_bytes(usize::MAX).is_err());
        assert!(session_request_body_bytes(usize::MAX, u64::MAX).is_err());
        assert!(session_vault_body_bytes(usize::MAX, u64::MAX, u64::MAX).is_err());
    }
}

/// Query parameters for `GET /sync/v1/vaults/{vault}/changes`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncChangesQuery {
    /// Highest sequence already applied by the caller.
    pub after: u64,
    /// Maximum number of change entries in one page.
    pub limit: u16,
}

impl SyncChangesQuery {
    /// Validate the change-feed page size.
    ///
    /// # Errors
    ///
    /// Returns an error when `limit` is outside 1 through 1,000.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        if (1..=1_000).contains(&self.limit) {
            Ok(())
        } else {
            Err(invalid("limit must be between 1 and 1000"))
        }
    }

    /// Format the canonical query string, without a leading `?`.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid page size.
    pub fn to_query(&self) -> Result<String, SyncCodecError> {
        self.validate()?;
        Ok(format!("after={}&limit={}", self.after, self.limit))
    }

    /// Parse required canonical decimal parameters in either order.
    ///
    /// `input` is the raw query string without a leading `?`.
    ///
    /// # Errors
    ///
    /// Returns an error for an oversized query or missing, duplicate, unknown, malformed, or
    /// out-of-range parameters.
    pub fn from_query(input: &str) -> Result<Self, SyncCodecError> {
        if input.len() > MAX_SYNC_PAGE_QUERY_BYTES {
            return Err(invalid("change-page query exceeds 37 bytes"));
        }
        let (mut after, mut limit) = (None, None);
        for parameter in input.split('&') {
            let (key, value) =
                parameter.split_once('=').ok_or_else(|| invalid("invalid query parameter"))?;
            match key {
                "after" if after.is_none() => after = Some(canonical_decimal(value, "after")?),
                "limit" if limit.is_none() => {
                    let value = canonical_decimal(value, "limit")?;
                    limit =
                        Some(u16::try_from(value).map_err(|_| invalid("limit is out of range"))?);
                }
                "after" | "limit" => return Err(invalid("duplicate query parameter")),
                _ => return Err(invalid("unknown query parameter")),
            }
        }
        let query = Self {
            after: after.ok_or_else(|| invalid("missing after"))?,
            limit: limit.ok_or_else(|| invalid("missing limit"))?,
        };
        query.validate()?;
        Ok(query)
    }
}

/// One latest object version in a change-feed page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncChange {
    pub object_id: Uuid,
    pub seq: u64,
    /// Opaque encrypted envelope, or a deterministic CBOR organization object.
    pub payload: Vec<u8>,
    pub tombstone: bool,
    /// `None` for organization objects.
    pub signer_device_id: Option<Uuid>,
}

impl SyncChange {
    fn validate(&self) -> Result<(), SyncCodecError> {
        valid_uuid(self.object_id, "object id")?;
        positive(self.seq, "change seq")?;
        if let Some(id) = self.signer_device_id {
            valid_uuid(id, "signer device id")?;
        }
        Ok(())
    }

    fn into_value(self) -> Value {
        Value::Map(vec![
            (Value::UInt(1), Value::Bytes(self.object_id.as_bytes().to_vec())),
            (Value::UInt(2), Value::UInt(self.seq)),
            (Value::UInt(3), Value::Bytes(self.payload)),
            (Value::UInt(4), Value::Bool(self.tombstone)),
            (
                Value::UInt(5),
                self.signer_device_id
                    .map_or(Value::Null, |id| Value::Bytes(id.as_bytes().to_vec())),
            ),
        ])
    }

    fn from_value(value: Value) -> Result<Self, SyncCodecError> {
        let mut fields = expect_integer_map(value)?;
        let change = Self {
            object_id: decode_uuid(take_integer(&mut fields, 1)?, "object id")?,
            seq: decode_uint(&take_integer(&mut fields, 2)?, "change seq")?,
            payload: decode_bytes(take_integer(&mut fields, 3)?, "payload")?,
            tombstone: decode_bool(&take_integer(&mut fields, 4)?, "tombstone")?,
            signer_device_id: match take_integer(&mut fields, 5)? {
                Value::Null => None,
                value => Some(decode_uuid(value, "signer device id")?),
            },
        };
        change.validate()?;
        Ok(change)
    }
}

fn read_change_bytes(change: &SyncChange, limits: SyncReadLimits) -> Result<usize, SyncCodecError> {
    if change.payload.len() > limits.max_envelope_bytes {
        return Err(invalid("read payload exceeds the envelope limit"));
    }
    // Map header, five integer keys, object UUID, and boolean occupy 24 bytes.
    let overhead = 24
        + argument_bytes(change.seq)
        + length_argument_bytes(change.payload.len())?
        + if change.signer_device_id.is_some() { 17 } else { 1 };
    change
        .payload
        .len()
        .checked_add(overhead)
        .ok_or_else(|| invalid("read entry encoded size overflows this platform"))
}

fn read_entries_body_bytes(
    entries: &[SyncChange],
    wrapper_bytes: usize,
    limits: SyncReadLimits,
) -> Result<(), SyncCodecError> {
    let mut size = wrapper_bytes;
    for entry in entries {
        size = size
            .checked_add(read_change_bytes(entry, limits)?)
            .ok_or_else(|| invalid("read response encoded size overflows this platform"))?;
        if size > limits.max_body_bytes {
            return Err(invalid("read response exceeds the encoded-body limit"));
        }
    }
    if size > limits.max_body_bytes {
        return Err(invalid("read response exceeds the encoded-body limit"));
    }
    Ok(())
}

fn read_page_body_bytes(
    entries: &[SyncChange],
    next_cursor: u64,
    limits: SyncReadLimits,
) -> Result<(), SyncCodecError> {
    // Three-entry map, seven-byte array key, next_cursor key, more key and boolean: 27 bytes.
    let wrapper = 27usize
        .checked_add(length_argument_bytes(entries.len())?)
        .and_then(|size| size.checked_add(argument_bytes(next_cursor)))
        .ok_or_else(|| invalid("read page encoded size overflows this platform"))?;
    read_entries_body_bytes(entries, wrapper, limits)
}

fn read_versions_body_bytes(
    entries: &[SyncChange],
    limits: SyncReadLimits,
) -> Result<(), SyncCodecError> {
    // One-entry map and eight-byte versions key: 10 bytes before the array header.
    let wrapper = 10usize
        .checked_add(length_argument_bytes(entries.len())?)
        .ok_or_else(|| invalid("version history encoded size overflows this platform"))?;
    read_entries_body_bytes(entries, wrapper, limits)
}

/// Response body for `GET /sync/v1/vaults/{vault}/changes`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncChangesResponse {
    pub changes: Vec<SyncChange>,
    pub next_cursor: u64,
    pub more: bool,
}

impl SyncChangesResponse {
    /// Validate structural page invariants independent of the request and vault snapshot.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid entries, ordering, duplicate objects, cursor shape, or default
    /// read-budget excess.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        self.validate_with_limits(SyncReadLimits::default())
    }

    /// Validate the page and selected payload and complete-body budgets.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, page structure, or exceeded budgets.
    pub fn validate_with_limits(&self, limits: SyncReadLimits) -> Result<(), SyncCodecError> {
        limits.validate()?;
        if self.changes.len() > 1_000 {
            return Err(invalid("changes exceeds 1000 entries"));
        }
        let mut ids = BTreeSet::new();
        let mut previous_seq = 0;
        for change in &self.changes {
            change.validate()?;
            if change.seq <= previous_seq {
                return Err(invalid("changes must have strictly increasing sequence numbers"));
            }
            if !ids.insert(change.object_id) {
                return Err(invalid("duplicate change object id"));
            }
            previous_seq = change.seq;
        }
        if self.next_cursor < previous_seq {
            return Err(invalid("next_cursor precedes a returned change"));
        }
        if self.more && (self.changes.is_empty() || self.next_cursor != previous_seq) {
            return Err(invalid("non-final page cursor must equal its last change sequence"));
        }
        read_page_body_bytes(&self.changes, self.next_cursor, limits)
    }

    /// Validate a page against the request that produced it.
    ///
    /// The caller must separately verify that a final page cursor equals the server's snapshot
    /// sequence; that server-only value is not present in this wire message.
    ///
    /// # Errors
    ///
    /// Returns an error if the page exceeds `limit`, includes old entries, or regresses the cursor.
    pub fn validate_for_query(&self, query: &SyncChangesQuery) -> Result<(), SyncCodecError> {
        self.validate_for_query_with_limits(query, SyncReadLimits::default())
    }

    /// Validate the page against its query and selected read budgets.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, page structure, or query correlation.
    pub fn validate_for_query_with_limits(
        &self,
        query: &SyncChangesQuery,
        limits: SyncReadLimits,
    ) -> Result<(), SyncCodecError> {
        query.validate()?;
        self.validate_with_limits(limits)?;
        if self.changes.len() > usize::from(query.limit) {
            return Err(invalid("changes exceeds requested limit"));
        }
        if self.next_cursor < query.after
            || self.changes.first().is_some_and(|change| change.seq <= query.after)
        {
            return Err(invalid("change page precedes after cursor"));
        }
        Ok(())
    }

    /// Encode the page as deterministic CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid page or non-encodable CBOR.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.to_cbor_with_limits(SyncReadLimits::default())
    }

    /// Check exact encoded size before copying payloads into deterministic CBOR values.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, page structure, or exceeded budgets.
    pub fn to_cbor_with_limits(&self, limits: SyncReadLimits) -> Result<Vec<u8>, SyncCodecError> {
        self.validate_with_limits(limits)?;
        encode_map(vec![
            (
                "changes",
                Value::Array(self.changes.iter().cloned().map(SyncChange::into_value).collect()),
            ),
            ("next_cursor", Value::UInt(self.next_cursor)),
            ("more", Value::Bool(self.more)),
        ])
    }

    /// Decode a deterministic CBOR page, ignoring unknown response fields.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed CBOR or invalid required fields.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        Self::from_cbor_with_limits(input, SyncReadLimits::default())
    }

    /// Check the complete input budget before decoding CBOR, including ignored extensions.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, oversized input, malformed CBOR, or invalid fields.
    pub fn from_cbor_with_limits(
        input: &[u8],
        limits: SyncReadLimits,
    ) -> Result<Self, SyncCodecError> {
        limits.validate()?;
        if input.len() > limits.max_body_bytes {
            return Err(invalid("read response exceeds the encoded-body limit"));
        }
        let mut fields = decode_map(input)?;
        let changes = match fields.remove("changes") {
            Some(Value::Array(values)) => {
                values.into_iter().map(SyncChange::from_value).collect::<Result<Vec<_>, _>>()?
            }
            _ => return Err(invalid("changes must be an array")),
        };
        let response = Self {
            changes,
            next_cursor: take_uint(&mut fields, "next_cursor")?,
            more: take_bool(&mut fields, "more")?,
        };
        response.validate_with_limits(limits)?;
        Ok(response)
    }
}

/// One compare-and-swap object write in a K-4 batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncWrite {
    /// Object identifier being created or replaced.
    pub object_id: Uuid,
    /// Sequence from which the client merged, or `None` for a new object.
    pub base_seq: Option<u64>,
    /// Opaque encrypted envelope.
    pub payload: Vec<u8>,
    /// Whether this write records a tombstone.
    pub tombstone: bool,
}

impl SyncWrite {
    /// Validate the write independently of the vault's current state.
    ///
    /// # Errors
    ///
    /// Returns an error when the object id is not `UUIDv7`.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        valid_uuid(self.object_id, "write object id")
    }

    fn into_value(self) -> Value {
        Value::Map(vec![
            (Value::UInt(1), Value::Bytes(self.object_id.as_bytes().to_vec())),
            (Value::UInt(2), self.base_seq.map_or(Value::Null, Value::UInt)),
            (Value::UInt(3), Value::Bytes(self.payload)),
            (Value::UInt(4), Value::Bool(self.tombstone)),
        ])
    }

    fn from_value(value: Value) -> Result<Self, SyncCodecError> {
        let mut fields = expect_integer_map_with(value, "write")?;
        reject_unknown_integer_fields(&fields, &[1, 2, 3, 4], "write")?;
        let base_seq = match take_integer(&mut fields, 2)? {
            Value::Null => None,
            Value::UInt(value) => Some(value),
            _ => return Err(invalid("write base must be an unsigned integer or null")),
        };
        let write = Self {
            object_id: decode_uuid(take_integer(&mut fields, 1)?, "write object id")?,
            base_seq,
            payload: decode_bytes(take_integer(&mut fields, 3)?, "write payload")?,
            tombstone: decode_bool(&take_integer(&mut fields, 4)?, "write tombstone")?,
        };
        write.validate()?;
        Ok(write)
    }
}

/// Request body for `POST /sync/v1/vaults/{vault}/objects`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncWriteBatch {
    /// Writes are applied atomically and retain their input order on the wire.
    pub writes: Vec<SyncWrite>,
}

impl SyncWriteBatch {
    /// Validate write count, object uniqueness, and each write's shape.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty or oversized batch, duplicate ids, or an invalid write.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        self.validate_with_limits(SyncWriteLimits::default())
    }

    /// Validate count, payloads, exact encoded-body size, and shape against selected limits.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, a malformed write, duplicates, or an exceeded bound.
    pub fn validate_with_limits(&self, limits: SyncWriteLimits) -> Result<(), SyncCodecError> {
        limits.validate()?;
        if self.writes.is_empty() {
            return Err(invalid("write batch must not be empty"));
        }
        if self.writes.len() > limits.max_batch_objects {
            return Err(invalid("write batch exceeds the object limit"));
        }
        let mut ids = BTreeSet::new();
        let mut encoded_size = length_argument_bytes(self.writes.len())?;
        for write in &self.writes {
            write.validate()?;
            if write.payload.len() > limits.max_envelope_bytes {
                return Err(invalid("write payload exceeds the envelope limit"));
            }
            if !ids.insert(write.object_id) {
                return Err(invalid("duplicate write object id"));
            }
            // Four integer keys, map header, UUID byte string, and boolean occupy 23 bytes.
            let overhead = 23
                + write.base_seq.map_or(1, argument_bytes)
                + length_argument_bytes(write.payload.len())?;
            encoded_size = encoded_size
                .checked_add(overhead)
                .and_then(|size| size.checked_add(write.payload.len()))
                .ok_or_else(|| invalid("write batch encoded size overflows this platform"))?;
            if encoded_size > limits.max_batch_bytes {
                return Err(invalid("write batch exceeds the encoded-body limit"));
            }
        }
        Ok(())
    }

    /// Encode the batch as a direct deterministic CBOR array.
    ///
    /// # Errors
    ///
    /// Returns an error when validation fails or the encoded body exceeds 4 MiB.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.to_cbor_with_limits(SyncWriteLimits::default())
    }

    /// Encode a write batch using caller-selected limits.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, invalid writes, or an exceeded encoded-body budget.
    pub fn to_cbor_with_limits(&self, limits: SyncWriteLimits) -> Result<Vec<u8>, SyncCodecError> {
        self.validate_with_limits(limits)?;
        cbor::encode(&Value::Array(
            self.writes.iter().cloned().map(SyncWrite::into_value).collect(),
        ))
        .map_err(Into::into)
    }

    /// Decode a direct deterministic CBOR write array.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or non-canonical CBOR, invalid entries, or batch limits.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        Self::from_cbor_with_limits(input, SyncWriteLimits::default())
    }

    /// Check the selected complete-body budget, then decode a deterministic write array.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, malformed CBOR, invalid entries, or exceeded bounds.
    pub fn from_cbor_with_limits(
        input: &[u8],
        limits: SyncWriteLimits,
    ) -> Result<Self, SyncCodecError> {
        limits.validate()?;
        if input.len() > limits.max_batch_bytes {
            return Err(invalid("write batch exceeds the encoded-body limit"));
        }
        let Value::Array(values) = cbor::decode(input)? else {
            return Err(invalid("write batch must be an array"));
        };
        if values.len() > limits.max_batch_objects {
            return Err(invalid("write batch exceeds the object limit"));
        }
        let batch = Self {
            writes: values.into_iter().map(SyncWrite::from_value).collect::<Result<Vec<_>, _>>()?,
        };
        batch.validate_with_limits(limits)?;
        Ok(batch)
    }
}

fn length_argument_bytes(length: usize) -> Result<usize, SyncCodecError> {
    u64::try_from(length)
        .map(argument_bytes)
        .map_err(|_| invalid("CBOR length does not fit an unsigned 64-bit integer"))
}

fn argument_bytes(value: u64) -> usize {
    match value {
        0..=23 => 1,
        24..=255 => 2,
        256..=65_535 => 3,
        65_536..=4_294_967_295 => 5,
        _ => 9,
    }
}

/// A sequence assignment returned for one accepted write.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncWriteAssignment {
    pub object_id: Uuid,
    pub seq: u64,
}

impl SyncWriteAssignment {
    fn validate(&self) -> Result<(), SyncCodecError> {
        valid_uuid(self.object_id, "assignment object id")?;
        positive(self.seq, "assignment sequence")
    }

    fn into_value(self) -> Value {
        Value::Map(vec![
            (Value::UInt(1), Value::Bytes(self.object_id.as_bytes().to_vec())),
            (Value::UInt(2), Value::UInt(self.seq)),
        ])
    }

    fn from_value(value: Value) -> Result<Self, SyncCodecError> {
        let mut fields = expect_integer_map_with(value, "assignment")?;
        reject_unknown_integer_fields(&fields, &[1, 2], "assignment")?;
        let assignment = Self {
            object_id: decode_uuid(take_integer(&mut fields, 1)?, "assignment object id")?,
            seq: decode_uint(&take_integer(&mut fields, 2)?, "assignment sequence")?,
        };
        assignment.validate()?;
        Ok(assignment)
    }
}

/// Successful response body for an atomic write batch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncWriteBatchResponse {
    /// Assignments correspond to the request writes in input order.
    pub assignments: Vec<SyncWriteAssignment>,
}

impl SyncWriteBatchResponse {
    /// Validate assignment count, object uniqueness, and sequence ordering.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty or oversized response, duplicate ids, invalid UUIDs, or
    /// non-increasing sequence numbers.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        self.validate_with_limits(SyncWriteLimits::default())
    }

    /// Validate assignment shape and count using the original exchange's selected limits.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, empty/oversized assignments, duplicates, or order.
    pub fn validate_with_limits(&self, limits: SyncWriteLimits) -> Result<(), SyncCodecError> {
        limits.validate()?;
        if self.assignments.is_empty() {
            return Err(invalid("write response must not be empty"));
        }
        if self.assignments.len() > limits.max_batch_objects {
            return Err(invalid("write response exceeds the assignment limit"));
        }
        let mut ids = BTreeSet::new();
        let mut previous_seq = 0;
        for assignment in &self.assignments {
            assignment.validate()?;
            if !ids.insert(assignment.object_id) {
                return Err(invalid("duplicate assignment object id"));
            }
            if assignment.seq <= previous_seq {
                return Err(invalid("assignments must have strictly increasing sequences"));
            }
            previous_seq = assignment.seq;
        }
        Ok(())
    }

    /// Validate that assignments correspond to a request in input order.
    ///
    /// # Errors
    ///
    /// Returns an error when either value is invalid or the assignment count/order differs.
    pub fn validate_for_batch(&self, batch: &SyncWriteBatch) -> Result<(), SyncCodecError> {
        self.validate_for_batch_with_limits(batch, SyncWriteLimits::default())
    }

    /// Bind assignments to a batch using the same selected limits for both values.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, invalid values, or mismatched assignment count/order.
    pub fn validate_for_batch_with_limits(
        &self,
        batch: &SyncWriteBatch,
        limits: SyncWriteLimits,
    ) -> Result<(), SyncCodecError> {
        batch.validate_with_limits(limits)?;
        self.validate_with_limits(limits)?;
        if self.assignments.len() != batch.writes.len() {
            return Err(invalid("assignment count does not match write batch"));
        }
        for (assignment, write) in self.assignments.iter().zip(&batch.writes) {
            if assignment.object_id != write.object_id {
                return Err(invalid("assignment order does not match write batch"));
            }
        }
        Ok(())
    }

    /// Encode the assignments as a direct deterministic CBOR array.
    ///
    /// # Errors
    ///
    /// Returns an error when the response is invalid or cannot be encoded.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.to_cbor_with_limits(SyncWriteLimits::default())
    }

    /// Encode assignments using the original exchange's selected limits.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits or invalid assignments.
    pub fn to_cbor_with_limits(&self, limits: SyncWriteLimits) -> Result<Vec<u8>, SyncCodecError> {
        self.validate_with_limits(limits)?;
        cbor::encode(&Value::Array(
            self.assignments.iter().cloned().map(SyncWriteAssignment::into_value).collect(),
        ))
        .map_err(Into::into)
    }

    /// Decode a direct deterministic CBOR assignment array.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or non-canonical CBOR, invalid entries, or response limits.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        Self::from_cbor_with_limits(input, SyncWriteLimits::default())
    }

    /// Check the derived complete-body bound before decoding assignments.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, oversized/malformed CBOR, or invalid assignments.
    pub fn from_cbor_with_limits(
        input: &[u8],
        limits: SyncWriteLimits,
    ) -> Result<Self, SyncCodecError> {
        limits.validate()?;
        if input.len() > limits.assignment_body_bytes()? {
            return Err(invalid("write response exceeds the encoded-body limit"));
        }
        let Value::Array(values) = cbor::decode(input)? else {
            return Err(invalid("write response must be an array"));
        };
        if values.len() > limits.max_batch_objects {
            return Err(invalid("write response exceeds the assignment limit"));
        }
        let response = Self {
            assignments: values
                .into_iter()
                .map(SyncWriteAssignment::from_value)
                .collect::<Result<Vec<_>, _>>()?,
        };
        response.validate_with_limits(limits)?;
        Ok(response)
    }
}

/// Alias matching the endpoint's request terminology.
pub type SyncWriteRequest = SyncWriteBatch;
/// Alias matching the endpoint's response terminology.
pub type SyncWriteResponse = SyncWriteBatchResponse;

/// One stale object in a K-4 atomic write conflict.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncConflictEntry {
    /// Object id from the rejected write.
    pub object_id: Uuid,
    /// The current version, or `None` when the object is absent.
    pub current: Option<SyncChange>,
}

impl SyncConflictEntry {
    fn validate(&self, limits: SyncWriteLimits) -> Result<(), SyncCodecError> {
        valid_uuid(self.object_id, "conflict object id")?;
        if let Some(current) = &self.current {
            current.validate()?;
            if current.object_id != self.object_id {
                return Err(invalid("current change object id does not match conflict object id"));
            }
            if current.payload.len() > limits.max_envelope_bytes {
                return Err(invalid("current change payload exceeds the envelope limit"));
            }
        }
        Ok(())
    }

    fn into_value(self) -> Value {
        map(vec![
            ("object_id", Value::Bytes(self.object_id.as_bytes().to_vec())),
            ("current", self.current.map_or(Value::Null, SyncChange::into_value)),
        ])
    }

    fn from_value(value: Value, limits: SyncWriteLimits) -> Result<Self, SyncCodecError> {
        let mut fields = expect_map(value)?;
        let entry = Self {
            object_id: take_uuid(&mut fields, "object_id")?,
            current: match fields.remove("current") {
                Some(Value::Null) => None,
                Some(value) => Some(SyncChange::from_value(value)?),
                None => return Err(invalid("missing current")),
            },
        };
        entry.validate(limits)?;
        Ok(entry)
    }
}

/// A `409 sync.conflict` problem with the complete K-4 conflict extension.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncConflictProblem {
    /// The eight required RFC 9457 Scoplen problem fields.
    pub problem: ProblemDetails,
    /// Stale objects in their original write-request order.
    pub conflicts: Vec<SyncConflictEntry>,
}

impl SyncConflictProblem {
    /// Validate the problem and its bounded, unique conflict entries.
    ///
    /// # Errors
    ///
    /// Returns an error if the base problem is not a `409 sync.conflict`, the batch was changed,
    /// or the conflict extension is missing, oversized, duplicated, or malformed.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        self.validate_with_limits(SyncWriteLimits::default())
    }

    /// Validate a complete conflict against the original exchange's selected limits.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits or invalid, duplicated, or oversized conflict entries.
    pub fn validate_with_limits(&self, limits: SyncWriteLimits) -> Result<(), SyncCodecError> {
        limits.validate()?;
        self.problem.validate().map_err(|error| invalid(error.to_string()))?;
        if self.problem.status != 409 || self.problem.code.as_str() != "sync.conflict" {
            return Err(invalid("conflict problem must use 409 sync.conflict"));
        }
        if self.problem.changed {
            return Err(invalid("conflict problem must leave the batch unchanged"));
        }
        if self.conflicts.is_empty() || self.conflicts.len() > limits.max_batch_objects {
            return Err(invalid("conflicts must be nonempty and within the object limit"));
        }
        let mut ids = BTreeSet::new();
        for entry in &self.conflicts {
            entry.validate(limits)?;
            if !ids.insert(entry.object_id) {
                return Err(invalid("duplicate conflict object id"));
            }
        }
        Ok(())
    }

    /// Verify that every conflict names a submitted write and retains request order.
    ///
    /// # Errors
    ///
    /// Returns an error if the batch or problem is invalid, an object was not submitted, or the
    /// conflict order differs from the relative order of the submitted writes.
    pub fn validate_for_batch(&self, batch: &SyncWriteBatch) -> Result<(), SyncCodecError> {
        self.validate_for_batch_with_limits(batch, SyncWriteLimits::default())
    }

    /// Bind conflict objects to a batch using the same selected limits for both values.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, invalid values, or foreign/out-of-order conflict ids.
    pub fn validate_for_batch_with_limits(
        &self,
        batch: &SyncWriteBatch,
        limits: SyncWriteLimits,
    ) -> Result<(), SyncCodecError> {
        batch.validate_with_limits(limits)?;
        self.validate_with_limits(limits)?;
        let mut writes = batch.writes.iter();
        for conflict in &self.conflicts {
            if !writes.any(|write| write.object_id == conflict.object_id) {
                return Err(invalid("conflict objects must match write batch order"));
            }
        }
        Ok(())
    }

    /// Encode the base problem and complete extension as deterministic CBOR.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid fields, encoding failure, or an encoded body above 128 MiB.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.to_cbor_with_limits(SyncWriteLimits::default())
    }

    /// Encode a complete conflict using selected limits and the fixed 128 MiB body cap.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits/entries, encoding failure, or an oversized body.
    pub fn to_cbor_with_limits(&self, limits: SyncWriteLimits) -> Result<Vec<u8>, SyncCodecError> {
        self.validate_with_limits(limits)?;
        let base = self.problem.to_cbor().map_err(|error| invalid(error.to_string()))?;
        let Value::Map(mut fields) = cbor::decode(&base)? else {
            return Err(invalid("base problem must be a map"));
        };
        fields.push((
            Value::Text("conflicts".into()),
            Value::Array(
                self.conflicts.iter().cloned().map(SyncConflictEntry::into_value).collect(),
            ),
        ));
        let encoded = cbor::encode(&Value::Map(fields))?;
        enforce_conflict_body_limit(encoded.len())?;
        Ok(encoded)
    }

    /// Decode a bounded deterministic CBOR conflict problem, ignoring future response fields.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or oversized CBOR or an incomplete conflict extension.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        Self::from_cbor_with_limits(input, SyncWriteLimits::default())
    }

    /// Decode a complete conflict with selected limits, retaining the fixed body cap.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, malformed/oversized CBOR, or invalid entries.
    pub fn from_cbor_with_limits(
        input: &[u8],
        limits: SyncWriteLimits,
    ) -> Result<Self, SyncCodecError> {
        limits.validate()?;
        enforce_conflict_body_limit(input.len())?;
        let problem =
            ProblemDetails::from_cbor(input).map_err(|error| invalid(error.to_string()))?;
        let mut fields = decode_map(input)?;
        let Some(Value::Array(values)) = fields.remove("conflicts") else {
            return Err(invalid("conflicts must be an array"));
        };
        if values.is_empty() || values.len() > limits.max_batch_objects {
            return Err(invalid("conflicts must be nonempty and within the object limit"));
        }
        let response = Self {
            problem,
            conflicts: values
                .into_iter()
                .map(|value| SyncConflictEntry::from_value(value, limits))
                .collect::<Result<Vec<_>, _>>()?,
        };
        response.validate_with_limits(limits)?;
        Ok(response)
    }
}

/// A device cursor acknowledgement request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncAckRequest {
    pub cursor: u64,
}

impl SyncAckRequest {
    /// Encode the acknowledgement as `{cursor}`.
    ///
    /// # Errors
    ///
    /// Returns an error if deterministic CBOR encoding fails.
    pub fn to_cbor(self) -> Result<Vec<u8>, SyncCodecError> {
        encode_map(vec![("cursor", Value::UInt(self.cursor))])
    }

    /// Decode a strict acknowledgement request.
    ///
    /// # Errors
    ///
    /// Returns an error for an oversized or malformed CBOR body, a missing cursor, or an unknown
    /// field.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        if input.len() > MAX_SYNC_ACK_REQUEST_BYTES {
            return Err(invalid("acknowledgement request exceeds 17 bytes"));
        }
        let mut fields = decode_map(input)?;
        let request = Self { cursor: take_uint(&mut fields, "cursor")? };
        if !fields.is_empty() {
            return Err(invalid("unknown acknowledgement request field"));
        }
        Ok(request)
    }
}

/// The stored maximum cursor returned by an acknowledgement endpoint.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncAckResponse {
    pub cursor: u64,
}

impl SyncAckResponse {
    /// Validate the stored maximum against the original acknowledgement request.
    ///
    /// A greater cursor is valid after another acknowledgement has advanced the device.
    /// This does not establish the vault sequence or durable storage.
    ///
    /// # Errors
    ///
    /// Returns an error when the response cursor is below the requested cursor.
    pub fn validate_for_request(self, request: &SyncAckRequest) -> Result<(), SyncCodecError> {
        if self.cursor < request.cursor {
            return Err(invalid("acknowledgement cursor is below request"));
        }
        Ok(())
    }

    /// Encode the acknowledgement response as `{cursor}`.
    ///
    /// # Errors
    ///
    /// Returns an error if deterministic CBOR encoding fails.
    pub fn to_cbor(self) -> Result<Vec<u8>, SyncCodecError> {
        encode_map(vec![("cursor", Value::UInt(self.cursor))])
    }

    /// Decode an acknowledgement response, ignoring additive response fields.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed CBOR, a missing cursor, or a wrong cursor type.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        let mut fields = decode_map(input)?;
        Ok(Self { cursor: take_uint(&mut fields, "cursor")? })
    }
}

/// Alias for callers that use the short endpoint name.
pub type SyncAck = SyncAckRequest;

/// A full-reconciliation page returned by `GET /sync/v1/vaults/{vault}/snapshot`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncSnapshotResponse {
    pub objects: Vec<SyncChange>,
    pub next_cursor: u64,
    pub more: bool,
}

impl SyncSnapshotResponse {
    /// Validate object ordering, uniqueness, and cursor invariants.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid entries, ordering, duplicates, or cursor rules.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        self.validate_with_limits(SyncReadLimits::default())
    }

    /// Validate snapshot structure and selected payload and complete-body budgets.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, page structure, or exceeded budgets.
    pub fn validate_with_limits(&self, limits: SyncReadLimits) -> Result<(), SyncCodecError> {
        limits.validate()?;
        validate_page(&self.objects, self.next_cursor, self.more, "snapshot objects")?;
        read_page_body_bytes(&self.objects, self.next_cursor, limits)
    }

    /// Validate a snapshot page against its canonical query parameters.
    ///
    /// # Errors
    ///
    /// Returns an error when the query or page violates the pagination contract.
    pub fn validate_for_query(&self, query: &SyncChangesQuery) -> Result<(), SyncCodecError> {
        self.validate_for_query_with_limits(query, SyncReadLimits::default())
    }

    /// Validate snapshot query correlation with selected read budgets.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, page structure, or query correlation.
    pub fn validate_for_query_with_limits(
        &self,
        query: &SyncChangesQuery,
        limits: SyncReadLimits,
    ) -> Result<(), SyncCodecError> {
        query.validate()?;
        self.validate_with_limits(limits)?;
        if self.objects.len() > usize::from(query.limit) {
            return Err(invalid("snapshot exceeds requested limit"));
        }
        if self.next_cursor < query.after
            || self.objects.first().is_some_and(|object| object.seq <= query.after)
        {
            return Err(invalid("snapshot precedes after cursor"));
        }
        Ok(())
    }

    /// Encode the snapshot page as `{objects, next_cursor, more}`.
    ///
    /// # Errors
    ///
    /// Returns an error when validation fails or deterministic CBOR encoding fails.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.to_cbor_with_limits(SyncReadLimits::default())
    }

    /// Check exact encoded size before copying payloads into deterministic CBOR values.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, page structure, or exceeded budgets.
    pub fn to_cbor_with_limits(&self, limits: SyncReadLimits) -> Result<Vec<u8>, SyncCodecError> {
        self.validate_with_limits(limits)?;
        encode_map(vec![
            (
                "objects",
                Value::Array(self.objects.iter().cloned().map(SyncChange::into_value).collect()),
            ),
            ("next_cursor", Value::UInt(self.next_cursor)),
            ("more", Value::Bool(self.more)),
        ])
    }

    /// Decode a snapshot page, ignoring additive response fields.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed CBOR, missing fields, invalid entries, or cursor rules.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        Self::from_cbor_with_limits(input, SyncReadLimits::default())
    }

    /// Check the complete input budget before decoding CBOR, including ignored extensions.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, oversized input, malformed CBOR, or invalid fields.
    pub fn from_cbor_with_limits(
        input: &[u8],
        limits: SyncReadLimits,
    ) -> Result<Self, SyncCodecError> {
        limits.validate()?;
        if input.len() > limits.max_body_bytes {
            return Err(invalid("read response exceeds the encoded-body limit"));
        }
        let mut fields = decode_map(input)?;
        let objects = match fields.remove("objects") {
            Some(Value::Array(values)) => {
                values.into_iter().map(SyncChange::from_value).collect::<Result<Vec<_>, _>>()?
            }
            _ => return Err(invalid("objects must be an array")),
        };
        let response = Self {
            objects,
            next_cursor: take_uint(&mut fields, "next_cursor")?,
            more: take_bool(&mut fields, "more")?,
        };
        response.validate_with_limits(limits)?;
        Ok(response)
    }
}

/// A bounded current-and-history response for one object.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncVersionsResponse {
    pub versions: Vec<SyncChange>,
}

impl SyncVersionsResponse {
    /// Validate the bounded ascending version list.
    ///
    /// # Errors
    ///
    /// Returns an error for an empty, oversized, mixed-object, or non-ascending history.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        self.validate_with_limits(SyncReadLimits::default())
    }

    /// Validate history structure and selected payload and complete-body budgets.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, history structure, or exceeded budgets.
    pub fn validate_with_limits(&self, limits: SyncReadLimits) -> Result<(), SyncCodecError> {
        limits.validate()?;
        if self.versions.is_empty() {
            return Err(invalid("versions must not be empty"));
        }
        if self.versions.len() > MAX_SYNC_RETAINED_VERSIONS + 1 {
            return Err(invalid("versions exceeds current plus 20 retained entries"));
        }
        let object_id = self.versions[0].object_id;
        let mut previous_seq = 0;
        for version in &self.versions {
            version.validate()?;
            if version.object_id != object_id {
                return Err(invalid("versions must contain one object id"));
            }
            if version.seq <= previous_seq {
                return Err(invalid("versions must have strictly increasing sequences"));
            }
            previous_seq = version.seq;
        }
        read_versions_body_bytes(&self.versions, limits)
    }

    /// Validate that every history entry belongs to the path object.
    ///
    /// # Errors
    ///
    /// Returns an error when the path id is invalid or an entry has a different object id.
    pub fn validate_for_object(&self, object_id: Uuid) -> Result<(), SyncCodecError> {
        self.validate_for_object_with_limits(object_id, SyncReadLimits::default())
    }

    /// Validate history path correlation with selected read budgets.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, history structure, or object mismatch.
    pub fn validate_for_object_with_limits(
        &self,
        object_id: Uuid,
        limits: SyncReadLimits,
    ) -> Result<(), SyncCodecError> {
        valid_uuid(object_id, "version object id")?;
        self.validate_with_limits(limits)?;
        if self.versions.iter().any(|version| version.object_id != object_id) {
            return Err(invalid("version object id does not match path"));
        }
        Ok(())
    }

    /// Encode the history as `{versions}`.
    ///
    /// # Errors
    ///
    /// Returns an error when validation fails or deterministic CBOR encoding fails.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.to_cbor_with_limits(SyncReadLimits::default())
    }

    /// Check exact encoded size before copying payloads into deterministic CBOR values.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, history structure, or exceeded budgets.
    pub fn to_cbor_with_limits(&self, limits: SyncReadLimits) -> Result<Vec<u8>, SyncCodecError> {
        self.validate_with_limits(limits)?;
        encode_map(vec![(
            "versions",
            Value::Array(self.versions.iter().cloned().map(SyncChange::into_value).collect()),
        )])
    }

    /// Decode a history response, ignoring additive response fields.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed CBOR, missing fields, invalid entries, or history limits.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        Self::from_cbor_with_limits(input, SyncReadLimits::default())
    }

    /// Check the complete input budget before decoding CBOR, including ignored extensions.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, oversized input, malformed CBOR, or invalid fields.
    pub fn from_cbor_with_limits(
        input: &[u8],
        limits: SyncReadLimits,
    ) -> Result<Self, SyncCodecError> {
        limits.validate()?;
        if input.len() > limits.max_body_bytes {
            return Err(invalid("read response exceeds the encoded-body limit"));
        }
        let mut fields = decode_map(input)?;
        let versions = match fields.remove("versions") {
            Some(Value::Array(values)) => {
                values.into_iter().map(SyncChange::from_value).collect::<Result<Vec<_>, _>>()?
            }
            _ => return Err(invalid("versions must be an array")),
        };
        let response = Self { versions };
        response.validate_with_limits(limits)?;
        Ok(response)
    }

    /// Decode and validate a history response against its path object id.
    ///
    /// # Errors
    ///
    /// Returns an error when decoding fails or an entry does not match the path id.
    pub fn from_cbor_for_object(input: &[u8], object_id: Uuid) -> Result<Self, SyncCodecError> {
        Self::from_cbor_for_object_with_limits(input, object_id, SyncReadLimits::default())
    }

    /// Decode and validate history against its path object and selected budgets.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, malformed/oversized input, or object mismatch.
    pub fn from_cbor_for_object_with_limits(
        input: &[u8],
        object_id: Uuid,
        limits: SyncReadLimits,
    ) -> Result<Self, SyncCodecError> {
        let response = Self::from_cbor_with_limits(input, limits)?;
        response.validate_for_object_with_limits(object_id, limits)?;
        Ok(response)
    }
}

/// The account key bundle returned by `GET /sync/v1/keys`.
///
/// Key artifacts are intentionally opaque to K-4. Their cryptographic structure is owned by
/// `scoplen-crypto`; this codec enforces only the transport limits and ordering rules from
/// `07-sync-protocol.md` §8.1.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncAccountKeyBundle {
    /// Positive monotonic bundle revision.
    pub revision: u64,
    /// The authenticated device's ARK wrapping.
    pub wrapped_ark: Vec<u8>,
    /// ARK-encrypted account Ed25519 private key.
    pub account_signing_key: Vec<u8>,
    /// ARK-encrypted account X25519 private key.
    pub account_kem_key: Vec<u8>,
    /// Versioned recovery-wrapped ARK blob.
    pub recovery_blob: Vec<u8>,
    /// Signed device certificates, sorted lexicographically by opaque bytes.
    pub certificates: Vec<Vec<u8>>,
    /// Signed device revocation statements, sorted lexicographically by opaque bytes.
    pub revocations: Vec<Vec<u8>>,
}

impl SyncAccountKeyBundle {
    /// Validate the bundle fields, artifact limits, and certificate ordering.
    ///
    /// # Errors
    ///
    /// Returns an error for a zero revision, empty or oversized artifacts, or unsorted arrays.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        positive(self.revision, "key bundle revision")?;
        validate_key_artifact(&self.wrapped_ark, "wrapped_ark")?;
        validate_key_artifact(&self.account_signing_key, "account_signing_key")?;
        validate_key_artifact(&self.account_kem_key, "account_kem_key")?;
        validate_key_artifact(&self.recovery_blob, "recovery_blob")?;
        validate_sorted_artifacts(&self.certificates, "certificates")?;
        validate_sorted_artifacts(&self.revocations, "revocations")?;
        Ok(())
    }

    /// Encode the bundle as a deterministic CBOR response map.
    ///
    /// # Errors
    ///
    /// Returns an error when validation fails, the encoded body exceeds the K-4 limit, or CBOR
    /// encoding fails.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        let encoded = encode_map(vec![
            ("revision", Value::UInt(self.revision)),
            ("wrapped_ark", Value::Bytes(self.wrapped_ark.clone())),
            ("account_signing_key", Value::Bytes(self.account_signing_key.clone())),
            ("account_kem_key", Value::Bytes(self.account_kem_key.clone())),
            ("recovery_blob", Value::Bytes(self.recovery_blob.clone())),
            (
                "certificates",
                Value::Array(self.certificates.iter().cloned().map(Value::Bytes).collect()),
            ),
            (
                "revocations",
                Value::Array(self.revocations.iter().cloned().map(Value::Bytes).collect()),
            ),
        ])?;
        enforce_key_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode a deterministic CBOR response map.
    ///
    /// Unknown response fields are ignored for forward compatibility. Known fields with the
    /// wrong type, missing fields, invalid artifacts, or invalid ordering are rejected.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, oversized, or invalid CBOR.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_key_body_limit(input)?;
        let mut fields = decode_map(input)?;
        let certificates = take_key_artifacts(&mut fields, "certificates")?;
        let revocations = take_key_artifacts(&mut fields, "revocations")?;
        let bundle = Self {
            revision: take_uint(&mut fields, "revision")?,
            wrapped_ark: take_key_artifact(&mut fields, "wrapped_ark")?,
            account_signing_key: take_key_artifact(&mut fields, "account_signing_key")?,
            account_kem_key: take_key_artifact(&mut fields, "account_kem_key")?,
            recovery_blob: take_key_artifact(&mut fields, "recovery_blob")?,
            certificates,
            revocations,
        };
        bundle.validate()?;
        Ok(bundle)
    }
}

/// One device-specific ARK wrapping in a `PUT /sync/v1/keys` update.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncAccountDeviceWrap {
    /// Enrolled device receiving this wrapping.
    pub device_id: Uuid,
    /// Opaque ARK wrapping for the device.
    pub wrapped_ark: Vec<u8>,
}

impl SyncAccountDeviceWrap {
    fn validate(&self) -> Result<(), SyncCodecError> {
        valid_uuid(self.device_id, "device wrap device id")?;
        validate_key_artifact(&self.wrapped_ark, "device wrap wrapped_ark")
    }

    fn into_value(self) -> Value {
        map(vec![
            ("device_id", Value::Bytes(self.device_id.as_bytes().to_vec())),
            ("wrapped_ark", Value::Bytes(self.wrapped_ark)),
        ])
    }

    fn from_value(value: Value) -> Result<Self, SyncCodecError> {
        let mut fields = expect_map(value)?;
        let wrap = Self {
            device_id: take_uuid(&mut fields, "device_id")?,
            wrapped_ark: take_key_artifact(&mut fields, "wrapped_ark")?,
        };
        if !fields.is_empty() {
            return Err(invalid("unknown device wrap field"));
        }
        wrap.validate()?;
        Ok(wrap)
    }
}

/// A signed account-key rotation published with `PUT /sync/v1/keys`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncAccountKeyBundleUpdate {
    /// Positive monotonic bundle revision.
    pub revision: u64,
    /// One ARK wrapping for every enrolled, unrevoked device.
    pub device_wraps: Vec<SyncAccountDeviceWrap>,
    /// ARK-encrypted account Ed25519 private key.
    pub account_signing_key: Vec<u8>,
    /// ARK-encrypted account X25519 private key.
    pub account_kem_key: Vec<u8>,
    /// Versioned recovery-wrapped ARK blob.
    pub recovery_blob: Vec<u8>,
    /// Fixed-width Ed25519 signature over [`Self::signature_input`].
    pub signature: Vec<u8>,
}

impl SyncAccountKeyBundleUpdate {
    /// Validate fields other than the signature itself.
    fn validate_unsigned(&self) -> Result<(), SyncCodecError> {
        positive(self.revision, "key bundle revision")?;
        if self.device_wraps.is_empty() {
            return Err(invalid("device_wraps must not be empty"));
        }
        if self.device_wraps.len() > MAX_SYNC_KEY_DEVICE_WRAPS {
            return Err(invalid("device_wraps exceeds 1000 entries"));
        }
        for wrap in &self.device_wraps {
            wrap.validate()?;
        }
        for pair in self.device_wraps.windows(2) {
            if pair[0].device_id.as_bytes() >= pair[1].device_id.as_bytes() {
                return Err(invalid("device_wraps must be strictly sorted by device id"));
            }
        }
        validate_key_artifact(&self.account_signing_key, "account_signing_key")?;
        validate_key_artifact(&self.account_kem_key, "account_kem_key")?;
        validate_key_artifact(&self.recovery_blob, "recovery_blob")?;
        Ok(())
    }

    /// Validate every request field, including the fixed-width Ed25519 signature.
    ///
    /// # Errors
    ///
    /// Returns an error for missing, empty, oversized, unsorted, or malformed fields.
    pub fn validate(&self) -> Result<(), SyncCodecError> {
        self.validate_unsigned()?;
        if self.signature.len() != SYNC_KEY_SIGNATURE_BYTES {
            return Err(invalid("signature must be exactly 64 bytes"));
        }
        Ok(())
    }

    /// Validate that this update is the next revision after `current`.
    ///
    /// This helper covers the monotonic part of the endpoint contract; the server separately
    /// handles exact replay by comparing all fields and signature bytes with its stored revision.
    ///
    /// # Errors
    ///
    /// Returns an error when the update is not exactly `current + 1` or the current revision is
    /// already at the unsigned-integer maximum.
    pub fn validate_next_revision(&self, current: u64) -> Result<(), SyncCodecError> {
        self.validate()?;
        let expected = current.checked_add(1).ok_or_else(|| invalid("revision cannot advance"))?;
        if self.revision != expected {
            return Err(invalid("revision must be exactly one greater than current"));
        }
        Ok(())
    }

    /// Encode the request without its signature field for signing and verification.
    ///
    /// The returned bytes are the deterministic CBOR representation of every request field
    /// except `signature`.
    ///
    /// # Errors
    ///
    /// Returns an error when unsigned fields are invalid or CBOR encoding fails.
    pub fn unsigned_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate_unsigned()?;
        let encoded = encode_key_bundle_update(self, false)?;
        enforce_key_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Return the exact bytes covered by the account signing key.
    ///
    /// The format is `ASCII("spl-sync-keys-v1") || unsigned_cbor()` with no length prefix.
    ///
    /// # Errors
    ///
    /// Returns an error when unsigned fields are invalid or CBOR encoding fails.
    pub fn signature_input(&self) -> Result<Vec<u8>, SyncCodecError> {
        let unsigned = self.unsigned_cbor()?;
        let mut input = Vec::with_capacity(SYNC_KEYS_SIGNATURE_DOMAIN.len() + unsigned.len());
        input.extend_from_slice(SYNC_KEYS_SIGNATURE_DOMAIN);
        input.extend_from_slice(&unsigned);
        Ok(input)
    }

    /// Encode the complete signed update as a deterministic CBOR request map.
    ///
    /// # Errors
    ///
    /// Returns an error when validation fails, the encoded body exceeds 4 MiB, or CBOR encoding
    /// fails.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        let encoded = encode_key_bundle_update(self, true)?;
        enforce_key_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode a strict deterministic CBOR update request. Unknown fields are rejected.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, oversized, or invalid CBOR.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_key_body_limit(input)?;
        let mut fields = decode_map(input)?;
        let device_wraps = match fields.remove("device_wraps") {
            Some(Value::Array(values)) => values
                .into_iter()
                .map(SyncAccountDeviceWrap::from_value)
                .collect::<Result<Vec<_>, _>>()?,
            _ => return Err(invalid("device_wraps must be an array")),
        };
        let update = Self {
            revision: take_uint(&mut fields, "revision")?,
            device_wraps,
            account_signing_key: take_key_artifact(&mut fields, "account_signing_key")?,
            account_kem_key: take_key_artifact(&mut fields, "account_kem_key")?,
            recovery_blob: take_key_artifact(&mut fields, "recovery_blob")?,
            signature: take_exact_bytes(&mut fields, "signature", SYNC_KEY_SIGNATURE_BYTES)?,
        };
        if !fields.is_empty() {
            return Err(invalid("unknown account key update field"));
        }
        update.validate()?;
        Ok(update)
    }
}

/// Successful response from `PUT /sync/v1/keys`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncAccountKeyBundlePutResponse {
    /// Revision stored by the server.
    pub revision: u64,
}

impl SyncAccountKeyBundlePutResponse {
    /// Validate the returned revision.
    ///
    /// # Errors
    ///
    /// Returns an error for a zero revision.
    pub fn validate(self) -> Result<(), SyncCodecError> {
        positive(self.revision, "key bundle revision")
    }

    /// Validate the stored revision against the submitted key-bundle update.
    ///
    /// # Errors
    ///
    /// Returns an error when either message is invalid or the revisions differ.
    pub fn validate_for_update(
        self,
        update: &SyncAccountKeyBundleUpdate,
    ) -> Result<(), SyncCodecError> {
        update.validate()?;
        self.validate()?;
        if self.revision != update.revision {
            return Err(invalid("key bundle revision does not match update"));
        }
        Ok(())
    }

    /// Encode the successful response as `{revision}`.
    ///
    /// # Errors
    ///
    /// Returns an error when the revision is invalid or CBOR encoding fails.
    pub fn to_cbor(self) -> Result<Vec<u8>, SyncCodecError> {
        self.validate()?;
        let encoded = encode_map(vec![("revision", Value::UInt(self.revision))])?;
        enforce_key_body_limit(&encoded)?;
        Ok(encoded)
    }

    /// Decode the response, ignoring additive extension fields.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed or invalid CBOR.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        enforce_key_body_limit(input)?;
        let mut fields = decode_map(input)?;
        let response = Self { revision: take_uint(&mut fields, "revision")? };
        response.validate()?;
        Ok(response)
    }
}

/// Endpoint-oriented aliases for consumers that call the resource simply `keys`.
pub type SyncKeysResponse = SyncAccountKeyBundle;
/// Endpoint-oriented alias for a key-bundle update request.
pub type SyncKeysUpdate = SyncAccountKeyBundleUpdate;
/// Endpoint-oriented alias for a successful key-bundle update response.
pub type SyncKeysUpdateResponse = SyncAccountKeyBundlePutResponse;
/// Alias for the nested device wrap type.
pub type SyncKeysDeviceWrap = SyncAccountDeviceWrap;

/// Build the account-key signature input from a signed update.
///
/// This free function mirrors [`SyncAccountKeyBundleUpdate::signature_input`] for consumers that
/// prefer a functional helper at the HTTP adapter boundary.
///
/// # Errors
///
/// Returns an error when the update's unsigned fields are invalid or cannot be encoded.
pub fn sync_keys_signature_input(
    update: &SyncAccountKeyBundleUpdate,
) -> Result<Vec<u8>, SyncCodecError> {
    update.signature_input()
}

fn validate_page(
    entries: &[SyncChange],
    next_cursor: u64,
    more: bool,
    label: &str,
) -> Result<(), SyncCodecError> {
    if entries.len() > 1_000 {
        return Err(invalid(format!("{label} exceeds 1000 entries")));
    }
    let mut ids = BTreeSet::new();
    let mut previous_seq = 0;
    for entry in entries {
        entry.validate()?;
        if entry.seq <= previous_seq {
            return Err(invalid(format!("{label} must have strictly increasing sequence numbers")));
        }
        if !ids.insert(entry.object_id) {
            return Err(invalid(format!("duplicate {label} object id")));
        }
        previous_seq = entry.seq;
    }
    if next_cursor < previous_seq {
        return Err(invalid(format!("{label} cursor precedes a returned entry")));
    }
    if more && (entries.is_empty() || next_cursor != previous_seq) {
        return Err(invalid(format!("non-final {label} cursor must equal its last entry")));
    }
    Ok(())
}

fn validate_recipient_binding(
    account_id: Uuid,
    membership_id: Uuid,
    recipient_key_revision: u64,
) -> Result<(), SyncCodecError> {
    valid_uuid(account_id, "account_id")?;
    valid_uuid(membership_id, "membership_id")?;
    positive(recipient_key_revision, "recipient_key_revision")
}

fn invalid(message: impl Into<String>) -> SyncCodecError {
    SyncCodecError::Invalid(message.into())
}

fn enforce_conflict_body_limit(size: usize) -> Result<(), SyncCodecError> {
    if size > MAX_SYNC_CONFLICT_BODY_BYTES {
        return Err(invalid("conflict problem exceeds 128 MiB"));
    }
    Ok(())
}

fn validate_key_artifact(value: &[u8], key: &str) -> Result<(), SyncCodecError> {
    if value.is_empty() {
        return Err(invalid(format!("{key} must not be empty")));
    }
    if value.len() > MAX_SYNC_KEY_ARTIFACT_BYTES {
        return Err(invalid(format!("{key} exceeds {MAX_SYNC_KEY_ARTIFACT_BYTES} bytes")));
    }
    Ok(())
}

fn validate_sorted_artifacts(values: &[Vec<u8>], key: &str) -> Result<(), SyncCodecError> {
    if values.windows(2).any(|pair| pair[0].as_slice() > pair[1].as_slice()) {
        return Err(invalid(format!("{key} must be sorted lexicographically")));
    }
    for value in values {
        validate_key_artifact(value, key)?;
    }
    Ok(())
}

fn enforce_key_body_limit(input: &[u8]) -> Result<(), SyncCodecError> {
    if input.len() > MAX_SYNC_KEY_BODY_BYTES {
        return Err(invalid(format!("key bundle body exceeds {MAX_SYNC_KEY_BODY_BYTES} bytes")));
    }
    Ok(())
}

fn enforce_vault_create_body_limit(input: &[u8]) -> Result<(), SyncCodecError> {
    if input.len() > MAX_SYNC_VAULT_CREATE_BODY_BYTES {
        return Err(invalid(format!(
            "shared-vault creation body exceeds {MAX_SYNC_VAULT_CREATE_BODY_BYTES} bytes"
        )));
    }
    Ok(())
}

fn enforce_vault_keys_body_limit(input: &[u8]) -> Result<(), SyncCodecError> {
    if input.len() > MAX_SYNC_VAULT_KEYS_BODY_BYTES {
        return Err(invalid(format!(
            "shared-vault key response exceeds {MAX_SYNC_VAULT_KEYS_BODY_BYTES} bytes"
        )));
    }
    Ok(())
}

fn enforce_vault_epoch_body_limit(input: &[u8]) -> Result<(), SyncCodecError> {
    if input.len() > MAX_SYNC_VAULT_EPOCH_BODY_BYTES {
        return Err(invalid(format!(
            "shared-vault epoch body exceeds {MAX_SYNC_VAULT_EPOCH_BODY_BYTES} bytes"
        )));
    }
    Ok(())
}

fn enforce_vault_member_body_limit(input: &[u8]) -> Result<(), SyncCodecError> {
    if input.len() > MAX_SYNC_VAULT_MEMBER_BODY_BYTES {
        return Err(invalid(format!(
            "shared-vault member body exceeds {MAX_SYNC_VAULT_MEMBER_BODY_BYTES} bytes"
        )));
    }
    Ok(())
}

fn take_key_artifact(
    fields: &mut BTreeMap<String, Value>,
    key: &str,
) -> Result<Vec<u8>, SyncCodecError> {
    let value = match fields.remove(key) {
        Some(Value::Bytes(value)) => value,
        Some(_) => return Err(invalid(format!("{key} must be a byte string"))),
        None => return Err(invalid(format!("missing {key}"))),
    };
    validate_key_artifact(&value, key)?;
    Ok(value)
}

fn take_bytes(fields: &mut BTreeMap<String, Value>, key: &str) -> Result<Vec<u8>, SyncCodecError> {
    match fields.remove(key) {
        Some(Value::Bytes(value)) => Ok(value),
        _ => Err(invalid(format!("{key} must be a byte string"))),
    }
}

fn take_exact_bytes(
    fields: &mut BTreeMap<String, Value>,
    key: &str,
    expected: usize,
) -> Result<Vec<u8>, SyncCodecError> {
    let value = match fields.remove(key) {
        Some(Value::Bytes(value)) => value,
        Some(_) => return Err(invalid(format!("{key} must be a byte string"))),
        None => return Err(invalid(format!("missing {key}"))),
    };
    if value.len() != expected {
        return Err(invalid(format!("{key} must be exactly {expected} bytes")));
    }
    Ok(value)
}

fn take_key_artifacts(
    fields: &mut BTreeMap<String, Value>,
    key: &str,
) -> Result<Vec<Vec<u8>>, SyncCodecError> {
    let values = match fields.remove(key) {
        Some(Value::Array(values)) => values,
        Some(_) => return Err(invalid(format!("{key} must be an array"))),
        None => return Err(invalid(format!("missing {key}"))),
    };
    let artifacts = values
        .into_iter()
        .map(|value| match value {
            Value::Bytes(value) => {
                validate_key_artifact(&value, key)?;
                Ok(value)
            }
            _ => Err(invalid(format!("{key} entries must be byte strings"))),
        })
        .collect::<Result<Vec<_>, SyncCodecError>>()?;
    validate_sorted_artifacts(&artifacts, key)?;
    Ok(artifacts)
}

fn encode_key_bundle_update(
    update: &SyncAccountKeyBundleUpdate,
    include_signature: bool,
) -> Result<Vec<u8>, SyncCodecError> {
    let mut entries = vec![
        ("revision", Value::UInt(update.revision)),
        (
            "device_wraps",
            Value::Array(
                update
                    .device_wraps
                    .iter()
                    .cloned()
                    .map(SyncAccountDeviceWrap::into_value)
                    .collect(),
            ),
        ),
        ("account_signing_key", Value::Bytes(update.account_signing_key.clone())),
        ("account_kem_key", Value::Bytes(update.account_kem_key.clone())),
        ("recovery_blob", Value::Bytes(update.recovery_blob.clone())),
    ];
    if include_signature {
        entries.push(("signature", Value::Bytes(update.signature.clone())));
    }
    encode_map(entries)
}

fn canonical_decimal(value: &str, key: &str) -> Result<u64, SyncCodecError> {
    if value.is_empty()
        || (value.len() > 1 && value.starts_with('0'))
        || !value.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(invalid(format!("{key} must be canonical decimal")));
    }
    value.parse().map_err(|_| invalid(format!("{key} is out of range")))
}

fn nonempty(value: &str, key: &str) -> Result<(), SyncCodecError> {
    if value.trim().is_empty() { Err(invalid(format!("{key} must not be empty"))) } else { Ok(()) }
}

fn positive(value: u64, key: &str) -> Result<(), SyncCodecError> {
    if value == 0 { Err(invalid(format!("{key} must be positive"))) } else { Ok(()) }
}

fn valid_uuid(value: Uuid, key: &str) -> Result<(), SyncCodecError> {
    validate_uuid_v7(value).map_err(|_| invalid(format!("{key} must be UUIDv7")))
}

fn map(entries: Vec<(&str, Value)>) -> Value {
    Value::Map(entries.into_iter().map(|(key, value)| (Value::Text(key.into()), value)).collect())
}

fn encode_map(entries: Vec<(&str, Value)>) -> Result<Vec<u8>, SyncCodecError> {
    cbor::encode(&map(entries)).map_err(Into::into)
}

fn decode_map(input: &[u8]) -> Result<BTreeMap<String, Value>, SyncCodecError> {
    expect_map(cbor::decode(input)?)
}

fn expect_map(value: Value) -> Result<BTreeMap<String, Value>, SyncCodecError> {
    let Value::Map(entries) = value else {
        return Err(invalid("value must be a map"));
    };
    let mut fields = BTreeMap::new();
    for (key, value) in entries {
        let Value::Text(key) = key else {
            return Err(invalid("map keys must be text"));
        };
        fields.insert(key, value);
    }
    Ok(fields)
}

fn expect_integer_map(value: Value) -> Result<BTreeMap<u64, Value>, SyncCodecError> {
    expect_integer_map_with(value, "change")
}

fn expect_integer_map_with(
    value: Value,
    label: &str,
) -> Result<BTreeMap<u64, Value>, SyncCodecError> {
    let Value::Map(entries) = value else {
        return Err(invalid(format!("{label} must be a map")));
    };
    let mut fields = BTreeMap::new();
    for (key, value) in entries {
        let Value::UInt(key) = key else {
            return Err(invalid(format!("{label} map keys must be unsigned integers")));
        };
        fields.insert(key, value);
    }
    Ok(fields)
}

fn reject_unknown_integer_fields(
    fields: &BTreeMap<u64, Value>,
    allowed: &[u64],
    label: &str,
) -> Result<(), SyncCodecError> {
    if fields.keys().any(|key| !allowed.contains(key)) {
        return Err(invalid(format!("unknown {label} field")));
    }
    Ok(())
}

fn take_integer(fields: &mut BTreeMap<u64, Value>, key: u64) -> Result<Value, SyncCodecError> {
    fields.remove(&key).ok_or_else(|| invalid(format!("missing change field {key}")))
}

fn decode_uint(value: &Value, key: &str) -> Result<u64, SyncCodecError> {
    match value {
        Value::UInt(value) => Ok(*value),
        _ => Err(invalid(format!("{key} must be an unsigned integer"))),
    }
}

fn decode_bytes(value: Value, key: &str) -> Result<Vec<u8>, SyncCodecError> {
    match value {
        Value::Bytes(value) => Ok(value),
        _ => Err(invalid(format!("{key} must be a byte string"))),
    }
}

fn decode_bool(value: &Value, key: &str) -> Result<bool, SyncCodecError> {
    match value {
        Value::Bool(value) => Ok(*value),
        _ => Err(invalid(format!("{key} must be a boolean"))),
    }
}

fn decode_uuid(value: Value, key: &str) -> Result<Uuid, SyncCodecError> {
    let Value::Bytes(bytes) = value else {
        return Err(invalid(format!("{key} must be a 16-byte UUID")));
    };
    let bytes: [u8; 16] =
        bytes.try_into().map_err(|_| invalid(format!("{key} must be a 16-byte UUID")))?;
    let id = Uuid::from_bytes(bytes);
    valid_uuid(id, key)?;
    Ok(id)
}

fn take_text(fields: &mut BTreeMap<String, Value>, key: &str) -> Result<String, SyncCodecError> {
    match fields.remove(key) {
        Some(Value::Text(value)) => Ok(value),
        _ => Err(invalid(format!("{key} must be a text string"))),
    }
}

fn take_uint(fields: &mut BTreeMap<String, Value>, key: &str) -> Result<u64, SyncCodecError> {
    match fields.remove(key) {
        Some(Value::UInt(value)) => Ok(value),
        _ => Err(invalid(format!("{key} must be an unsigned integer"))),
    }
}

fn take_bool(fields: &mut BTreeMap<String, Value>, key: &str) -> Result<bool, SyncCodecError> {
    match fields.remove(key) {
        Some(Value::Bool(value)) => Ok(value),
        _ => Err(invalid(format!("{key} must be a boolean"))),
    }
}

fn take_uuid(fields: &mut BTreeMap<String, Value>, key: &str) -> Result<Uuid, SyncCodecError> {
    decode_uuid(fields.remove(key).ok_or_else(|| invalid(format!("missing {key}")))?, key)
}

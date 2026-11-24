// SPDX-License-Identifier: Apache-2.0
//! D-174 contracts for linked sign-in evidence bound to one enrolled Device.

pub mod reference;

use scoplen_crypto::SecretVec;
use serde::Serialize;
use serde_json::{Map, Value};
use uuid::Uuid;

use crate::{
    account_browser::AccountBrowserAccessOperation as Operation,
    auth_connection_draft::{
        DraftRequestError as RequestError,
        test_login::{DraftLoginStatus, serialize_uuid, validated_navigation},
    },
    member_link::{
        LinkAttempt, LinkConnection, LinkMembership, LinkResponseHeaders, check_public, check_time,
    },
    organization::{
        OrganizationCodecError as Error, OrganizationListQuery, encode, object, parse_uuid,
        take_string, take_uuid, valid_uuid,
    },
};

/// Maximum complete start request bytes.
pub const MAX_PROOF_REQUEST_BYTES: usize = 512;
/// Maximum complete Device chooser page bytes.
pub const MAX_PROOF_DEVICE_PAGE_BYTES: usize = 65_536;
/// Maximum complete attempt response bytes.
pub const MAX_PROOF_ATTEMPT_BYTES: usize = 8_192;
const MAX_DEVICE_PAGE_ITEMS: usize = 50;
const MAX_AUTHENTICATION_AGE: i64 = 12 * 60 * 60;

/// Compute the exclusive proof expiry from already-verified integral OIDC claim times.
/// A future, nonpositive or stale authentication time cannot establish a proof.
#[must_use]
pub fn proof_expiry(auth_time: i64, issued_at: i64, now: i64) -> Option<i64> {
    if auth_time <= 0 || auth_time > now.min(issued_at) {
        return None;
    }
    auth_time.checked_add(MAX_AUTHENTICATION_AGE).filter(|expiry| *expiry > now)
}

/// Parsed proof operation targeting the explicit Organization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceProofRequest {
    /// Organization selected by the route.
    pub organization_id: Uuid,
    /// Parsed request syntax. Current authority remains a server check.
    pub action: DeviceProofAction,
}

/// Exact operations for the Device proof ceremony.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceProofAction {
    /// List own active eligible Devices in ID order.
    Devices(OrganizationListQuery),
    /// Start against the selected Device and reviewed active revision.
    Start {
        /// Reviewed connection revision from `If-Match`.
        revision: Uuid,
        /// Exact selected Device from the request body.
        device: Uuid,
    },
    /// Read an attempt from the original family.
    Read(Uuid),
    /// Abandon a known pending or claimed attempt from the original family.
    Abandon(Uuid),
}

impl DeviceProofRequest {
    /// Parse the raw captures, query and unjoined headers after an exact route match.
    ///
    /// # Errors
    /// Rejects a wrong route, invalid metadata, ambiguous input or a body outside its profile.
    pub fn from_http<'a>(
        operation: Operation,
        organization: &str,
        attempt: Option<&str>,
        query: Option<&str>,
        headers: impl IntoIterator<Item = (&'a str, &'a str)>,
        body: &[u8],
    ) -> Result<Self, RequestError> {
        let invalid = RequestError::Invalid;
        let organization_id = parse_uuid(organization, "org").map_err(|_| invalid)?;
        let start = operation == Operation::AuthProofStart;
        let (mut conditional, mut media) = (None, None);
        for (name, value) in headers {
            let slot = if name.eq_ignore_ascii_case("If-Match") {
                &mut conditional
            } else if name.eq_ignore_ascii_case("Content-Type") {
                &mut media
            } else if [
                "If-None-Match",
                "If-Range",
                "If-Modified-Since",
                "If-Unmodified-Since",
                "Idempotency-Key",
            ]
            .iter()
            .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
            {
                return Err(invalid);
            } else {
                continue;
            };
            if !start || slot.replace(value).is_some() {
                return Err(invalid);
            }
        }
        if !start && !body.is_empty() || query.is_some() && operation != Operation::AuthProofDevices
        {
            return Err(invalid);
        }
        let action = match operation {
            Operation::AuthProofDevices if attempt.is_none() => {
                let pairs: Vec<_> =
                    url::form_urlencoded::parse(query.unwrap_or_default().as_bytes()).collect();
                let query = OrganizationListQuery::from_parameters(
                    pairs.iter().map(|(name, value)| (name.as_ref(), value.as_ref())),
                )
                .map_err(|_| invalid)?;
                validate_query(query).map_err(|_| invalid)?;
                DeviceProofAction::Devices(query)
            }
            Operation::AuthProofStart if attempt.is_none() => {
                let tag = conditional.ok_or(RequestError::PreconditionRequired)?;
                let revision = tag
                    .strip_prefix('"')
                    .and_then(|tag| tag.strip_suffix('"'))
                    .and_then(|id| parse_uuid(id, "If-Match").ok())
                    .ok_or(invalid)?;
                if !matches!(media, Some("application/json" | "application/json; charset=utf-8")) {
                    return Err(RequestError::MediaType);
                }
                if body.len() > MAX_PROOF_REQUEST_BYTES {
                    return Err(RequestError::TooLarge);
                }
                let mut fields = object(body, MAX_PROOF_REQUEST_BYTES).map_err(|_| invalid)?;
                let device = take_uuid(&mut fields, "device_id").map_err(|_| invalid)?;
                if !fields.is_empty() {
                    return Err(invalid);
                }
                DeviceProofAction::Start { revision, device }
            }
            Operation::AuthProofRead | Operation::AuthProofAbandon => {
                let attempt =
                    parse_uuid(attempt.ok_or(invalid)?, "attempt").map_err(|_| invalid)?;
                if operation == Operation::AuthProofRead {
                    DeviceProofAction::Read(attempt)
                } else {
                    DeviceProofAction::Abandon(attempt)
                }
            }
            _ => return Err(invalid),
        };
        Ok(Self { organization_id, action })
    }
}

fn validate_query(query: OrganizationListQuery) -> Result<(), Error> {
    query.validate()?;
    if usize::from(query.limit) <= MAX_DEVICE_PAGE_ITEMS {
        Ok(())
    } else {
        Err(Error::InvalidField("limit"))
    }
}

/// Safe current Device metadata for one member's chooser.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProofDevice {
    /// Exact enrolled Device identifier.
    #[serde(serialize_with = "serialize_uuid")]
    pub id: Uuid,
    /// Admitted signed display name, or empty when outside the display profile.
    pub display_name: String,
    /// UTC enrollment time read from current Device state.
    pub enrolled_at: String,
}

/// Bounded ascending Device chooser page.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProofDevicePage {
    /// The selected Organization and its current Membership.
    pub membership: LinkMembership,
    /// Eligible current Devices only.
    pub items: Vec<ProofDevice>,
    /// The last returned ID when more Devices are available.
    pub next_cursor: Option<Uuid>,
}

impl ProofDevicePage {
    fn validate(&self, query: OrganizationListQuery) -> Result<(), Error> {
        validate_query(query)?;
        self.membership.validate()?;
        if self.items.len() > usize::from(query.limit) {
            return Err(Error::InvalidField("items"));
        }
        let mut previous = query.cursor;
        for item in &self.items {
            valid_uuid(item.id, "id")?;
            if previous.is_some_and(|id| item.id <= id) {
                return Err(Error::Context);
            }
            if item.display_name.len() > 128 || item.display_name.chars().any(char::is_control) {
                return Err(Error::InvalidField("display_name"));
            }
            check_time(&item.enrolled_at, "enrolled_at")?;
            previous = Some(item.id);
        }
        if self.next_cursor.is_some() && (self.items.is_empty() || self.next_cursor != previous) {
            return Err(Error::Context);
        }
        Ok(())
    }

    /// Parse this member's bounded Device page and check its requested continuation.
    ///
    /// # Errors
    /// Rejects wrong context, response headers, malformed entries or inconsistent pagination.
    pub fn from_http_json(
        bytes: &[u8],
        expected: LinkMembership,
        query: OrganizationListQuery,
        headers: LinkResponseHeaders<'_>,
    ) -> Result<Self, Error> {
        headers.check(None)?;
        let mut fields = object(bytes, MAX_PROOF_DEVICE_PAGE_BYTES)?;
        check_public(&fields, false)?;
        if fields.contains_key("proof_expires_at") {
            return Err(Error::InvalidField("proof_expires_at"));
        }
        let membership = LinkMembership::take(&mut fields)?;
        if membership != expected {
            return Err(Error::Context);
        }
        let Some(Value::Array(items)) = fields.remove("items") else {
            return Err(Error::InvalidField("items"));
        };
        let items = items
            .into_iter()
            .map(|item| {
                let Value::Object(mut item) = item else {
                    return Err(Error::InvalidField("items"));
                };
                let device = ProofDevice {
                    id: take_uuid(&mut item, "id")?,
                    display_name: take_string(&mut item, "display_name")?,
                    enrolled_at: take_string(&mut item, "enrolled_at")?,
                };
                if item.is_empty() { Ok(device) } else { Err(Error::InvalidField("items")) }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let next_cursor = match fields.remove("next_cursor") {
            Some(Value::Null) => None,
            Some(Value::String(value)) => Some(parse_uuid(&value, "next_cursor")?),
            _ => return Err(Error::InvalidField("next_cursor")),
        };
        let page = Self { membership, items, next_cursor };
        page.validate(query)?;
        Ok(page)
    }

    /// Encode current Device chooser metadata.
    ///
    /// # Errors
    /// Rejects invalid or unordered data and size overflow.
    pub fn to_json(&self, query: OrganizationListQuery) -> Result<Vec<u8>, Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            #[serde(flatten)]
            membership: LinkMembership,
            items: &'a [ProofDevice],
            next_cursor: Option<String>,
        }
        self.validate(query)?;
        encode(
            &Wire {
                membership: self.membership,
                items: &self.items,
                next_cursor: self.next_cursor.map(|id| id.to_string()),
            },
            MAX_PROOF_DEVICE_PAGE_BYTES,
        )
    }
}

/// Outcome bound to the original attempt and selected Device.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DeviceProofAttempt {
    /// Immutable attempt context and currently visible status.
    #[serde(flatten)]
    pub attempt: LinkAttempt,
    /// Exact enrolled Device selected at start.
    #[serde(serialize_with = "serialize_uuid")]
    pub device_id: Uuid,
    /// Membership association used to verify the signed subject.
    #[serde(serialize_with = "serialize_uuid")]
    pub link_id: Uuid,
    /// Original expiry of the committed proof, present only for a verified result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub proof_expires_at: Option<String>,
}

impl DeviceProofAttempt {
    fn take(fields: &mut Map<String, Value>) -> Result<Self, Error> {
        let proof = Self {
            attempt: LinkAttempt::take(fields)?,
            device_id: take_uuid(fields, "device_id")?,
            link_id: take_uuid(fields, "link_id")?,
            proof_expires_at: match fields.remove("proof_expires_at") {
                None => None,
                Some(Value::String(value)) => Some(value),
                _ => return Err(Error::InvalidField("proof_expires_at")),
            },
        };
        proof.validate()?;
        Ok(proof)
    }

    fn validate(&self) -> Result<(), Error> {
        self.attempt.validate()?;
        valid_uuid(self.device_id, "device_id")?;
        valid_uuid(self.link_id, "link_id")?;
        match (self.attempt.status, self.proof_expires_at.as_deref()) {
            (DraftLoginStatus::Verified, Some(expiry)) => check_time(expiry, "proof_expires_at"),
            (DraftLoginStatus::Pending | DraftLoginStatus::Failed, None) => Ok(()),
            _ => Err(Error::InvalidField("proof_expires_at")),
        }
    }

    /// Decode status and bind it to the original start response.
    ///
    /// # Errors
    /// Rejects unexpected context, a private field, navigation, or invalid status metadata.
    pub fn from_http_json(
        bytes: &[u8],
        original: &Self,
        headers: LinkResponseHeaders<'_>,
    ) -> Result<Self, Error> {
        headers.check(None)?;
        let mut fields = object(bytes, MAX_PROOF_ATTEMPT_BYTES)?;
        check_public(&fields, false)?;
        let proof = Self::take(&mut fields)?;
        if proof.attempt.id != original.attempt.id
            || proof.attempt.membership != original.attempt.membership
            || proof.attempt.connection_revision != original.attempt.connection_revision
            || proof.attempt.expires_at != original.attempt.expires_at
            || proof.device_id != original.device_id
            || proof.link_id != original.link_id
        {
            return Err(Error::Context);
        }
        Ok(proof)
    }

    /// Encode the public attempt status without provider navigation.
    ///
    /// # Errors
    /// Rejects inconsistent status, invalid fields or size overflow.
    pub fn to_json(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        encode(self, MAX_PROOF_ATTEMPT_BYTES)
    }
}

/// A pending attempt and redacted, origin-bound provider navigation.
#[derive(Debug, Eq, PartialEq)]
pub struct DeviceProofStarted {
    /// Public attempt facts used to authenticate later status responses.
    pub proof: DeviceProofAttempt,
    /// One-time provider URL restricted to the reviewed issuer origin.
    pub authorization_url: SecretVec,
}

impl DeviceProofStarted {
    /// Decode start output for the expected member, Device, link and connection.
    ///
    /// # Errors
    /// Rejects an invalid or terminal attempt, wrong bindings and untrusted navigation.
    pub fn from_http_json(
        bytes: &[u8],
        expected: LinkMembership,
        device: Uuid,
        link: Uuid,
        connection: &LinkConnection,
        headers: LinkResponseHeaders<'_>,
    ) -> Result<Self, Error> {
        headers.check(None)?;
        let mut fields = object(bytes, MAX_PROOF_ATTEMPT_BYTES)?;
        check_public(&fields, true)?;
        let proof = DeviceProofAttempt::take(&mut fields)?;
        if proof.attempt.membership != expected
            || proof.attempt.connection_revision != connection.id
            || proof.device_id != device
            || proof.link_id != link
        {
            return Err(Error::Context);
        }
        let result = Self {
            proof,
            authorization_url: SecretVec::new(
                take_string(&mut fields, "authorization_url")?.into_bytes(),
            ),
        };
        result.navigation(&connection.target.issuer)?;
        Ok(result)
    }

    /// Encode the pending attempt and restricted navigation in redacting storage.
    ///
    /// # Errors
    /// Rejects a terminal attempt, invalid bindings or size overflow.
    pub fn to_json(&self, issuer: &str) -> Result<SecretVec, Error> {
        #[derive(Serialize)]
        struct Wire<'a> {
            #[serde(flatten)]
            proof: &'a DeviceProofAttempt,
            authorization_url: &'a str,
        }
        self.proof.validate()?;
        let authorization_url = self.navigation(issuer)?;
        encode(&Wire { proof: &self.proof, authorization_url }, MAX_PROOF_ATTEMPT_BYTES)
            .map(SecretVec::new)
    }

    fn navigation(&self, issuer: &str) -> Result<&str, Error> {
        if self.proof.attempt.status != DraftLoginStatus::Pending {
            return Err(Error::InvalidField("status"));
        }
        validated_navigation(&self.authorization_url, issuer)
    }
}

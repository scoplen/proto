// SPDX-License-Identifier: Apache-2.0
//! Bounded server capability discovery for the enrolled-device API.
//!
//! The capability response describes deployment-wide features. It deliberately does not
//! disclose a caller's memberships or permissions. Those remain governed by the existing
//! organization and team endpoints.

use serde::Serialize;
use serde_json::{Map, Value};
use thiserror::Error;

use crate::request_wire;

/// Maximum complete capability response body, including extensions and whitespace.
pub const MAX_CAPABILITIES_BYTES: usize = 1_024;

/// Syntax or binding error in a capability response.
#[derive(Clone, Debug, Eq, Error, PartialEq)]
pub enum CapabilitiesCodecError {
    /// The complete response exceeds the endpoint's bounded body size.
    #[error("capabilities response exceeds 1024 bytes")]
    ResponseTooLarge,
    /// The response is malformed JSON or contains duplicate names.
    #[error("invalid capabilities JSON")]
    InvalidJson,
    /// A required field is missing, mistyped, or violates the capability invariant.
    #[error("invalid capabilities field: {0}")]
    InvalidField(&'static str),
    /// Required cache-prevention headers are missing or mismatched.
    #[error("invalid capabilities HTTP metadata")]
    HttpMetadata,
}

/// Deployment-wide organization and team capability flags.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OrganizationCapabilities {
    /// Whether organization and team functionality is enabled for this deployment.
    pub enabled: bool,
    /// Whether new organizations may be created by eligible accounts.
    pub allow_creation: bool,
}

impl OrganizationCapabilities {
    /// Construct a capability set while enforcing its configuration invariant.
    ///
    /// Existing memberships may remain readable when creation is disabled.
    ///
    /// # Errors
    ///
    /// Rejects `allow_creation = true` when `enabled` is false.
    pub fn new(enabled: bool, allow_creation: bool) -> Result<Self, CapabilitiesCodecError> {
        let capabilities = Self { enabled, allow_creation };
        capabilities.validate()?;
        Ok(capabilities)
    }

    /// Validate the deployment-wide capability invariant.
    ///
    /// # Errors
    ///
    /// Rejects flags that allow creation while organizations are disabled.
    pub fn validate(&self) -> Result<(), CapabilitiesCodecError> {
        if self.allow_creation && !self.enabled {
            return Err(CapabilitiesCodecError::InvalidField("organizations.allow_creation"));
        }
        Ok(())
    }
}

/// The complete response returned by `GET /api/v1/capabilities`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilitiesResponse {
    /// Organization and team capabilities for this deployment.
    pub organizations: OrganizationCapabilities,
}

impl CapabilitiesResponse {
    /// Construct a validated capabilities response.
    ///
    /// # Errors
    ///
    /// Returns the error from [`OrganizationCapabilities::validate`] for inconsistent flags.
    pub fn new(organizations: OrganizationCapabilities) -> Result<Self, CapabilitiesCodecError> {
        organizations.validate()?;
        Ok(Self { organizations })
    }

    /// Decode a bounded JSON response, ignoring unknown extensions after duplicate checks.
    ///
    /// # Errors
    ///
    /// Rejects bodies over [`MAX_CAPABILITIES_BYTES`], malformed JSON, a non-object
    /// root or duplicate names at any depth. The `organizations` object must contain
    /// both boolean flags and satisfy [`OrganizationCapabilities::validate`].
    pub fn from_json(input: &[u8]) -> Result<Self, CapabilitiesCodecError> {
        if input.len() > MAX_CAPABILITIES_BYTES {
            return Err(CapabilitiesCodecError::ResponseTooLarge);
        }
        let mut fields = request_wire::decode_unique_object(input)
            .map_err(|()| CapabilitiesCodecError::InvalidJson)?;
        let Some(Value::Object(mut organizations)) = fields.remove("organizations") else {
            return Err(CapabilitiesCodecError::InvalidField("organizations"));
        };
        let enabled = take_bool(&mut organizations, "enabled")?;
        let allow_creation = take_bool(&mut organizations, "allow_creation")?;
        Self::new(OrganizationCapabilities::new(enabled, allow_creation)?)
    }

    /// Decode a response with the required cache-prevention headers.
    ///
    /// # Errors
    ///
    /// Propagates [`Self::from_json`] errors. A valid body also requires the exact
    /// headers `Cache-Control: no-store` and `Pragma: no-cache`.
    pub fn from_http_json(
        input: &[u8],
        cache_control: Option<&str>,
        pragma: Option<&str>,
    ) -> Result<Self, CapabilitiesCodecError> {
        let response = Self::from_json(input)?;
        if cache_control != Some("no-store") || pragma != Some("no-cache") {
            return Err(CapabilitiesCodecError::HttpMetadata);
        }
        Ok(response)
    }

    /// Encode the canonical response body without insignificant whitespace.
    ///
    /// # Errors
    ///
    /// Rejects inconsistent flags, serialization failures and encoded bodies
    /// larger than [`MAX_CAPABILITIES_BYTES`].
    pub fn to_json(&self) -> Result<Vec<u8>, CapabilitiesCodecError> {
        #[derive(Serialize)]
        struct Organizations {
            enabled: bool,
            allow_creation: bool,
        }
        #[derive(Serialize)]
        struct Wire {
            organizations: Organizations,
        }

        self.organizations.validate()?;
        let body = serde_json::to_vec(&Wire {
            organizations: Organizations {
                enabled: self.organizations.enabled,
                allow_creation: self.organizations.allow_creation,
            },
        })
        .map_err(|_| CapabilitiesCodecError::InvalidJson)?;
        if body.len() > MAX_CAPABILITIES_BYTES {
            return Err(CapabilitiesCodecError::ResponseTooLarge);
        }
        Ok(body)
    }
}

fn take_bool(
    fields: &mut Map<String, Value>,
    name: &'static str,
) -> Result<bool, CapabilitiesCodecError> {
    fields
        .remove(name)
        .and_then(|value| value.as_bool())
        .ok_or(CapabilitiesCodecError::InvalidField(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_is_canonical_and_allows_extensions() {
        let response = CapabilitiesResponse::new(
            OrganizationCapabilities::new(true, false).expect("valid capabilities"),
        )
        .expect("valid response");
        assert_eq!(
            response.to_json().expect("encode"),
            br#"{"organizations":{"enabled":true,"allow_creation":false}}"#
        );
        let decoded = CapabilitiesResponse::from_json(
            br#"{"extra":true,"organizations":{"enabled":true,"allow_creation":false,"future":{}}}"#,
        )
        .expect("decode");
        assert_eq!(decoded, response);
    }

    #[test]
    fn disabled_organizations_cannot_allow_creation() {
        assert_eq!(
            OrganizationCapabilities::new(false, true),
            Err(CapabilitiesCodecError::InvalidField("organizations.allow_creation"))
        );
        assert!(
            CapabilitiesResponse::from_json(
                br#"{"organizations":{"enabled":false,"allow_creation":true}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_duplicates_oversize_and_bad_http_metadata() {
        assert!(matches!(
            CapabilitiesResponse::from_json(
                br#"{"organizations":{"enabled":true,"enabled":false,"allow_creation":false}}"#,
            ),
            Err(CapabilitiesCodecError::InvalidJson)
        ));
        assert_eq!(
            CapabilitiesResponse::from_json(&vec![b' '; MAX_CAPABILITIES_BYTES + 1]),
            Err(CapabilitiesCodecError::ResponseTooLarge)
        );
        let valid = br#"{"organizations":{"enabled":true,"allow_creation":false}}"#;
        assert_eq!(
            CapabilitiesResponse::from_http_json(valid, Some("public"), Some("no-cache")),
            Err(CapabilitiesCodecError::HttpMetadata)
        );
        assert!(
            CapabilitiesResponse::from_http_json(valid, Some("no-store"), Some("no-cache")).is_ok()
        );
    }
}

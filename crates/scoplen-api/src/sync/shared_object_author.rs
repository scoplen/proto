// SPDX-License-Identifier: Apache-2.0
//! Untrusted author evidence for an exact retained Shared object version.

use scoplen_crypto::{
    DeviceCertificate, MAX_SHARED_OBJECT_AUTHOR_CERTIFICATE_BYTES, SharedObjectAuthorityReceipt,
};
use scoplen_model::cbor::Value;
use uuid::Uuid;

use super::{SyncCodecError, decode_map, encode_map, invalid, take_bytes, take_uuid, valid_uuid};

/// Maximum body for a single Shared object author proof.
pub const MAX_SYNC_SHARED_OBJECT_AUTHOR_BYTES: usize = 8_192;

/// Historical author evidence. The reader must independently verify both signing roots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncSharedObjectAuthor {
    /// Native Membership at the accepted write.
    pub writer_membership: Uuid,
    /// Shared vault admission at the accepted write.
    pub writer_admission: Uuid,
    /// Historical Ed25519 writer Account root to check against the local trusted key.
    pub writer_account_signing_key: [u8; 32],
    /// Writer's exact historical Device certificate.
    pub device_certificate: DeviceCertificate,
    /// Deployment signature for the accepted version and its evidence.
    pub authority_receipt: SharedObjectAuthorityReceipt,
}

impl SyncSharedObjectAuthor {
    /// Encode the bounded canonical author proof.
    ///
    /// # Errors
    /// Rejects invalid identifiers and certificate encoding or size.
    pub fn to_cbor(&self) -> Result<Vec<u8>, SyncCodecError> {
        valid_uuid(self.writer_membership, "writer_membership")?;
        valid_uuid(self.writer_admission, "writer_admission")?;
        let certificate =
            self.device_certificate.encode().map_err(|_| invalid("invalid Device certificate"))?;
        if certificate.len() > MAX_SHARED_OBJECT_AUTHOR_CERTIFICATE_BYTES {
            return Err(invalid("Device certificate exceeds the author proof limit"));
        }
        encode_map(vec![
            ("writer_membership", Value::Bytes(self.writer_membership.as_bytes().to_vec())),
            ("writer_admission", Value::Bytes(self.writer_admission.as_bytes().to_vec())),
            ("writer_account_signing_key", Value::Bytes(self.writer_account_signing_key.to_vec())),
            ("device_certificate", Value::Bytes(certificate)),
            ("authority_receipt", Value::Bytes(self.authority_receipt.encode().to_vec())),
        ])
    }

    /// Decode a proof without trusting its writer, deployment, or relation to a version.
    ///
    /// # Errors
    /// Rejects invalid fields, noncanonical encoding and body or certificate limits.
    pub fn from_cbor(input: &[u8]) -> Result<Self, SyncCodecError> {
        if input.len() > MAX_SYNC_SHARED_OBJECT_AUTHOR_BYTES {
            return Err(invalid("Shared object author proof exceeds the body limit"));
        }
        let mut fields = decode_map(input)?;
        let certificate = take_bytes(&mut fields, "device_certificate")?;
        if certificate.len() > MAX_SHARED_OBJECT_AUTHOR_CERTIFICATE_BYTES {
            return Err(invalid("Device certificate exceeds the author proof limit"));
        }
        let proof = Self {
            writer_membership: take_uuid(&mut fields, "writer_membership")?,
            writer_admission: take_uuid(&mut fields, "writer_admission")?,
            writer_account_signing_key: take_bytes(&mut fields, "writer_account_signing_key")?
                .try_into()
                .map_err(|_| invalid("Account signing key must be exactly 32 bytes"))?,
            device_certificate: DeviceCertificate::decode(&certificate)
                .map_err(|_| invalid("invalid Device certificate"))?,
            authority_receipt: SharedObjectAuthorityReceipt::decode(&take_bytes(
                &mut fields,
                "authority_receipt",
            )?)
            .map_err(|_| invalid("invalid Shared object authority receipt"))?,
        };
        if !fields.is_empty() || proof.to_cbor()? != input {
            return Err(invalid("Shared object author proof is not canonical"));
        }
        Ok(proof)
    }
}

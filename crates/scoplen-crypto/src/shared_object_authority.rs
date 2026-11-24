// SPDX-License-Identifier: Apache-2.0
//! Historical deployment and Device evidence for an exact Shared object version.

use ed25519_dalek::Signature;
use scoplen_model::{Object, validate_uuid_v7};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use crate::shared_vault_wrap::verification_key;
use crate::{DeviceCertificate, Ed25519SigningKey, ObjectEnvelope, PrimitiveError, VaultKey};

const VERSION: u8 = 1;
const DOMAIN: &[u8] = b"spl-shared-object-authority-v1";
/// Maximum canonical Device certificate bytes retained with a Shared object version.
pub const MAX_SHARED_OBJECT_AUTHOR_CERTIFICATE_BYTES: usize = 4_096;

/// Exact historical context of an accepted Organization-owned Shared object version.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SharedObjectAuthorityContext {
    /// Organization owning the vault.
    pub organization: Uuid,
    /// Vault holding the object.
    pub vault: Uuid,
    /// Object under this version.
    pub object: Uuid,
    /// Positive sequence assigned to the accepted write.
    pub sequence: u64,
    /// Positive encryption epoch on that write.
    pub epoch: u32,
    /// Whether the accepted version is a tombstone.
    pub tombstone: bool,
    /// Writer Account owning the signing Device.
    pub writer_account: Uuid,
    /// Active native Membership used by the write.
    pub writer_membership: Uuid,
    /// Active vault admission used by the write.
    pub writer_admission: Uuid,
    /// Certified Device that signed the envelope.
    pub writer_device: Uuid,
}

impl SharedObjectAuthorityContext {
    fn signed_message(
        self,
        writer_key: &[u8; 32],
        certificate: &DeviceCertificate,
        envelope: &[u8],
    ) -> Result<(Vec<u8>, ObjectEnvelope), PrimitiveError> {
        if self.sequence == 0 || self.epoch == 0 {
            return Err(PrimitiveError::InvalidEncoding);
        }
        let mut message = Vec::from(DOMAIN);
        message.push(VERSION);
        message.extend_from_slice(&self.sequence.to_be_bytes());
        message.extend_from_slice(&self.epoch.to_be_bytes());
        message.push(u8::from(self.tombstone));
        for id in [
            self.organization,
            self.vault,
            self.object,
            self.writer_account,
            self.writer_membership,
            self.writer_admission,
            self.writer_device,
        ] {
            validate_uuid_v7(id).map_err(|_| PrimitiveError::InvalidEncoding)?;
            message.extend_from_slice(id.as_bytes());
        }
        let decoded = ObjectEnvelope::decode(envelope)?;
        if certificate.account_id != self.writer_account
            || certificate.device_id != self.writer_device
            || decoded.signer_device_id != self.writer_device
            || decoded.key_epoch != self.epoch
        {
            return Err(PrimitiveError::InvalidEncoding);
        }
        let certificate_bytes = certificate.encode()?;
        if certificate_bytes.len() > MAX_SHARED_OBJECT_AUTHOR_CERTIFICATE_BYTES {
            return Err(PrimitiveError::InvalidEncoding);
        }
        verification_key(writer_key)?;
        certificate.verify(writer_key)?;
        message.extend_from_slice(writer_key);
        message.extend_from_slice(&Sha256::digest(certificate_bytes));
        message.extend_from_slice(&Sha256::digest(envelope));
        Ok((message, decoded))
    }
}

/// Deployment audit signature for the exact accepted envelope and certified writer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SharedObjectAuthorityReceipt([u8; 64]);

impl SharedObjectAuthorityReceipt {
    /// Issue proof for a write whose authority and sequence are established in its transaction.
    ///
    /// # Errors
    /// Refuses invalid bindings, certificates or Device signatures.
    pub fn issue(
        expected: SharedObjectAuthorityContext,
        writer_key: &[u8; 32],
        certificate: &DeviceCertificate,
        envelope: &[u8],
        audit_key: &Ed25519SigningKey,
    ) -> Result<Self, PrimitiveError> {
        let (message, decoded) = expected.signed_message(writer_key, certificate, envelope)?;
        decoded.verify_signature(
            expected.vault,
            expected.object,
            &certificate.signing_public_key,
        )?;
        Ok(Self(audit_key.sign(&message)))
    }

    /// Verify the historical receipt and Device signature without opening the ciphertext.
    ///
    /// # Errors
    /// Rejects invalid bindings, certificates or signatures.
    pub fn verify(
        &self,
        expected: SharedObjectAuthorityContext,
        trusted_writer: &[u8; 32],
        certificate: &DeviceCertificate,
        envelope: &[u8],
        trusted_audit: &[u8; 32],
    ) -> Result<(), PrimitiveError> {
        self.verified_envelope(expected, trusted_writer, certificate, envelope, trusted_audit)?
            .verify_signature(expected.vault, expected.object, &certificate.signing_public_key)
    }

    /// Verify historical authority and decrypt the exact version for an eligible reader.
    ///
    /// The caller provides the independently trusted deployment and writer roots and the epoch
    /// key delivered to its authorized admission. This does not establish current read access.
    ///
    /// # Errors
    /// Refuses invalid bindings, substituted evidence, a mismatched key or invalid object state.
    pub fn open(
        &self,
        expected: SharedObjectAuthorityContext,
        trusted_writer: &[u8; 32],
        certificate: &DeviceCertificate,
        envelope: &[u8],
        trusted_audit: &[u8; 32],
        epoch_key: &VaultKey,
    ) -> Result<Object, PrimitiveError> {
        let decoded =
            self.verified_envelope(expected, trusted_writer, certificate, envelope, trusted_audit)?;
        let object = decoded.decrypt(
            expected.vault,
            expected.object,
            epoch_key,
            &certificate.signing_public_key,
        )?;
        if object.is_tombstoned() != expected.tombstone {
            return Err(PrimitiveError::InvalidEncoding);
        }
        Ok(object)
    }

    fn verified_envelope(
        &self,
        expected: SharedObjectAuthorityContext,
        trusted_writer: &[u8; 32],
        certificate: &DeviceCertificate,
        envelope: &[u8],
        trusted_audit: &[u8; 32],
    ) -> Result<ObjectEnvelope, PrimitiveError> {
        let (message, decoded) = expected.signed_message(trusted_writer, certificate, envelope)?;
        verification_key(trusted_audit)?
            .verify_strict(&message, &Signature::from_bytes(&self.0))
            .map_err(|_| PrimitiveError::InvalidSignature)?;
        Ok(decoded)
    }

    /// Encode the version and fixed-size signature.
    #[must_use]
    pub fn encode(&self) -> [u8; 65] {
        let mut bytes = [0; 65];
        bytes[0] = VERSION;
        bytes[1..].copy_from_slice(&self.0);
        bytes
    }

    /// Decode a receipt without granting trust in its contents.
    ///
    /// # Errors
    /// Rejects the wrong length or an unknown version.
    pub fn decode(bytes: &[u8]) -> Result<Self, PrimitiveError> {
        let (version, signature) = bytes.split_first().ok_or(PrimitiveError::InvalidEncoding)?;
        if *version != VERSION {
            return Err(PrimitiveError::InvalidEncoding);
        }
        Ok(Self(signature.try_into().map_err(|_| PrimitiveError::InvalidEncoding)?))
    }
}

// SPDX-License-Identifier: Apache-2.0

use scoplen_api::{
    auth::{DeviceAccessOperation, DeviceAccessScope},
    sync::{MAX_SYNC_SHARED_OBJECT_AUTHOR_BYTES, SyncSharedObjectAuthor},
};
use scoplen_crypto::{
    DeviceCertificate, Ed25519SigningKey, ObjectEnvelope, P256SigningKey,
    SharedObjectAuthorityContext, SharedObjectAuthorityReceipt, VaultKey, XChaChaNonce,
};
use scoplen_model::{
    FieldEntry, FieldPath, Hlc, Object, ObjectType,
    cbor::{self, Value},
};
use scoplen_test_vectors::VectorDocument;
use uuid::Uuid;

fn id(last: u8) -> Uuid {
    let mut bytes = [0; 16];
    bytes[6] = 0x70;
    bytes[8] = 0x80;
    bytes[15] = last;
    Uuid::from_bytes(bytes)
}

fn decode_hex(input: &str) -> Vec<u8> {
    let (pairs, trailing) = input.as_bytes().as_chunks::<2>();
    assert_eq!(trailing, [0_u8; 0]);
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

struct Fixture {
    context: SharedObjectAuthorityContext,
    credential: Object,
    envelope: Vec<u8>,
    proof: SyncSharedObjectAuthor,
    writer: Ed25519SigningKey,
    audit: Ed25519SigningKey,
    epoch_key: VaultKey,
}

fn fixture() -> Fixture {
    let context = SharedObjectAuthorityContext {
        organization: id(1),
        vault: id(2),
        object: id(3),
        sequence: 9,
        epoch: 2,
        tombstone: false,
        writer_account: id(4),
        writer_membership: id(5),
        writer_admission: id(6),
        writer_device: id(7),
    };
    let writer = Ed25519SigningKey::from_bytes(&[17; 32]).unwrap();
    let audit = Ed25519SigningKey::from_bytes(&[34; 32]).unwrap();
    let device = P256SigningKey::from_bytes(&[51; 32]).unwrap();
    let kem = P256SigningKey::from_bytes(&[68; 32]).unwrap();
    let device_certificate = DeviceCertificate::issue(
        &writer,
        context.writer_device,
        context.writer_account,
        device.public_key_sec1(),
        kem.public_key_sec1(),
        "Fixture device".into(),
        "test".into(),
        1,
    )
    .unwrap();
    let mut credential = Object::new(context.object, ObjectType::CREDENTIAL, 1).unwrap();
    for (field, value) in [
        (1, Value::Text("Fixture credential".into())),
        (2, Value::UInt(1)),
        (3, Value::UInt(1)),
        (4, Value::Bytes(vec![7, 8, 9])),
    ] {
        credential
            .insert(
                FieldPath::Field(field),
                FieldEntry::new(value, Hlc::at(1).unwrap(), context.writer_device).unwrap(),
            )
            .unwrap();
    }
    let epoch_key = VaultKey::new([85; 32]);
    let envelope = ObjectEnvelope::encrypt_with_nonce(
        context.vault,
        context.epoch,
        &credential,
        &epoch_key,
        context.writer_device,
        &device,
        XChaChaNonce::new([102; 24]),
    )
    .unwrap()
    .encode()
    .unwrap();
    let authority_receipt = SharedObjectAuthorityReceipt::issue(
        context,
        &writer.public_key(),
        &device_certificate,
        &envelope,
        &audit,
    )
    .unwrap();
    let proof = SyncSharedObjectAuthor {
        writer_membership: context.writer_membership,
        writer_admission: context.writer_admission,
        writer_account_signing_key: writer.public_key(),
        device_certificate,
        authority_receipt,
    };
    Fixture { context, credential, envelope, proof, writer, audit, epoch_key }
}

#[test]
fn shared_object_author_round_trip_opens_a_certified_writers_credential() {
    let source = fixture();
    let wire = source.proof.to_cbor().unwrap();
    let proof = SyncSharedObjectAuthor::from_cbor(&wire).unwrap();
    assert_eq!(proof, source.proof);
    let opened = proof
        .authority_receipt
        .open(
            source.context,
            &source.writer.public_key(),
            &proof.device_certificate,
            &source.envelope,
            &source.audit.public_key(),
            &source.epoch_key,
        )
        .unwrap();
    assert!(opened == source.credential, "the exact Credential must open");
}

#[test]
fn independent_shared_object_author_vector_binds_the_exact_retained_envelope() {
    let document =
        VectorDocument::parse_str(include_str!("../../../vectors/shared-object-author.json"))
            .unwrap();
    let vector = &document.vectors[0];
    let input: Vec<_> = vector.input.split('|').collect();
    let wire = decode_hex(&vector.expected);
    let proof = SyncSharedObjectAuthor::from_cbor(&wire).unwrap();
    let crypto = VectorDocument::parse_str(include_str!("../../../vectors/crypto.json")).unwrap();
    let envelope = crypto.vectors.iter().find(|item| item.id == "crypto-object-envelope").unwrap();
    let envelope_input: Vec<_> = envelope.input.split('|').collect();
    let envelope_bytes = decode_hex(&envelope.expected);
    let context = SharedObjectAuthorityContext {
        organization: Uuid::parse_str(input[0]).unwrap(),
        vault: Uuid::parse_str(input[1]).unwrap(),
        object: Uuid::parse_str(input[2]).unwrap(),
        sequence: input[3].parse().unwrap(),
        epoch: input[4].parse().unwrap(),
        tombstone: false,
        writer_account: proof.device_certificate.account_id,
        writer_membership: proof.writer_membership,
        writer_admission: proof.writer_admission,
        writer_device: proof.device_certificate.device_id,
    };
    let audit = Ed25519SigningKey::from_bytes(&[16; 32]).unwrap();
    let writer = Ed25519SigningKey::from_bytes(&[1; 32]).unwrap();
    assert_eq!(audit.public_key().as_slice(), decode_hex(input[5]));
    assert_eq!(writer.public_key(), proof.writer_account_signing_key);
    assert_eq!(
        SharedObjectAuthorityReceipt::issue(
            context,
            &writer.public_key(),
            &proof.device_certificate,
            &envelope_bytes,
            &audit
        )
        .unwrap(),
        proof.authority_receipt
    );
    proof
        .authority_receipt
        .verify(
            context,
            &writer.public_key(),
            &proof.device_certificate,
            &envelope_bytes,
            &audit.public_key(),
        )
        .unwrap();
    let opened = proof
        .authority_receipt
        .open(
            context,
            &writer.public_key(),
            &proof.device_certificate,
            &envelope_bytes,
            &audit.public_key(),
            &VaultKey::from_slice(&decode_hex(envelope_input[3])).unwrap(),
        )
        .unwrap();
    assert_eq!(opened.encode().unwrap(), decode_hex(envelope_input[2]));
    assert_eq!(proof.to_cbor().unwrap(), wire);
}

#[test]
fn shared_object_receipt_rejects_substituted_version_writers_and_envelopes() {
    let source = fixture();
    let proof = &source.proof;
    let context = source.context;
    let writer_key = source.writer.public_key();
    let audit_key = source.audit.public_key();
    for changed in [
        SharedObjectAuthorityContext { organization: id(25), ..context },
        SharedObjectAuthorityContext { vault: id(25), ..context },
        SharedObjectAuthorityContext { object: id(25), ..context },
        SharedObjectAuthorityContext { sequence: 10, ..context },
        SharedObjectAuthorityContext { epoch: 3, ..context },
        SharedObjectAuthorityContext { tombstone: true, ..context },
        SharedObjectAuthorityContext { writer_account: id(25), ..context },
        SharedObjectAuthorityContext { writer_membership: id(25), ..context },
        SharedObjectAuthorityContext { writer_admission: id(25), ..context },
        SharedObjectAuthorityContext { writer_device: id(25), ..context },
    ] {
        assert!(
            proof
                .authority_receipt
                .verify(
                    changed,
                    &writer_key,
                    &proof.device_certificate,
                    &source.envelope,
                    &audit_key
                )
                .is_err()
        );
        assert!(
            proof
                .authority_receipt
                .open(
                    changed,
                    &writer_key,
                    &proof.device_certificate,
                    &source.envelope,
                    &audit_key,
                    &source.epoch_key
                )
                .is_err()
        );
    }
    for (writer, audit) in [(audit_key, audit_key), (writer_key, writer_key), ([0; 32], audit_key)]
    {
        assert!(
            proof
                .authority_receipt
                .open(
                    context,
                    &writer,
                    &proof.device_certificate,
                    &source.envelope,
                    &audit,
                    &source.epoch_key
                )
                .is_err()
        );
    }
    let mut certificate = proof.device_certificate.clone();
    certificate.display_name.push('!');
    assert!(
        proof
            .authority_receipt
            .open(
                context,
                &writer_key,
                &certificate,
                &source.envelope,
                &audit_key,
                &source.epoch_key
            )
            .is_err()
    );
    let mut replaced = source.envelope.clone();
    replaced[30] ^= 1;
    assert!(
        proof
            .authority_receipt
            .open(
                context,
                &writer_key,
                &proof.device_certificate,
                &replaced,
                &audit_key,
                &source.epoch_key
            )
            .is_err()
    );
    assert!(
        SharedObjectAuthorityReceipt::issue(
            context,
            &writer_key,
            &proof.device_certificate,
            &replaced,
            &source.audit
        )
        .is_err()
    );
}

#[test]
fn shared_object_author_rejects_malformed_wire_and_requires_the_sync_read_scope() {
    let proof = fixture().proof;
    let encoded = proof.to_cbor().unwrap();
    let Value::Map(fields) = cbor::decode(&encoded).unwrap() else { unreachable!() };
    let mut extension = fields.clone();
    extension.push((Value::Text("extra".into()), Value::UInt(1)));
    assert!(
        SyncSharedObjectAuthor::from_cbor(&cbor::encode(&Value::Map(extension)).unwrap()).is_err()
    );
    assert!(
        SyncSharedObjectAuthor::from_cbor(&vec![0; MAX_SYNC_SHARED_OBJECT_AUTHOR_BYTES + 1])
            .is_err()
    );
    for (name, bytes) in [("authority_receipt", vec![2; 65]), ("device_certificate", vec![1; 4097])]
    {
        let mut invalid = fields.clone();
        invalid.iter_mut().find(|(key, _)| *key == Value::Text(name.into())).unwrap().1 =
            Value::Bytes(bytes);
        assert!(
            SyncSharedObjectAuthor::from_cbor(&cbor::encode(&Value::Map(invalid)).unwrap())
                .is_err()
        );
    }
    let path = format!("/sync/v1/vaults/{}/objects/{}/versions/9/author", id(2), id(3));
    let operation = DeviceAccessOperation::SharedObjectAuthorRead;
    assert_eq!(
        DeviceAccessOperation::from_route("GET", operation.route_template()),
        Some(operation)
    );
    assert_eq!(DeviceAccessOperation::from_route("GET", &path), None);
    assert_eq!(DeviceAccessOperation::from_route("POST", &path), None);
    assert_eq!(DeviceAccessOperation::from_route("GET", &format!("{path}/other")), None);
    assert_eq!(operation.accepted_scopes(), &[DeviceAccessScope::SyncRead]);
}

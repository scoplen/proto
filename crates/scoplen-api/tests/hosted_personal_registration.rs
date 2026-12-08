// SPDX-License-Identifier: Apache-2.0
use std::path::Path;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use scoplen_api::{
    ErrorCode,
    account_admission::{
        AccountRequestChallengeResponse, AccountRequestIntent, AccountRequestKind,
    },
    hosted_personal_registration::{
        HOSTED_PERSONAL_REGISTRATION_CHALLENGE_ROUTE, HostedPersonalGrant,
        HostedPersonalGrantStart, HostedPersonalReceipt,
        HostedPersonalServiceOperation as Operation, HostedPersonalSetupFile,
        HostedRegistrationChallengeRequest, MAX_HOSTED_PERSONAL_CHALLENGE_RESPONSE_BYTES,
        MAX_HOSTED_PERSONAL_REQUEST_BYTES, MAX_HOSTED_PERSONAL_RESPONSE_BYTES,
        MAX_HOSTED_PERSONAL_SETUP_FILE_BYTES, parse_hosted_personal_credential,
        parse_hosted_personal_digest,
        reference::{
            ReferenceHostedPersonalError as StateError, ReferenceHostedPersonalRead as Read,
            ReferenceHostedPersonalRegistration,
        },
    },
};
use scoplen_crypto::SecretVec;
use scoplen_test_vectors::VectorDocument;
use uuid::Uuid;

const CREATED: i64 = 1_725_836_591_104;
const EXPIRES: i64 = CREATED + 600_000;
const SERVICE: &str = "https://hosting.example";
const FOREIGN_SERVICE: &str = "https://other-hosting.example";
const DEPLOYMENT: &str = "https://personal.example:8443";
const ACCOUNT: &str = "0191d3e0-8000-7000-8000-000000000002";

const START: &[u8] = include_bytes!("../../../fuzz/corpus/api_json/seed-hosted-personal-start-v1");
const PENDING: &[u8] =
    include_bytes!("../../../fuzz/corpus/api_json/seed-hosted-personal-pending-v1");
const RECEIPT: &[u8] =
    include_bytes!("../../../fuzz/corpus/api_json/seed-hosted-personal-receipt-v1");
const SETUP: &[u8] = include_bytes!("../../../fuzz/corpus/api_json/seed-hosted-personal-setup-v1");
const CHALLENGE: &[u8] =
    include_bytes!("../../../fuzz/corpus/api_json/seed-hosted-personal-challenge-v1");
const RESPONSE: &[u8] =
    include_bytes!("../../../fuzz/corpus/api_json/seed-hosted-personal-challenge-response-v1");

fn state() -> ReferenceHostedPersonalRegistration {
    let mut state = ReferenceHostedPersonalRegistration::new(DEPLOYMENT.into()).unwrap();
    state.configure_service(SERVICE, 1, Some([1; 32])).unwrap();
    state.configure_service(FOREIGN_SERVICE, 1, Some([3; 32])).unwrap();
    state
}

#[test]
fn published_vectors_validate_exact_wire_and_context() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors");
    let document =
        VectorDocument::from_path(root.join("hosted-personal-registration.json")).unwrap();
    let context = HostedPersonalGrant::from_json(PENDING).unwrap().context;
    for vector in document.vectors {
        let input = vector.input.as_bytes();
        let encoded = match vector.kind.as_str() {
            "hosted.personal.start" => {
                HostedPersonalGrantStart::from_json(input).and_then(|value| value.to_json()).ok()
            }
            "hosted.personal.pending" => {
                HostedPersonalGrant::from_json(input).and_then(|value| value.to_json()).ok()
            }
            "hosted.personal.receipt" => HostedPersonalReceipt::from_json(input, &context)
                .map(|value| value.to_json().unwrap())
                .ok(),
            "hosted.personal.challenge" => HostedRegistrationChallengeRequest::from_json(input)
                .map(|value| value.to_json().unwrap().as_bytes().to_vec())
                .ok(),
            "hosted.personal.setup" => HostedPersonalSetupFile::from_json(input)
                .map(|value| value.to_json().unwrap().as_bytes().to_vec())
                .ok(),
            "hosted.personal.response" => AccountRequestChallengeResponse::from_json(input)
                .map(|value| value.to_json().unwrap())
                .ok(),
            _ => panic!("unknown hosted Personal vector kind"),
        };
        if vector.expected == "reject" {
            assert!(encoded.is_none(), "{}", vector.id);
        } else {
            assert_eq!(encoded.unwrap(), vector.expected.as_bytes(), "{}", vector.id);
        }
    }
    let native = VectorDocument::from_path(root.join("account-admission.json")).unwrap();
    let existing = native
        .vectors
        .iter()
        .find(|vector| vector.id == "account-admission-challenge-response")
        .unwrap();
    assert_eq!(RESPONSE, existing.expected.as_bytes());
    assert!(ErrorCode::new("hosting.grant_not_found").unwrap().is_known());
}

#[test]
fn exact_body_limits_and_uuid_bound_expiry() {
    fn check_limit(input: &[u8], max: usize, decodes: impl Fn(&[u8]) -> bool) {
        let mut padded = input.to_vec();
        padded.resize(max, b' ');
        assert!(decodes(&padded));
        padded.push(b' ');
        assert!(!decodes(&padded));
    }

    let start = HostedPersonalGrantStart::from_json(START).unwrap();
    assert_eq!(start.expires_at_start(CREATED - 30_000), Ok(EXPIRES));
    assert!(start.expires_at_start(CREATED - 30_001).is_err());
    assert_eq!(start.expires_at_start(EXPIRES - 1), Ok(EXPIRES));
    assert!(start.expires_at_start(EXPIRES).is_err());

    check_limit(START, MAX_HOSTED_PERSONAL_REQUEST_BYTES, |input| {
        HostedPersonalGrantStart::from_json(input).is_ok()
    });
    check_limit(SETUP, MAX_HOSTED_PERSONAL_SETUP_FILE_BYTES, |input| {
        HostedPersonalSetupFile::from_json(input).is_ok()
    });
    check_limit(CHALLENGE, MAX_HOSTED_PERSONAL_REQUEST_BYTES, |input| {
        HostedRegistrationChallengeRequest::from_json(input).is_ok()
    });
    check_limit(RESPONSE, MAX_HOSTED_PERSONAL_CHALLENGE_RESPONSE_BYTES, |input| {
        AccountRequestChallengeResponse::from_http_json(input, Some("no-store"), Some("no-cache"))
            .is_ok()
    });
    check_limit(PENDING, MAX_HOSTED_PERSONAL_RESPONSE_BYTES, |input| {
        HostedPersonalGrant::from_json(input).is_ok()
    });
    let context = HostedPersonalGrant::from_json(PENDING).unwrap().context;
    check_limit(RECEIPT, MAX_HOSTED_PERSONAL_RESPONSE_BYTES, |input| {
        HostedPersonalReceipt::from_json(input, &context).is_ok()
    });
}

#[test]
fn setup_file_binds_grant_expiry_and_keeps_secret_redacted() {
    let mut setup = HostedPersonalSetupFile::from_json(SETUP).unwrap();
    let challenge = HostedRegistrationChallengeRequest::from_json(CHALLENGE).unwrap();
    assert_eq!(setup.deployment_origin, DEPLOYMENT);
    assert_eq!(setup.grant_id, challenge.grant_id);
    assert_eq!(setup.grant_secret, challenge.grant_secret);
    assert_eq!(setup.expires_at(), Ok(EXPIRES));
    let debug = format!("{setup:?}");
    assert!(debug.contains("[REDACTED]"));
    assert!(!debug.contains(&URL_SAFE_NO_PAD.encode(setup.grant_secret.as_bytes())));

    setup.deployment_origin.push('/');
    assert!(setup.to_json().is_err());
    setup.deployment_origin.pop();
    setup.grant_secret = SecretVec::new(vec![0; 31]);
    assert!(setup.to_json().is_err());
}

#[test]
fn canonical_service_credential_and_exact_routes_are_disjoint() {
    let credential = [0x7c_u8; 32];
    let encoded = URL_SAFE_NO_PAD.encode(credential);
    assert_eq!(
        parse_hosted_personal_credential(&format!("spr_{encoded}")).unwrap().as_bytes(),
        credential
    );
    for invalid in [
        format!("spr_{encoded}="),
        format!("sph_{encoded}"),
        format!("spr_{}B", &encoded[..42]),
        format!("spr_{encoded} "),
    ] {
        assert!(parse_hosted_personal_credential(&invalid).is_err());
    }
    let start = HostedPersonalGrantStart::from_json(START).unwrap();
    assert_eq!(
        parse_hosted_personal_digest(&URL_SAFE_NO_PAD.encode(start.grant_digest)),
        Ok(start.grant_digest)
    );
    let collection = "/api/v1/hosting/personal-registration-grants";
    let item = format!("{collection}/{}", start.id);
    assert_eq!(Operation::from_route("POST", collection), Some(Operation::Start));
    assert_eq!(Operation::from_route("GET", &item), Some(Operation::Read));
    assert_eq!(Operation::from_route("DELETE", &item), Some(Operation::Cancel));
    for (method, path) in [
        ("GET", collection.to_owned()),
        ("POST", item.clone()),
        ("GET", item.to_uppercase()),
        ("DELETE", format!("{item}?mode=all")),
        ("GET", format!("{item}/")),
        ("HEAD", item),
    ] {
        assert!(Operation::from_route(method, &path).is_none());
    }
    let route = HOSTED_PERSONAL_REGISTRATION_CHALLENGE_ROUTE;
    assert!(HostedRegistrationChallengeRequest::is_route("POST", route));
    assert!(!HostedRegistrationChallengeRequest::is_route("GET", route));
    assert!(Operation::from_route("POST", route).is_none());
}

#[test]
fn exact_issue_retry_and_allocation_isolation() {
    let mut state = state();
    let start = HostedPersonalGrantStart::from_json(START).unwrap();
    let grant = state.issue(SERVICE, 1, &start, CREATED).unwrap();
    assert_eq!(state.issue(SERVICE, 1, &start, CREATED + 1), Ok(grant.clone()));
    assert_eq!(state.read(SERVICE, 1, start.id, CREATED), Ok(Read::Pending(grant)));
    assert_eq!(state.read(FOREIGN_SERVICE, 1, start.id, CREATED), Err(StateError::NotFound));
    assert_eq!(state.cancel(FOREIGN_SERVICE, 1, start.id, CREATED), Err(StateError::NotFound));
    let changed_tenant =
        HostedPersonalGrantStart { hosting_tenant_id: "tenant_other".into(), ..start.clone() };
    assert_eq!(state.issue(SERVICE, 1, &changed_tenant, CREATED), Err(StateError::Conflict));

    let new_id = Uuid::from_u128(start.id.as_u128() + 4);
    let same_allocation =
        HostedPersonalGrantStart { id: new_id, grant_digest: [1; 32], ..start.clone() };
    assert_eq!(state.issue(SERVICE, 1, &same_allocation, CREATED), Err(StateError::Conflict));
    assert!(state.issue(FOREIGN_SERVICE, 1, &same_allocation, CREATED).is_ok());
    let same_digest = HostedPersonalGrantStart {
        id: Uuid::from_u128(new_id.as_u128() + 1),
        allocation_id: "allocation_other".into(),
        ..start
    };
    assert_eq!(state.issue(FOREIGN_SERVICE, 1, &same_digest, CREATED), Err(StateError::Conflict));
}

#[test]
fn cancellation_is_exact_until_expiry_and_rotation_invalidates_pending_grants() {
    let mut state = state();
    let start = HostedPersonalGrantStart::from_json(START).unwrap();
    let mut challenge = HostedRegistrationChallengeRequest::from_json(CHALLENGE).unwrap();
    state.issue(SERVICE, 1, &start, CREATED).unwrap();
    assert_eq!(state.cancel(SERVICE, 1, start.id, CREATED), Ok(()));
    assert_eq!(state.cancel(SERVICE, 1, start.id, EXPIRES - 1), Ok(()));
    assert_eq!(state.read(SERVICE, 1, start.id, CREATED), Err(StateError::NotFound));
    assert_eq!(state.issue(SERVICE, 1, &start, CREATED), Err(StateError::Conflict));
    assert_eq!(
        state.authorize_challenge(&challenge, CREATED),
        Err(StateError::AuthenticationRequired)
    );

    let new_id = Uuid::from_u128(start.id.as_u128() + 4);
    let replacement = HostedPersonalGrantStart { id: new_id, ..start.clone() };
    state.issue(SERVICE, 1, &replacement, CREATED).unwrap();
    challenge.grant_id = new_id;
    let association = state.authorize_challenge(&challenge, CREATED).unwrap();
    assert_eq!(state.configure_service(SERVICE, 1, Some([2; 32])), Err(StateError::Conflict));
    state.configure_service(SERVICE, 2, None).unwrap();
    assert_eq!(state.read(SERVICE, 2, new_id, CREATED), Err(StateError::AuthenticationRequired));
    state.configure_service(SERVICE, 3, Some([4; 32])).unwrap();
    assert_eq!(state.read(SERVICE, 1, new_id, CREATED), Err(StateError::AuthenticationRequired));
    assert_eq!(state.read(SERVICE, 3, new_id, CREATED), Err(StateError::NotFound));
    assert_eq!(state.cancel(SERVICE, 3, start.id, CREATED), Err(StateError::NotFound));
    assert_eq!(
        state.authorize_challenge(&challenge, CREATED),
        Err(StateError::AuthenticationRequired)
    );
    assert_eq!(
        state.consume(&association, &challenge.native_request(), ACCOUNT.parse().unwrap(), CREATED),
        Err(StateError::AuthenticationRequired)
    );
    assert_eq!(state.cancel(SERVICE, 3, start.id, EXPIRES), Err(StateError::NotFound));
    assert_eq!(state.retire_expired(EXPIRES - 1, 2), 0);
    assert_eq!(state.retire_expired(EXPIRES, 1), 1);
    assert_eq!(state.retire_expired(EXPIRES, 2), 1);
}

#[test]
fn only_linked_native_submit_consumes_and_original_receipt_survives() {
    let mut state = state();
    let start = HostedPersonalGrantStart::from_json(START).unwrap();
    let challenge = HostedRegistrationChallengeRequest::from_json(CHALLENGE).unwrap();
    let account = ACCOUNT.parse().unwrap();
    state.issue(SERVICE, 1, &start, CREATED).unwrap();
    assert_eq!(
        state.authorize_challenge(
            &HostedRegistrationChallengeRequest {
                grant_secret: SecretVec::new(vec![0; 32]),
                ..challenge.clone()
            },
            CREATED,
        ),
        Err(StateError::AuthenticationRequired)
    );
    assert_eq!(
        state.authorize_challenge(&challenge, EXPIRES),
        Err(StateError::AuthenticationRequired)
    );
    let association = state.authorize_challenge(&challenge, CREATED).unwrap();
    let native = challenge.native_request();
    assert_eq!(native.kind, AccountRequestKind::Register);
    assert_eq!(native.intent, AccountRequestIntent::Submit);
    for wrong in [
        scoplen_api::account_admission::AccountRequestChallengeRequest {
            device_id: Uuid::from_u128(native.device_id.as_u128() + 1),
            ..native.clone()
        },
        scoplen_api::account_admission::AccountRequestChallengeRequest {
            operation_id: Uuid::from_u128(native.operation_id.as_u128() + 1),
            ..native.clone()
        },
        scoplen_api::account_admission::AccountRequestChallengeRequest {
            intent: AccountRequestIntent::Confirm,
            ..native.clone()
        },
    ] {
        assert_eq!(
            state.consume(&association, &wrong, account, CREATED),
            Err(StateError::AuthenticationRequired)
        );
    }
    let receipt = state.consume(&association, &native, account, CREATED + 1000).unwrap();
    assert_eq!(receipt.to_json().unwrap(), RECEIPT);
    assert_eq!(
        state.consume(&association, &native, account, CREATED + 1001),
        Err(StateError::AuthenticationRequired)
    );
    assert_eq!(state.cancel(SERVICE, 1, start.id, CREATED + 1001), Err(StateError::Conflict));
    state.configure_service(SERVICE, 2, Some([2; 32])).unwrap();
    assert_eq!(state.retire_expired(EXPIRES, usize::MAX), 0);
    assert_eq!(state.read(FOREIGN_SERVICE, 1, start.id, EXPIRES), Err(StateError::NotFound));
    assert_eq!(state.read(SERVICE, 2, start.id, EXPIRES), Ok(Read::Receipt(receipt)));
    let replacement = HostedPersonalGrantStart {
        id: Uuid::from_u128(start.id.as_u128() + (600_001 << 80)),
        ..start
    };
    assert_eq!(state.issue(SERVICE, 2, &replacement, EXPIRES + 1), Err(StateError::Conflict));
}

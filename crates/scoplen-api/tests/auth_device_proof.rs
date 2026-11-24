// SPDX-License-Identifier: Apache-2.0

use scoplen_api::{
    account_browser::AccountBrowserAccessOperation as Operation,
    auth_connection::ConnectionTarget,
    auth_connection_draft::{
        DraftRequestError,
        callback::{device_proof_cookie_name_from_query, member_link_cookie_name_from_query},
        test_login::DraftLoginStatus,
    },
    auth_device_proof::{
        DeviceProofAction, DeviceProofAttempt, DeviceProofRequest, DeviceProofStarted, ProofDevice,
        ProofDevicePage, proof_expiry,
        reference::{Binding, DeviceProofPeer, Phase, ReferenceError},
    },
    member_link::{LinkAttempt, LinkConnection, LinkMembership, LinkResponseHeaders},
    organization::OrganizationListQuery,
};
use scoplen_crypto::SecretVec;
use uuid::Uuid;

const HEADERS: LinkResponseHeaders<'static> =
    LinkResponseHeaders { etag: None, cache_control: Some("no-store"), pragma: Some("no-cache") };
const EXPIRY: &str = "2026-11-24T19:00:00.000Z";

fn id(n: u8) -> Uuid {
    Uuid::from_u128(0x0191_d3e0_8000_7000_8000_0000_0000_0000 | u128::from(n))
}

fn binding() -> Binding {
    Binding {
        membership: LinkMembership { organization_id: id(1), membership_id: id(2) },
        account: id(3),
        family: id(4),
        device: id(5),
        link: id(6),
        generation: 1,
        revision: id(7),
    }
}

#[test]
fn request_requires_a_reviewed_revision_and_one_exact_device() {
    let current = binding();
    let org = current.membership.organization_id.to_string();
    let tag = format!("\"{}\"", current.revision);
    let device = current.device;
    let body = format!(r#"{{"device_id":"{device}"}}"#);
    let headers = [("If-Match", tag.as_str()), ("Content-Type", "application/json")];
    let parse = |bytes: &str| {
        DeviceProofRequest::from_http(
            Operation::AuthProofStart,
            &org,
            None,
            None,
            headers,
            bytes.as_bytes(),
        )
    };
    assert_eq!(
        parse(&body).unwrap().action,
        DeviceProofAction::Start { revision: current.revision, device }
    );
    for wrong in [
        format!(r#"{{"device_id":"{device}","device_id":"{device}"}}"#),
        format!(r#"{{"device_id":"{device}","subject":"usr_other"}}"#),
        r#"{"device_id":null}"#.to_owned(),
        "{}".to_owned(),
    ] {
        assert_eq!(parse(&wrong), Err(DraftRequestError::Invalid));
    }
    assert_eq!(parse(&format!("{}{body}", " ".repeat(512))), Err(DraftRequestError::TooLarge));
    let missing = DeviceProofRequest::from_http(
        Operation::AuthProofStart,
        &org,
        None,
        None,
        [headers[1]],
        body.as_bytes(),
    );
    assert_eq!(missing, Err(DraftRequestError::PreconditionRequired));
    let duplicate = DeviceProofRequest::from_http(
        Operation::AuthProofStart,
        &org,
        None,
        None,
        [headers[0], headers[1], ("if-match", tag.as_str())],
        body.as_bytes(),
    );
    assert_eq!(duplicate, Err(DraftRequestError::Invalid));
    for query in ["limit=51", "limit=1&limit=2", "scope=anything"] {
        assert!(
            DeviceProofRequest::from_http(
                Operation::AuthProofDevices,
                &org,
                None,
                Some(query),
                [],
                b""
            )
            .is_err()
        );
    }
    assert!(
        DeviceProofRequest::from_http(
            Operation::AuthProofRead,
            &org,
            Some(&id(8).to_string()),
            Some(""),
            [],
            b""
        )
        .is_err()
    );
}

#[test]
fn public_page_and_attempt_bind_device_membership_revision_and_navigation() {
    let current = binding();
    let page = ProofDevicePage {
        membership: current.membership,
        items: vec![ProofDevice {
            id: current.device,
            display_name: "Work laptop".to_owned(),
            enrolled_at: EXPIRY.to_owned(),
        }],
        next_cursor: Some(current.device),
    };
    let query = OrganizationListQuery::default();
    let encoded = page.to_json(query).unwrap();
    assert_eq!(
        ProofDevicePage::from_http_json(&encoded, current.membership, query, HEADERS).unwrap(),
        page
    );
    let cross = LinkMembership { organization_id: id(19), ..current.membership };
    assert!(ProofDevicePage::from_http_json(&encoded, cross, query, HEADERS).is_err());
    let malformed = ProofDevicePage { next_cursor: Some(id(9)), ..page.clone() };
    assert!(malformed.to_json(query).is_err());
    let mut device_page: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    device_page["items"][0]["certificate"] = "unexpected".into();
    assert!(
        ProofDevicePage::from_http_json(
            &serde_json::to_vec(&device_page).unwrap(),
            current.membership,
            query,
            HEADERS
        )
        .is_err()
    );

    let connection = LinkConnection {
        id: current.revision,
        target: ConnectionTarget {
            issuer: "https://issuer.example.test".to_owned(),
            client_id: "client".to_owned(),
            space_id: "spc_selected".to_owned(),
        },
    };
    let pending = DeviceProofAttempt {
        attempt: LinkAttempt {
            id: id(8),
            membership: current.membership,
            connection_revision: current.revision,
            status: DraftLoginStatus::Pending,
            expires_at: EXPIRY.to_owned(),
        },
        device_id: current.device,
        link_id: current.link,
        proof_expires_at: None,
    };
    let started = DeviceProofStarted {
        proof: pending.clone(),
        authorization_url: SecretVec::new(b"https://issuer.example.test/authorize?test=1".to_vec()),
    };
    let wire = started.to_json(&connection.target.issuer).unwrap();
    assert_eq!(
        DeviceProofStarted::from_http_json(
            wire.as_bytes(),
            current.membership,
            current.device,
            current.link,
            &connection,
            HEADERS
        )
        .unwrap(),
        started
    );
    assert!(
        DeviceProofStarted::from_http_json(
            wire.as_bytes(),
            current.membership,
            id(9),
            current.link,
            &connection,
            HEADERS
        )
        .is_err()
    );
    assert!(DeviceProofAttempt::from_http_json(wire.as_bytes(), &pending, HEADERS).is_err());
    let mut verified = pending.clone();
    verified.attempt.status = DraftLoginStatus::Verified;
    assert!(verified.to_json().is_err());
    verified.proof_expires_at = Some(EXPIRY.to_owned());
    let wire = verified.to_json().unwrap();
    assert_eq!(DeviceProofAttempt::from_http_json(&wire, &pending, HEADERS).unwrap(), verified);
    verified.link_id = id(9);
    assert!(
        DeviceProofAttempt::from_http_json(&verified.to_json().unwrap(), &pending, HEADERS)
            .is_err()
    );
}

#[test]
fn single_claim_current_device_and_audit_are_required_for_fresh_evidence() {
    let current = binding();
    let other_device = Binding { device: id(9), ..current };
    let other_family = Binding { family: id(10), ..current };
    let replaced = Binding { revision: id(11), ..current };
    let now = 100_000;
    let attempt = id(8);
    let mut peer = DeviceProofPeer::default();
    assert_eq!(peer.start(current, attempt, now - 300, now, true), Err(ReferenceError::Conflict));
    assert_eq!(
        peer.start(current, attempt, now - 60, now, false),
        Err(ReferenceError::AuditUnavailable)
    );
    peer.start(current, attempt, now - 60, now, true).unwrap();
    let cross = Binding {
        membership: LinkMembership { organization_id: id(18), ..current.membership },
        ..current
    };
    assert_eq!(peer.start(cross, id(19), now - 60, now, true), Err(ReferenceError::Conflict));
    assert_eq!(peer.claim(Some(other_family), attempt, now, true), Err(ReferenceError::NotFound));
    assert_eq!(peer.claim(Some(current), attempt, now, false), Err(ReferenceError::NotFound));
    peer.claim(Some(current), attempt, now, true).unwrap();
    assert_eq!(peer.read(Some(current), attempt, now), Ok(Phase::Pending));
    assert_eq!(peer.claim(Some(current), attempt, now, true), Err(ReferenceError::NotFound));
    let claims = Some((now - 60, now));
    assert_eq!(
        peer.finish(Some(replaced), attempt, now, claims, true),
        Err(ReferenceError::NotFound)
    );
    assert_eq!(
        peer.finish(Some(current), attempt, now, claims, false),
        Err(ReferenceError::AuditUnavailable)
    );
    assert_eq!(peer.current_expiry(current, now), None);
    let expiry = now - 60 + 43_200;
    assert_eq!(peer.finish(Some(current), attempt, now, claims, true), Ok(Phase::Verified(expiry)));
    assert_eq!(peer.current_expiry(other_family, now + 1), Some(expiry));
    for wrong in [other_device, cross, replaced, Binding { generation: 2, ..current }] {
        assert_eq!(peer.current_expiry(wrong, now + 1), None);
    }
    let second = id(20);
    peer.start(other_family, second, now - 10, now + 1, true).unwrap();
    peer.claim(Some(other_family), second, now + 1, true).unwrap();
    assert_eq!(
        peer.finish(Some(other_family), second, now + 1, Some((now - 100, now)), true),
        Ok(Phase::Failed)
    );
    assert_eq!(peer.current_expiry(current, now + 1), Some(expiry));
    assert_eq!(peer.current_expiry(current, expiry), None);
    for wrong in [0, now - 43_200, now + 1] {
        assert_eq!(proof_expiry(wrong, now, now), None);
    }
    assert_eq!(proof_expiry(now, now - 1, now), None);
}

#[test]
fn proof_callback_has_its_own_cookie_namespace() {
    let state = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let query = format!("state={state}&code=one-use");
    let name = device_proof_cookie_name_from_query(&query).unwrap();
    assert_eq!(
        name,
        "__Host-spl-auth-proof-66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925"
    );
    assert_ne!(name, member_link_cookie_name_from_query(&query).unwrap());
    assert!(device_proof_cookie_name_from_query(&format!("{query}&state={state}")).is_err());
}

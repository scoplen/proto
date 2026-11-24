// SPDX-License-Identifier: Apache-2.0
use scoplen_api::{
    account_browser::AccountBrowserAccessOperation as Operation,
    auth_connection::ExpectedRevision,
    auth_connection_draft::DraftRequestError,
    auth_governance::{
        GovernanceRequest, GovernanceSetting, GovernanceStatus, ReviewedGovernanceBinding,
    },
};
use uuid::Uuid;

const ORG: Uuid = Uuid::from_u128(0x0191d3e0_8000_7000_8000_000000000001);
const REVISION: Uuid = Uuid::from_u128(0x0191d3e0_8000_7000_8000_000000000002);
const CONNECTION: Uuid = Uuid::from_u128(0x0191d3e0_8000_7000_8000_000000000003);
const JSON: (&str, &str) = ("Content-Type", "application/json");
const EMPTY: (&str, &str) = ("If-None-Match", "*");
const TAG: &str = "\"0191d3e0-8000-7000-8000-000000000002\"";
const MATCH: (&str, &str) = ("If-Match", TAG);
const REQUEST: &[u8] = br#"{"connection_revision":"0191d3e0-8000-7000-8000-000000000003","api_key":"ply_sk_fixture.example"}"#;

#[test]
fn governance_wire_validates_exact_conditional_requests_and_redacts_keys() {
    let put = |headers: &[(&str, &str)], body: &[u8]| {
        GovernanceRequest::from_http(
            Operation::AuthGovernanceEnable,
            None,
            headers.iter().copied(),
            body,
        )
    };
    for (condition, expected) in
        [(EMPTY, ExpectedRevision::Empty), (MATCH, ExpectedRevision::Current(REVISION))]
    {
        let parsed = put(&[JSON, condition], REQUEST).unwrap();
        assert!(!format!("{parsed:?}").contains("ply_sk_fixture"));
        let GovernanceRequest::Enable { expected: actual, candidate } = parsed else {
            panic!("expected enable request")
        };
        assert_eq!(actual, expected);
        assert_eq!(candidate.connection_revision, CONNECTION);
        assert_eq!(candidate.to_json().unwrap().as_bytes(), REQUEST);
    }
    for headers in [
        vec![JSON, EMPTY, MATCH],
        vec![JSON, EMPTY, ("if-none-match", "*")],
        vec![JSON, EMPTY, ("Cookie", "fixture=example")],
        vec![JSON, MATCH, ("Idempotency-Key", "synthetic")],
        vec![JSON, ("If-Match", "W/\"0191d3e0-8000-7000-8000-000000000002\"")],
        vec![JSON, ("If-Match", "*")],
        vec![JSON, EMPTY, ("If-Modified-Since", "fixture")],
    ] {
        assert_eq!(put(&headers, REQUEST), Err(DraftRequestError::Invalid));
    }
    let text = std::str::from_utf8(REQUEST).unwrap();
    for invalid in [
        text.replace("ply_sk_fixture.example", "invalid token"),
        text.replace('}', ",\"api_key\":\"ply_sk_duplicate.value\"}"),
        text.replace('}', ",\"unknown\":0}"),
        text.replace("7000", "4000"),
    ] {
        assert_eq!(put(&[JSON, EMPTY], invalid.as_bytes()), Err(DraftRequestError::Invalid));
    }
    assert_eq!(put(&[JSON, EMPTY], &[b' '; 2049]), Err(DraftRequestError::TooLarge));
    assert_eq!(put(&[EMPTY], REQUEST), Err(DraftRequestError::MediaType));
    let read = Operation::AuthGovernanceRead;
    let disable = Operation::AuthGovernanceDisable;
    assert_eq!(GovernanceRequest::from_http(read, None, [], b""), Ok(GovernanceRequest::Read));
    assert!(GovernanceRequest::from_http(read, Some(""), [], b"").is_err());
    assert!(GovernanceRequest::from_http(read, None, [MATCH], b"").is_err());
    assert!(GovernanceRequest::from_http(read, None, [], b"{}").is_err());
    assert_eq!(
        GovernanceRequest::from_http(disable, None, [MATCH], b""),
        Ok(GovernanceRequest::Disable(REVISION))
    );
    assert!(GovernanceRequest::from_http(disable, None, [EMPTY], b"").is_err());
}

#[test]
fn governance_setting_is_tenant_and_revision_bound() {
    let binding = ReviewedGovernanceBinding {
        connection_revision: CONNECTION,
        application_id: "app_fixture".into(),
        installation_id: "ins_fixture".into(),
    };
    for status in [
        GovernanceStatus::Enabled(binding.clone()),
        GovernanceStatus::NeedsReview(binding),
        GovernanceStatus::Disabled,
    ] {
        let setting = GovernanceSetting { organization_id: ORG, revision: REVISION, status };
        let body = setting.to_json().unwrap();
        let parse = |body: &[u8], org, tag: Option<&str>| {
            GovernanceSetting::from_http_json(body, org, tag, Some("no-store"), Some("no-cache"))
        };
        assert_eq!(parse(&body, ORG, Some(TAG)), Ok(setting));
        assert!(parse(&body, CONNECTION, Some(TAG)).is_err());
        assert!(parse(&body, ORG, None).is_err());
        assert!(parse(&body, ORG, Some("W/\"0191d3e0-8000-7000-8000-000000000002\"")).is_err());
        assert!(
            GovernanceSetting::from_http_json(
                &body,
                ORG,
                Some(TAG),
                Some("public"),
                Some("no-cache")
            )
            .is_err()
        );
        let text = std::str::from_utf8(&body).unwrap();
        for extra in [",\"api_key\":\"ply_sk_fixture.example\"}", ",\"status\":\"enabled\"}"] {
            assert!(parse(text.replace('}', extra).as_bytes(), ORG, Some(TAG)).is_err());
        }
    }
}

// SPDX-License-Identifier: Apache-2.0
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use scoplen_api::hosted_team_binding::{
    HostedTeamBindingAttempt, HostedTeamBindingContext, HostedTeamBindingReceipt,
    HostedTeamBindingStart, HostedTeamBindingStatus, MAX_HOSTED_TEAM_START_BYTES,
    parse_hosted_team_credential,
    reference::{
        ReferenceHostedTeamBinding, ReferenceHostedTeamOwner, ReferenceHostedTeamRedemption,
    },
};
use scoplen_test_vectors::VectorDocument;
use uuid::Uuid;

fn vectors() -> VectorDocument {
    VectorDocument::from_path(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors/hosted-team-binding.json"),
    )
    .unwrap()
}

#[test]
fn public_wire_vectors() {
    let document = vectors();
    let context = HostedTeamBindingAttempt::from_json(
        document
            .vectors
            .iter()
            .find(|vector| vector.kind == "hosted.team.attempt")
            .unwrap()
            .input
            .as_bytes(),
    )
    .unwrap()
    .context;
    for vector in document.vectors {
        let input = vector.input.as_bytes();
        let parsed = match vector.kind.as_str() {
            "hosted.team.start" => {
                HostedTeamBindingStart::from_json(input).and_then(|value| value.to_json())
            }
            "hosted.team.attempt" => {
                HostedTeamBindingAttempt::from_json(input).and_then(|value| value.to_json())
            }
            "hosted.team.receipt" => HostedTeamBindingReceipt::from_json(input, &context)
                .and_then(|value| value.to_json()),
            _ => panic!("unknown hosted Team vector kind"),
        };
        if vector.expected == "reject" {
            assert!(parsed.is_err(), "{}", vector.id);
        } else {
            assert_eq!(parsed.unwrap(), vector.expected.as_bytes(), "{}", vector.id);
        }
    }
}

#[test]
fn fixed_expiry_and_input_bounds() {
    const CREATED: i64 = 1_725_836_591_104;
    const EXPIRES: i64 = CREATED + 300_000;
    let document = vectors();
    let start_body = &document.vectors[0].input;
    let start = HostedTeamBindingStart::from_json(start_body.as_bytes()).unwrap();
    assert_eq!(start.expires_at_start(CREATED - 30_000), Ok(EXPIRES));
    assert!(start.expires_at_start(CREATED - 30_001).is_err());
    assert_eq!(start.expires_at_start(EXPIRES - 1), Ok(EXPIRES));
    assert!(start.expires_at_start(EXPIRES).is_err());
    let mut padded = " ".repeat(MAX_HOSTED_TEAM_START_BYTES - start_body.len());
    padded.push_str(start_body);
    assert!(HostedTeamBindingStart::from_json(padded.as_bytes()).is_ok());
    padded.push(' ');
    assert!(HostedTeamBindingStart::from_json(padded.as_bytes()).is_err());

    let attempt_body = &document.vectors[1].input;
    for (valid, invalid) in [
        ("https://hosting.example", "https://hosting.example/"),
        ("https://team.example:8443", "http://team.example:8443"),
        ("2024-09-08T23:08:11.104Z", "2024-09-08T23:08:12.104Z"),
        ("approved", "other"),
    ] {
        assert!(
            HostedTeamBindingAttempt::from_json(attempt_body.replace(valid, invalid).as_bytes())
                .is_err()
        );
    }
    let context = HostedTeamBindingAttempt::from_json(attempt_body.as_bytes()).unwrap().context;
    let receipt = &document.vectors[2].input;
    assert!(
        HostedTeamBindingReceipt::from_json(
            receipt.replace("2024-09-08T23:04:00Z", "2024-09-08T23:08:11.104Z").as_bytes(),
            &context,
        )
        .is_err()
    );
}

#[test]
fn hosting_credential_format_is_separate_and_canonical() {
    let bytes = [7_u8; 32];
    let encoded = URL_SAFE_NO_PAD.encode(bytes);
    assert_eq!(parse_hosted_team_credential(&format!("sph_{encoded}")).unwrap().as_bytes(), bytes);
    assert!(parse_hosted_team_credential(&format!("sph_{encoded}=")).is_err());
    assert!(parse_hosted_team_credential(&format!("ab1_{encoded}")).is_err());
    assert!(parse_hosted_team_credential(&format!("sph_{}B", &encoded[..42])).is_err());
}

#[test]
fn original_owner_and_hosting_scope_control_receipt_recovery() {
    const CREATED: i64 = 1_725_836_591_104;
    let fixture = vectors();
    let context =
        HostedTeamBindingAttempt::from_json(fixture.vectors[1].input.as_bytes()).unwrap().context;
    let mut binding = ReferenceHostedTeamBinding::start(context.clone(), 1, CREATED).unwrap();
    let foreign_contexts = [
        HostedTeamBindingContext { allocation_id: "allocation_foreign".into(), ..context.clone() },
        HostedTeamBindingContext {
            hosting_origin: "https://other-hosting.example".into(),
            ..context.clone()
        },
        HostedTeamBindingContext { hosting_tenant_id: "tenant_foreign".into(), ..context.clone() },
        HostedTeamBindingContext {
            deployment_origin: "https://other-team.example:8443".into(),
            ..context.clone()
        },
    ];
    let owner = ReferenceHostedTeamOwner {
        organization_id: Uuid::parse_str("0191d3e0-8000-7000-8000-000000000002").unwrap(),
        membership_id: Uuid::parse_str("0191d3e0-8000-7000-8000-000000000003").unwrap(),
        account_id: Uuid::parse_str("0191d3e0-8000-7000-8000-000000000004").unwrap(),
        family_id: Uuid::parse_str("0191d3e0-8000-7000-8000-000000000005").unwrap(),
        credential_generation: 1,
        dpop_key_thumbprint: [9; 32],
        password_verified_at: CREATED,
    };
    let other_family = ReferenceHostedTeamOwner {
        family_id: Uuid::parse_str("0191d3e0-8000-7000-8000-000000000006").unwrap(),
        ..owner
    };
    assert!(binding.review(None, Some(1), CREATED).is_none());
    assert!(binding.review(Some(owner), Some(2), CREATED).is_none());
    assert!(binding.approve(Some(owner), None, CREATED).is_none());
    assert!(binding.approve(Some(owner), Some(2), CREATED).is_none());
    for foreign in &foreign_contexts {
        assert!(binding.repeat_start(foreign, 1, CREATED).is_none());
        assert!(binding.redeem(foreign, 1, Some(owner), CREATED).is_none());
    }
    assert_eq!(
        binding.redeem(&context, 1, None, CREATED),
        Some(ReferenceHostedTeamRedemption::Pending)
    );
    assert!(
        binding
            .approve(
                Some(ReferenceHostedTeamOwner { password_verified_at: CREATED - 300_001, ..owner }),
                Some(1),
                CREATED
            )
            .is_none()
    );
    assert_eq!(
        binding.approve(Some(owner), Some(1), CREATED).unwrap().status,
        HostedTeamBindingStatus::Approved
    );
    assert!(binding.approve(Some(other_family), Some(1), CREATED + 1).is_none());
    assert!(binding.redeem(&context, 1, None, CREATED + 1).is_none());
    assert!(binding.redeem(&context, 1, Some(other_family), CREATED + 1).is_none());
    assert!(
        binding
            .redeem(
                &context,
                1,
                Some(ReferenceHostedTeamOwner { credential_generation: 2, ..owner }),
                CREATED + 1
            )
            .is_none()
    );
    assert!(binding.redeem(&context, 2, Some(owner), CREATED + 1).is_none());
    let original = binding.redeem(&context, 1, Some(owner), CREATED + 2).unwrap();
    for foreign in &foreign_contexts {
        assert!(binding.redeem(foreign, 1, Some(owner), CREATED + 3).is_none());
    }
    assert_eq!(binding.redeem(&context, 1, Some(owner), CREATED + 3), Some(original));
    assert!(binding.redeem(&context, 1, None, CREATED + 3).is_none());
    assert_eq!(
        binding.repeat_start(&context, 1, CREATED + 4).unwrap().status,
        HostedTeamBindingStatus::Redeemed
    );
    assert!(binding.redeem(&context, 1, Some(owner), CREATED + 300_000).is_none());
    assert!(ReferenceHostedTeamBinding::start(context, 1, CREATED + 300_000).is_none());
}

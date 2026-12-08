// SPDX-License-Identifier: Apache-2.0
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use scoplen_api::ProblemDetails;
use scoplen_api::access_request::{
    AccessRequestCheckRequest, AccessRequestCheckResponse, AccessRequestCreateRequest,
    AccessRequestDecisionRequest, AccessRequestFields, AccessRequestListQuery, AccessRequestPage,
    AccessRequestResource,
};
use scoplen_api::account_admission::{
    AccountBootstrapSnapshot, AccountCommittedConfirmation, AccountDeviceAdmissionPayload,
    AccountDeviceAdmissionRequest, AccountPasswordChangeConfirmation, AccountPasswordChangePayload,
    AccountPasswordChangeRequest, AccountPasswordLoginRequest, AccountPasswordLoginResponse,
    AccountPasswordOptionsRequest, AccountPasswordOptionsResponse, AccountRegistrationPayload,
    AccountRegistrationRequest, AccountRequestChallengeRequest, AccountRequestChallengeResponse,
    MAX_ACCOUNT_ENTRY_PROBLEM_BYTES,
};
use scoplen_api::account_browser::{
    AccountBrowserAccessToken, AccountBrowserLogoutRequest, AccountBrowserLogoutResponse,
    AccountBrowserPasswordLoginRequest, AccountBrowserPasswordLoginResponse,
    AccountBrowserPasswordOptionsRequest, AccountBrowserPasswordOptionsResponse,
    AccountBrowserRefreshRequest, AccountBrowserRefreshResponse, AccountBrowserRefreshToken,
};
use scoplen_api::account_devices::AccountDeviceStatements;
use scoplen_api::account_profile::AccountProfile;
use scoplen_api::audit::{
    AuditEvent, AuditFilter, AuditListQuery, AuditPage, AuditRange, AuditVerification,
};
use scoplen_api::auth::{
    AuthChallengeRequest, AuthChallengeResponse, AuthDeviceRequest, AuthJwks, AuthRefreshRequest,
    AuthTokenResponse, BrowserAuthRefreshRequest, BrowserAuthTokenResponse,
};
use scoplen_api::auth_connection_draft::{DraftCreate, DraftResource};
use scoplen_api::certificate::{CertificateIssuanceRequest, CertificateIssuanceResponse};
use scoplen_api::gateway_ticket::{
    GatewayTicketCodecError, GatewayTicketRequest, GatewayTicketResponse,
};
use scoplen_api::grant::{GrantCreateRequest, GrantPage, GrantReplaceRequest, GrantResource};
use scoplen_api::group_policy::{
    GroupCreateRequest, GroupPage, GroupReplaceRequest, GroupResource, PolicyCreateRequest,
    PolicyPage, PolicyReplaceRequest, PolicyResource, SimpleRuleInput,
};
use scoplen_api::hosted_personal_registration::{
    HostedPersonalGrant, HostedPersonalGrantContext, HostedPersonalGrantStart,
    HostedPersonalReceipt, HostedPersonalSetupFile, HostedRegistrationChallengeRequest,
};
use scoplen_api::hosted_team_binding::{
    HostedTeamBindingAttempt, HostedTeamBindingContext, HostedTeamBindingReceipt,
    HostedTeamBindingStart,
};
use scoplen_api::inventory::{
    InventoryCreateRequest, InventoryFields, InventoryPage, InventoryReplaceRequest,
    InventoryResource, InventoryType,
};
use scoplen_api::inventory_import::{
    InventoryImportRequest, InventoryImportResult, InventoryOpenSshCandidate, parse_inventory_csv,
    parse_inventory_openssh,
};
use scoplen_api::krl::UserCaKrl;
use scoplen_api::operator_auth::{
    OperatorLoginFinishRequest, OperatorLoginOptionsRequest, OperatorLoginOptionsResponse,
    OperatorLogoutRequest, OperatorLogoutResponse, OperatorSetupFinishRequest,
    OperatorSetupFinishResponse, OperatorSetupOptionsRequest, OperatorSetupOptionsResponse,
};
use scoplen_api::organization::{
    OrganizationCreateRequest, OrganizationPage, OrganizationResource, OrganizationUpdateRequest,
    parse_organization_if_match,
};
use scoplen_api::team::{
    TeamAcceptanceReceipt, TeamDissolutionReceipt, TeamDissolveRequest,
    TeamInvitationAcceptRequest, TeamInvitationCreateRequest, TeamInvitationLink,
    TeamInvitationPage, TeamInvitationResource, TeamMemberPage, TeamMemberResource,
    TeamMemberUpdateRequest,
};
use scoplen_api::user_ca::{UserCaCreateRequest, UserCaPage, UserCaResource};

static HOSTED_PERSONAL_CONTEXT: LazyLock<HostedPersonalGrantContext> = LazyLock::new(|| {
    HostedPersonalGrant::from_json(include_bytes!(
        "../corpus/api_json/seed-hosted-personal-pending-v1"
    ))
    .expect("hosted Personal grant seed decodes")
    .context
});

static HOSTED_TEAM_CONTEXT: LazyLock<HostedTeamBindingContext> = LazyLock::new(|| {
    HostedTeamBindingAttempt::from_json(include_bytes!(
        "../corpus/api_json/seed-hosted-team-attempt-v1"
    ))
    .expect("hosted Team attempt seed decodes")
    .context
});

macro_rules! round_trip {
    ($message:ty, $input:expr) => {
        if let Ok(message) = <$message>::from_json($input) {
            let encoded = message.to_json().expect("validated JSON message encodes");
            assert_eq!(<$message>::from_json(&encoded), Ok(message));
            let decoded = <$message>::from_json(&encoded).expect("canonical JSON decodes");
            assert_eq!(decoded.to_json().expect("canonical JSON encodes"), encoded);
        }
    };
}

macro_rules! secret_round_trip {
    ($message:ty, $input:expr) => {
        if let Ok(message) = <$message>::from_json($input) {
            let encoded = message.to_json().expect("validated secret JSON message encodes");
            let decoded = <$message>::from_json(encoded.as_bytes())
                .expect("canonical secret JSON message decodes");
            assert_eq!(decoded, message);
            assert_eq!(decoded.to_json().expect("canonical secret JSON message encodes"), encoded);
        }
    };
}

macro_rules! inventory_round_trip {
    ($message:ty, $kind:expr, $input:expr) => {
        if let Ok(message) = <$message>::from_json($kind, $input) {
            let encoded = message.to_json().expect("validated inventory message encodes");
            assert_eq!(<$message>::from_json($kind, &encoded), Ok(message));
            let decoded = <$message>::from_json($kind, &encoded)
                .expect("canonical inventory message decodes");
            assert_eq!(decoded.to_json().expect("canonical inventory message encodes"), encoded);
        }
    };
}

macro_rules! canonical_round_trip {
    ($message:ty, $input:expr) => {
        if let Ok(message) = <$message>::from_json($input) {
            let encoded = message.to_json().expect("validated JSON message encodes");
            let decoded = <$message>::from_json(&encoded).expect("canonical JSON decodes");
            assert_eq!(decoded.to_json().expect("canonical JSON encodes"), encoded);
        }
    };
}

fuzz_target!(|bytes: &[u8]| {
    let _ = parse_inventory_csv(bytes);
    if let Ok(candidates) = parse_inventory_openssh(bytes) {
        assert!(!candidates.is_empty() && candidates.len() <= 100);
        for candidate in candidates {
            if let InventoryOpenSshCandidate::Ready { fields, .. } = candidate {
                fields.validate().expect("prepared OpenSSH fields satisfy K-1");
            }
        }
    }
    round_trip!(InventoryImportRequest, bytes);
    round_trip!(InventoryImportResult, bytes);
    let ca = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea";
    if let Ok(snapshot) = UserCaKrl::from_bytes(bytes, ca) {
        let encoded = snapshot.to_bytes().expect("validated KRL encodes");
        assert_eq!(encoded, bytes);
        assert_eq!(UserCaKrl::from_bytes(&encoded, ca), Ok(snapshot));
    }
    if let Ok(problem) = ProblemDetails::from_json(bytes, MAX_ACCOUNT_ENTRY_PROBLEM_BYTES) {
        let encoded = serde_json::to_vec(&problem).expect("validated problem encodes");
        assert_eq!(
            ProblemDetails::from_json(&encoded, MAX_ACCOUNT_ENTRY_PROBLEM_BYTES)
                .expect("canonical problem decodes"),
            problem,
        );
    }
    round_trip!(AccountProfile, bytes);
    round_trip!(AccessRequestFields, bytes);
    round_trip!(AccessRequestCheckRequest, bytes);
    round_trip!(AccessRequestCheckResponse, bytes);
    round_trip!(AccessRequestCreateRequest, bytes);
    round_trip!(AccessRequestDecisionRequest, bytes);
    round_trip!(AccessRequestResource, bytes);
    round_trip!(AccessRequestPage, bytes);
    round_trip!(UserCaCreateRequest, bytes);
    round_trip!(UserCaResource, bytes);
    round_trip!(UserCaPage, bytes);
    round_trip!(OrganizationCreateRequest, bytes);
    round_trip!(HostedPersonalGrantStart, bytes);
    round_trip!(HostedPersonalGrant, bytes);
    if let Ok(receipt) = HostedPersonalReceipt::from_json(bytes, &HOSTED_PERSONAL_CONTEXT) {
        let encoded = receipt.to_json().expect("validated hosted Personal receipt encodes");
        assert_eq!(
            HostedPersonalReceipt::from_json(&encoded, &HOSTED_PERSONAL_CONTEXT),
            Ok(receipt)
        );
    }
    secret_round_trip!(HostedRegistrationChallengeRequest, bytes);
    secret_round_trip!(HostedPersonalSetupFile, bytes);
    round_trip!(HostedTeamBindingStart, bytes);
    round_trip!(HostedTeamBindingAttempt, bytes);
    if let Ok(receipt) = HostedTeamBindingReceipt::from_json(bytes, &HOSTED_TEAM_CONTEXT) {
        let encoded = receipt.to_json().expect("validated hosted Team receipt encodes");
        assert_eq!(
            HostedTeamBindingReceipt::from_json(&encoded, &HOSTED_TEAM_CONTEXT),
            Ok(receipt)
        );
    }
    round_trip!(DraftCreate, bytes);
    let draft_org = "0191d3e0-8000-7000-8000-000000000001".parse().unwrap();
    let draft_tag = Some("\"0191d3e0-8000-7000-8000-000000000002\"");
    let read_draft = |body: &[u8]| {
        DraftResource::from_http_json(
            body,
            draft_org,
            draft_tag,
            Some("no-store"),
            Some("no-cache"),
        )
    };
    if let Ok(draft) = read_draft(bytes) {
        assert_eq!(read_draft(&draft.to_json().unwrap()), Ok(draft));
    }
    round_trip!(OrganizationUpdateRequest, bytes);
    round_trip!(OrganizationResource, bytes);
    round_trip!(OrganizationPage, bytes);
    canonical_round_trip!(GroupCreateRequest, bytes);
    canonical_round_trip!(GroupReplaceRequest, bytes);
    canonical_round_trip!(GroupResource, bytes);
    canonical_round_trip!(GroupPage, bytes);
    canonical_round_trip!(PolicyCreateRequest, bytes);
    canonical_round_trip!(PolicyReplaceRequest, bytes);
    canonical_round_trip!(PolicyResource, bytes);
    canonical_round_trip!(PolicyPage, bytes);
    canonical_round_trip!(SimpleRuleInput, bytes);
    round_trip!(GrantCreateRequest, bytes);
    round_trip!(GrantReplaceRequest, bytes);
    round_trip!(GrantResource, bytes);
    round_trip!(GrantPage, bytes);
    if let Ok(input) = SimpleRuleInput::from_json(bytes) {
        let source = input.generate().expect("validated simple rule generates");
        let canonical = SimpleRuleInput::from_json(&input.to_json().expect("rule encodes"))
            .expect("canonical rule decodes");
        assert_eq!(canonical.generate().expect("canonical rule generates"), source);
    }
    round_trip!(TeamInvitationResource, bytes);
    round_trip!(TeamMemberResource, bytes);
    round_trip!(TeamMemberUpdateRequest, bytes);
    round_trip!(TeamAcceptanceReceipt, bytes);
    round_trip!(TeamDissolveRequest, bytes);
    round_trip!(TeamDissolutionReceipt, bytes);
    round_trip!(TeamInvitationPage, bytes);
    round_trip!(TeamMemberPage, bytes);
    for kind in InventoryType::ALL {
        inventory_round_trip!(InventoryFields, kind, bytes);
        inventory_round_trip!(InventoryCreateRequest, kind, bytes);
        inventory_round_trip!(InventoryReplaceRequest, kind, bytes);
        inventory_round_trip!(InventoryResource, kind, bytes);
        inventory_round_trip!(InventoryPage, kind, bytes);
    }
    if let Ok(value) = TeamInvitationCreateRequest::from_json(bytes) {
        let encoded = value.to_json().expect("validated secret request encodes");
        assert_eq!(TeamInvitationCreateRequest::from_json(encoded.as_bytes()), Ok(value));
    }
    if let Ok(value) = TeamInvitationAcceptRequest::from_json(bytes) {
        let encoded = value.to_json().expect("validated secret request encodes");
        assert_eq!(TeamInvitationAcceptRequest::from_json(encoded.as_bytes()), Ok(value));
    }
    round_trip!(AccountDeviceStatements, bytes);
    round_trip!(AuditEvent, bytes);
    round_trip!(AuditPage, bytes);
    round_trip!(AuditVerification, bytes);
    if let Ok(parameters) = serde_json::from_slice::<Vec<(String, String)>>(bytes) {
        let _ = AccessRequestListQuery::from_parameters(
            parameters.iter().map(|(name, value)| (name.as_str(), value.as_str())),
        );
        let _ = AuditListQuery::from_parameters(
            parameters.iter().map(|(name, value)| (name.as_str(), value.as_str())),
        );
        let _ = AuditRange::from_parameters(
            parameters.iter().map(|(name, value)| (name.as_str(), value.as_str())),
        );
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let _ = AuditFilter::parse(text);
    }
    round_trip!(AccountRequestChallengeRequest, bytes);
    round_trip!(AccountRequestChallengeResponse, bytes);
    round_trip!(AccountPasswordOptionsRequest, bytes);
    round_trip!(AccountPasswordOptionsResponse, bytes);
    round_trip!(AccountPasswordLoginResponse, bytes);
    round_trip!(AccountBrowserPasswordOptionsRequest, bytes);
    round_trip!(AccountBrowserPasswordOptionsResponse, bytes);
    round_trip!(AccountBrowserPasswordLoginResponse, bytes);
    round_trip!(AccountBrowserRefreshResponse, bytes);
    if let Ok(value) = AccountBrowserPasswordLoginRequest::from_json(bytes) {
        let encoded = value.to_json().expect("validated browser login encodes");
        assert_eq!(AccountBrowserPasswordLoginRequest::from_json(encoded.as_bytes()), Ok(value));
    }
    if let Ok(value) = AccountBrowserRefreshRequest::from_json(bytes) {
        assert_eq!(AccountBrowserRefreshRequest::from_json(value.to_json()), Ok(value));
    }
    if let Ok(value) = AccountBrowserLogoutRequest::from_json(bytes) {
        assert_eq!(AccountBrowserLogoutRequest::from_json(value.to_json()), Ok(value));
    }
    if let Ok(value) = AccountBrowserLogoutResponse::from_json(bytes) {
        assert_eq!(AccountBrowserLogoutResponse::from_json(value.to_json()), Ok(value));
    }
    round_trip!(AccountRegistrationRequest, bytes);
    round_trip!(AccountDeviceAdmissionRequest, bytes);
    round_trip!(AccountPasswordChangeRequest, bytes);
    round_trip!(AccountPasswordChangeConfirmation, bytes);
    round_trip!(AccountCommittedConfirmation, bytes);
    if let Ok(request) = AccountPasswordLoginRequest::from_json(bytes) {
        let encoded = request.to_json().expect("validated secret request encodes");
        assert_eq!(AccountPasswordLoginRequest::from_json(encoded.as_bytes()), Ok(request));
    }
    if let Ok(value) = AccountRegistrationPayload::from_cbor(bytes) {
        assert_eq!(value.to_cbor().expect("validated protected registration"), bytes);
    }
    if let Ok(value) = AccountDeviceAdmissionPayload::from_cbor(bytes) {
        assert_eq!(value.to_cbor().expect("validated protected admission"), bytes);
    }
    if let Ok(value) = AccountPasswordChangePayload::from_cbor(bytes) {
        assert_eq!(value.to_cbor().expect("validated protected password change"), bytes);
    }
    if let Ok(value) = AccountBootstrapSnapshot::from_cbor(bytes) {
        assert_eq!(value.to_cbor().expect("validated complete snapshot"), bytes);
    }
    round_trip!(AuthJwks, bytes);
    round_trip!(OperatorSetupOptionsRequest, bytes);
    round_trip!(OperatorSetupFinishRequest, bytes);
    round_trip!(OperatorLoginOptionsRequest, bytes);
    round_trip!(OperatorLoginFinishRequest, bytes);
    round_trip!(OperatorSetupOptionsResponse, bytes);
    round_trip!(OperatorLoginOptionsResponse, bytes);
    round_trip!(OperatorSetupFinishResponse, bytes);
    round_trip!(OperatorLogoutRequest, bytes);
    round_trip!(OperatorLogoutResponse, bytes);
    round_trip!(CertificateIssuanceRequest, bytes);
    round_trip!(CertificateIssuanceResponse, bytes);
    round_trip!(GatewayTicketRequest, bytes);
    round_trip!(GatewayTicketResponse, bytes);
    assert_eq!(
        GatewayTicketRequest::from_http_json(bytes, true),
        Err(GatewayTicketCodecError::IdempotencyKey)
    );
    assert_eq!(
        GatewayTicketRequest::from_http_json(bytes, false),
        GatewayTicketRequest::from_json(bytes)
    );

    if let Ok(text) = std::str::from_utf8(bytes) {
        if let Ok(value) = AccountBrowserAccessToken::parse(text) {
            assert_eq!(AccountBrowserAccessToken::parse(value.as_str()), Ok(value));
        }
        if let Ok(value) = AccountBrowserRefreshToken::parse(text) {
            assert_eq!(AccountBrowserRefreshToken::parse(value.as_str()), Ok(value));
        }
        if let Ok(value) = TeamInvitationLink::parse(text) {
            assert_eq!(value.to_url().expect("validated link encodes"), text);
        }
        if let Ok(tag) = parse_organization_if_match(Some(text)) {
            assert_eq!(tag, text);
            assert_eq!(parse_organization_if_match(Some(tag)), Ok(tag));
        }
        round_trip!(AuthChallengeRequest, text);
        round_trip!(AuthChallengeResponse, text);
        round_trip!(AuthDeviceRequest, text);
        round_trip!(AuthRefreshRequest, text);
        round_trip!(AuthTokenResponse, text);
        round_trip!(BrowserAuthTokenResponse, text);
        if let Ok(request) = BrowserAuthRefreshRequest::from_json(text) {
            assert_eq!(BrowserAuthRefreshRequest::from_json(request.to_json()), Ok(request));
        }
    }
});

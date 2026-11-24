// SPDX-License-Identifier: Apache-2.0
use scoplen_api::account_browser::{reference::*, *};
use uuid::Uuid;

const ORIGIN: &str = "https://example.com";
const JKT: &str = "externally-verified-proof-key";
fn access(n: u8) -> AccountBrowserAccessToken {
    AccountBrowserAccessToken::from_random_bytes(&[n; 32])
}
fn refresh(n: u8) -> AccountBrowserRefreshToken {
    AccountBrowserRefreshToken::from_random_bytes(&[n; 32])
}
fn peer() -> ReferenceAccountBrowserPeer {
    ReferenceAccountBrowserPeer::new(
        AccountBrowserWriter::new(
            Uuid::parse_str("0191d3e0-8000-7000-8000-000000000001").unwrap(),
            Uuid::parse_str("0191d3e0-8000-7000-8000-000000000002").unwrap(),
        )
        .unwrap(),
        ORIGIN,
        JKT,
        1,
        &access(1),
        &refresh(2),
        1000,
    )
    .unwrap()
}
#[test]
fn rotation_keeps_real_writer_and_absolute_family_expiry_and_detects_reuse() {
    let mut peer = peer();
    let before = peer
        .authorize(
            &access(1),
            JKT,
            None,
            AccountBrowserAccessOperation::AccountProfileRead,
            "read-1",
            1001,
        )
        .unwrap();
    let response = peer
        .rotate(b"{}", &refresh(2), &access(3), &refresh(4), JKT, ORIGIN, "rotate-1", 1100)
        .unwrap();
    assert_eq!(response.0.refresh_expires_in, ACCOUNT_BROWSER_FAMILY_SECONDS - 100);
    response.to_json().unwrap();
    let after = peer
        .authorize(
            &access(3),
            JKT,
            Some(ORIGIN),
            AccountBrowserAccessOperation::InventoryHostCreate,
            "write-1",
            1101,
        )
        .unwrap();
    assert_eq!(before, after);
    assert_eq!(peer.events(), 2);
    assert_eq!(
        peer.rotate(b"{}", &refresh(2), &access(5), &refresh(6), JKT, ORIGIN, "reuse-1", 1102),
        Err(ReferenceAccountBrowserError::AuthenticationRequired)
    );
    assert_eq!(peer.events(), 3);
    assert!(
        peer.authorize(
            &access(3),
            JKT,
            None,
            AccountBrowserAccessOperation::AccountProfileRead,
            "read-2",
            1103
        )
        .is_err()
    );
    assert_eq!(
        peer.terminate(b"{}", &access(3), JKT, ORIGIN, "terminal", 1103).unwrap(),
        AccountBrowserLogoutResponse
    );
    assert_eq!(peer.events(), 3);
}
#[test]
fn snippet_operations_keep_the_real_family_through_refresh_and_check_current_account() {
    let mut peer = peer();
    let writer = peer
        .authorize(
            &access(1),
            JKT,
            Some(ORIGIN),
            AccountBrowserAccessOperation::InventorySnippetCreate,
            "snippet-create",
            1001,
        )
        .unwrap();
    peer.rotate(b"{}", &refresh(2), &access(3), &refresh(4), JKT, ORIGIN, "rotate", 1100).unwrap();
    for (operation, proof) in [
        (AccountBrowserAccessOperation::InventorySnippetList, "snippet-list"),
        (AccountBrowserAccessOperation::InventorySnippetRead, "snippet-read"),
        (AccountBrowserAccessOperation::InventorySnippetCreate, "snippet-create-after-refresh"),
        (AccountBrowserAccessOperation::InventorySnippetReplace, "snippet-replace"),
        (AccountBrowserAccessOperation::InventorySnippetDelete, "snippet-delete"),
    ] {
        assert_eq!(
            peer.authorize(&access(3), JKT, Some(ORIGIN), operation, proof, 1101).unwrap(),
            writer
        );
    }
    peer.set_current_account(false, 1);
    assert_eq!(
        peer.authorize(
            &access(3),
            JKT,
            Some(ORIGIN),
            AccountBrowserAccessOperation::InventorySnippetCreate,
            "inactive-account",
            1102,
        ),
        Err(ReferenceAccountBrowserError::AuthenticationRequired)
    );
}

#[test]
fn older_family_refresh_retains_its_scope_ceiling_and_fresh_login_acquires_draft_operations() {
    let mut previous = peer();
    let old = INITIAL_ACCOUNT_BROWSER_ACCESS_SCOPE
        .replace(" auth-connection:manage auth-drafts:manage auth-governance:manage auth-links:self auth-links:withdraw auth-proof:establish auth-test:run", "");
    previous.retain_scope_ceiling(&old).unwrap();
    assert!(previous.retain_scope_ceiling(INITIAL_ACCOUNT_BROWSER_ACCESS_SCOPE).is_err());
    previous
        .rotate(b"{}", &refresh(2), &access(3), &refresh(4), JKT, ORIGIN, "rotation", 1100)
        .unwrap();
    let mut current = peer();
    for operation in [
        AccountBrowserAccessOperation::AuthDraftRead,
        AccountBrowserAccessOperation::AuthDraftCreate,
        AccountBrowserAccessOperation::AuthDraftCancel,
    ] {
        let proof = operation.http_method();
        assert_eq!(
            previous.authorize(&access(3), JKT, Some(ORIGIN), operation, proof, 1101),
            Err(ReferenceAccountBrowserError::Denied)
        );
        current.authorize(&access(1), JKT, Some(ORIGIN), operation, proof, 1101).unwrap();
    }
}

#[test]
fn draft_management_scope_does_not_gain_login_test_operations_on_refresh() {
    let mut previous = peer();
    let old = INITIAL_ACCOUNT_BROWSER_ACCESS_SCOPE
        .replace(" auth-connection:manage", "")
        .replace(" auth-test:run", "");
    previous.retain_scope_ceiling(&old).unwrap();
    previous
        .rotate(b"{}", &refresh(2), &access(3), &refresh(4), JKT, ORIGIN, "rotation", 1100)
        .unwrap();
    let mut current = peer();
    for operation in [
        AccountBrowserAccessOperation::AuthDraftTestStart,
        AccountBrowserAccessOperation::AuthDraftTestRead,
    ] {
        let proof = operation.http_method();
        assert_eq!(
            previous.authorize(&access(3), JKT, Some(ORIGIN), operation, proof, 1101),
            Err(ReferenceAccountBrowserError::Denied)
        );
        current.authorize(&access(1), JKT, Some(ORIGIN), operation, proof, 1101).unwrap();
    }
}

#[test]
fn draft_scope_cannot_activate_connections_after_refresh() {
    use AccountBrowserAccessOperation as Operation;
    let mut previous = peer();
    let old = INITIAL_ACCOUNT_BROWSER_ACCESS_SCOPE.replace(" auth-connection:manage", "");
    previous.retain_scope_ceiling(&old).unwrap();
    previous
        .rotate(b"{}", &refresh(2), &access(3), &refresh(4), JKT, ORIGIN, "rotation", 1100)
        .unwrap();
    previous
        .authorize(&access(3), JKT, Some(ORIGIN), Operation::AuthDraftTestStart, "old-test", 1101)
        .unwrap();
    let mut current = peer();
    for (index, operation) in [
        Operation::AuthConnectionRead,
        Operation::AuthActivationStart,
        Operation::AuthActivationRead,
        Operation::AuthActivationAbandon,
        Operation::AuthActivationConfirm,
        Operation::AuthConnectionSuspend,
    ]
    .into_iter()
    .enumerate()
    {
        let proof = format!("connection-{index}");
        assert_eq!(
            previous.authorize(&access(3), JKT, Some(ORIGIN), operation, &proof, 1101),
            Err(ReferenceAccountBrowserError::Denied)
        );
        current.authorize(&access(1), JKT, Some(ORIGIN), operation, &proof, 1101).unwrap();
    }
}

#[test]
fn governance_requires_a_new_family_when_the_previous_scope_ceiling_excludes_it() {
    use AccountBrowserAccessOperation as Operation;
    let mut previous = peer();
    let ceiling = INITIAL_ACCOUNT_BROWSER_ACCESS_SCOPE.replace(" auth-governance:manage", "");
    previous.retain_scope_ceiling(&ceiling).unwrap();
    previous
        .rotate(b"{}", &refresh(2), &access(3), &refresh(4), JKT, ORIGIN, "rotate", 1100)
        .unwrap();
    let mut current = peer();
    for operation in [
        Operation::AuthGovernanceRead,
        Operation::AuthGovernanceEnable,
        Operation::AuthGovernanceDisable,
    ] {
        let proof = operation.http_method();
        assert_eq!(
            previous.authorize(&access(3), JKT, Some(ORIGIN), operation, proof, 1101),
            Err(ReferenceAccountBrowserError::Denied)
        );
        current.authorize(&access(1), JKT, Some(ORIGIN), operation, proof, 1101).unwrap();
    }
}

#[test]
fn member_link_scopes_are_distinct_and_refresh_preserves_older_family_ceilings() {
    use AccountBrowserAccessOperation as Operation;
    for scope in [" auth-links:self auth-links:withdraw", " auth-links:withdraw"] {
        let mut previous = peer();
        let old = INITIAL_ACCOUNT_BROWSER_ACCESS_SCOPE.replace(scope, "");
        previous.retain_scope_ceiling(&old).unwrap();
        previous
            .rotate(b"{}", &refresh(2), &access(3), &refresh(4), JKT, ORIGIN, "rotation", 1100)
            .unwrap();
        let mut current = peer();
        for (operation, proof) in
            [(Operation::AuthLinkSelfRead, "self"), (Operation::AuthLinkNamedWithdraw, "named")]
        {
            let result = previous.authorize(&access(3), JKT, Some(ORIGIN), operation, proof, 1101);
            if scope.contains("auth-links:self") || operation == Operation::AuthLinkNamedWithdraw {
                assert_eq!(result, Err(ReferenceAccountBrowserError::Denied));
            } else {
                assert!(result.is_ok());
            }
            current.authorize(&access(1), JKT, Some(ORIGIN), operation, proof, 1101).unwrap();
        }
    }
}

#[test]
fn an_old_link_scope_cannot_establish_device_proofs_after_refresh() {
    use AccountBrowserAccessOperation as Operation;
    let mut previous = peer();
    let old = INITIAL_ACCOUNT_BROWSER_ACCESS_SCOPE.replace(" auth-proof:establish", "");
    previous.retain_scope_ceiling(&old).unwrap();
    previous
        .rotate(b"{}", &refresh(2), &access(3), &refresh(4), JKT, ORIGIN, "rotated", 1100)
        .unwrap();
    previous
        .authorize(&access(3), JKT, Some(ORIGIN), Operation::AuthLinkSelfRead, "link-read", 1101)
        .unwrap();
    let mut current = peer();
    for (index, operation) in [
        Operation::AuthProofDevices,
        Operation::AuthProofStart,
        Operation::AuthProofRead,
        Operation::AuthProofAbandon,
    ]
    .into_iter()
    .enumerate()
    {
        let proof = format!("proof-{index}");
        assert_eq!(
            previous.authorize(&access(3), JKT, Some(ORIGIN), operation, &proof, 1101),
            Err(ReferenceAccountBrowserError::Denied)
        );
        current.authorize(&access(1), JKT, Some(ORIGIN), operation, &proof, 1101).unwrap();
    }
}

#[test]
fn refresh_unknown_commit_returns_no_credentials_and_later_reuse_revokes() {
    for fault in [
        ReferenceAccountBrowserFault::BeforeCommit,
        ReferenceAccountBrowserFault::UnknownRollback,
        ReferenceAccountBrowserFault::UnknownCommitted,
        ReferenceAccountBrowserFault::LostResponse,
    ] {
        let mut peer = peer();
        peer.set_fault(fault);
        let result =
            peer.rotate(b"{}", &refresh(2), &access(3), &refresh(4), JKT, ORIGIN, "rotate", 1100);
        assert!(result.is_err());
        let committed = matches!(
            fault,
            ReferenceAccountBrowserFault::UnknownCommitted
                | ReferenceAccountBrowserFault::LostResponse
        );
        assert_eq!(peer.events(), if committed { 2 } else { 1 });
        assert_eq!(
            peer.authorize(
                &access(3),
                JKT,
                None,
                AccountBrowserAccessOperation::AccountProfileRead,
                "probe",
                1101
            )
            .is_ok(),
            committed
        );
        let result =
            peer.rotate(b"{}", &refresh(2), &access(5), &refresh(6), JKT, ORIGIN, "explicit", 1102);
        assert_eq!(result.is_err(), committed);
    }
}
#[test]
fn logout_confirms_only_eligible_original_family_with_fresh_proof() {
    let mut peer = peer();
    peer.set_fault(ReferenceAccountBrowserFault::UnknownCommitted);
    assert_eq!(
        peer.terminate(b"{}", &access(1), JKT, ORIGIN, "first", 1100),
        Err(ReferenceAccountBrowserError::CommitOutcomeUnknown)
    );
    assert_eq!(peer.events(), 2);
    assert!(
        peer.authorize(
            &access(1),
            JKT,
            None,
            AccountBrowserAccessOperation::AccountProfileRead,
            "business",
            1101
        )
        .is_err()
    );
    assert_eq!(
        peer.terminate(b"{}", &access(1), JKT, ORIGIN, "first", 1101),
        Err(ReferenceAccountBrowserError::InvalidProof)
    );
    assert!(peer.terminate(b"{}", &access(9), JKT, ORIGIN, "other-family", 1101).is_err());
    assert!(peer.terminate(b"{}", &access(1), "other-key", ORIGIN, "other-key", 1101).is_err());
    peer.terminate(b"{}", &access(1), JKT, ORIGIN, "confirm", 1101).unwrap();
    assert_eq!(peer.events(), 2);
    assert!(peer.terminate(b"{}", &access(1), JKT, ORIGIN, "expired", 1600).is_err());
    peer.set_current_account(true, 2);
    assert!(peer.terminate(b"{}", &access(1), JKT, ORIGIN, "changed-generation", 1102).is_err());
}
#[test]
fn wrong_binding_malformed_input_and_known_rollback_change_no_family_state() {
    let mut peer = peer();
    assert!(
        peer.rotate(b"{}", &refresh(2), &access(3), &refresh(4), "other", ORIGIN, "proof", 1100)
            .is_err()
    );
    assert!(
        peer.terminate(b"{\"sid\":\"chosen\"}", &access(1), JKT, ORIGIN, "proof", 1100).is_err()
    );
    assert!(
        peer.authorize(
            &access(1),
            JKT,
            None,
            AccountBrowserAccessOperation::InventoryHostCreate,
            "proof",
            1100
        )
        .is_err()
    );
    peer.set_fault(ReferenceAccountBrowserFault::BeforeCommit);
    assert_eq!(
        peer.terminate(b"{}", &access(1), JKT, ORIGIN, "proof", 1100),
        Err(ReferenceAccountBrowserError::StorageUnavailable)
    );
    assert_eq!(peer.events(), 1);
    peer.authorize(
        &access(1),
        JKT,
        None,
        AccountBrowserAccessOperation::AccountProfileRead,
        "read",
        1101,
    )
    .unwrap();
    peer.set_current_account(false, 1);
    assert!(
        peer.authorize(
            &access(1),
            JKT,
            None,
            AccountBrowserAccessOperation::AccountProfileRead,
            "deleted",
            1102
        )
        .is_err()
    );
}

#[test]
fn uncertain_problem_flags_distinguish_refresh_from_explicit_logout_recovery() {
    let refresh = ReferenceAccountBrowserError::CommitOutcomeUnknown
        .problem(AccountBrowserOperation::Refresh, "r-1")
        .unwrap()
        .unwrap();
    let logout = ReferenceAccountBrowserError::CommitOutcomeUnknown
        .problem(AccountBrowserOperation::Logout, "r-2")
        .unwrap()
        .unwrap();
    assert_eq!(refresh.status, 503);
    assert_eq!(refresh.code.as_str(), "auth.commit_outcome_unknown");
    assert!(refresh.changed && !refresh.retryable);
    assert!(logout.changed && logout.retryable);
    assert!(
        ReferenceAccountBrowserError::ResponseLost
            .problem(AccountBrowserOperation::Refresh, "r-3")
            .unwrap()
            .is_none()
    );
}

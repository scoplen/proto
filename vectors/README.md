# Shared test vectors

These fixtures let two implementations compare exact bytes, parsed values,
and error cases using the same synthetic data. Never use a fixture key,
token, or password as a real credential.

## Canonical CBOR example

The first entry in [baseline.json](baseline.json) describes the map
`{1: 1, 10: 24}`. Decode its hexadecimal input and serialize the map again.
An encoder that sorts the integer keys and uses the shortest representation
of each value produces the expected bytes.

```json
{
  "id": "model-cbor-shortest-map",
  "kind": "model.cbor",
  "input": "a201010a1818",
  "expected": "a201010a1818"
}
```

## Read a fixture

Each file is a UTF-8 JSON document with `format` set to
`scoplen-test-vectors`, `version` set to `1`, and a `vectors` array.
The [Rust loader](../crates/scoplen-test-vectors) checks the document and
identifiers. Each contract determines how to interpret its strings.

```rust
use scoplen_test_vectors::VectorDocument;

let document = VectorDocument::from_path("vectors/baseline.json")?;
for vector in &document.vectors {
    println!("{} ({})", vector.id, vector.kind);
}
```

| Kind | Input | Expected result |
| --- | --- | --- |
| `model.cbor` | Hexadecimal CBOR | Canonical bytes in hex |
| `model.merge` | Two hexadecimal object envelopes joined by `\|` | Merged envelope in hex |
| `inventory.import.openssh` | OpenSSH configuration bytes in hex | JSON preview or diagnostic |
| `gateway.client_hello.frame` | JSON with a ticket and proof | Four-byte big-endian length followed by the CBOR body |

## Browse the fixtures

| Area | Examples |
| --- | --- |
| Objects and archives | [CBOR and merge](baseline.json) · [Portable JSON](model-portable.json) · [age](portable-age.json) · [Interactive credentials](interactive-credential.json) |
| Cryptography | [Envelopes](crypto.json) · [Account hierarchy](account-hierarchy.json) · [Password bootstrap](password-bootstrap.json) · [Object authors](shared-object-author.json) · [Vault key wrapping](shared-vault-wrap.json) |
| Accounts | [Admission](account-admission.json) · [Browser](account-browser.json) · [Devices](account-devices.json) · [Profile](account-profile.json) · [Used identifiers](account-used-id.json) |
| Hosted setup | [Personal registration](hosted-personal-registration.json) · [Team binding](hosted-team-binding.json) |
| HTTP and authentication | [Challenges](api-auth.json) · [DPoP](api-dpop.json) · [Errors](api-problem.json) · [Admission](auth-admission.json) · [Connections](auth-connection-draft.json) · [Scopes](auth-scopes.json) |
| Tokens and operators | [Device token](device-access-token.json) · [Operator token](operator-access-token.json) · [Sign-in](operator-auth.json) · [Sign-out](operator-logout.json) |
| Sync | [Session](sync-session.json) · [Changes](sync-changes.json) · [Messages](sync-messages.json) · [Keys](sync-keys.json) · [Key errors](sync-keys-failures.json) |
| Sync limits | [Sessions](sync-session-limits.json) · [Reads](sync-read-limits.json) · [Writes](sync-write-limits.json) |
| Notifications | [Opening a connection](sync-notification-auth.json) · [Events](sync-notifications.json) |
| Vaults | [Descriptors](sync-vaults.json) · [Epochs](sync-vault-epochs.json) · [Keys](sync-vault-keys.json) · [Members](sync-vault-members.json) · [Recipients](sync-vault-recipients.json) |
| Organizations | [Discovery](organizations.json) · [Views](organization-view.json) · [Inventory](organization-inventory.json) · [CSV](organization-inventory-import.json) · [OpenSSH](openssh-inventory-import.json) |
| Access | [Invitations](team-invitation.json) · [Membership](team-membership.json) · [Requests](access-request.json) · [Grants](grant.json) · [Group policy](group-policy.json) · [Audit](audit.json) |
| Certificates | [CA](user-ca.json) · [Revocation list](user-ca-krl.json) · [Request](certificate-issuance-request.json) · [Response](certificate-issuance-response.json) |
| SSH and gateway | [Agent extensions](ssh-agent-extensions.json) · [Client hello](gateway.json) · [Issuance](gateway-ticket-issuance.json) · [Signed ticket](gateway-signed-ticket.json) · [Proof](gateway-signed-proof.json) |

## Check OpenSSH import

From the repository root, run the independent producer with Node.js 24.
The `--check` flag compares the committed fixtures without rewriting them.

```sh
node scripts/generate-openssh-import-vectors.mjs --check
```

# proto

Shared Rust contracts and protocol libraries for Scoplen.

Scoplen is a Plystra project. This repository supplies the shared Rust contracts and protocol
libraries for Client and Server, and the generated public API declarations and browser WASM
source for both native Console builds. Its crates are licensed under Apache-2.0.

## Status

D-182 adds the shared wire contract for first Personal Account registration authorized by a
registered hosting service. The hosting service uses a dedicated service credential to issue,
read or cancel a grant. Native clients submit the grant secret to obtain an ordinary D-128
challenge bound to the registration operation and Device. The reference exercises generation
changes, cancellation, one-use consumption and recovery of the original Account receipt.
The native setup-file codec validates the bounded version-one handoff and derives its preview
expiry from the grant ID. The codec holds both decoded and encoded secret data in zeroizing buffers.
Run the independent vector check with
`node scripts/generate-hosted-personal-registration-vectors.mjs --check`.
Durable grant transactions and hosted client acceptance are separate consumer outcomes.

D-181 defines the current native Console review and confirmation contract for a Team
allocation from a registered hosting service. The `hosted_team_binding` module validates the
dedicated `sph_` credential format, fixed attempt expiry and exact receipt context, including
the hosting origin and opaque tenant identifier. The optional `hosting:bind` browser scope
applies to fresh families when the capability is enabled. Run
`node scripts/generate-hosted-team-binding-vectors.mjs --check` to verify the independent wire
vectors and parser seeds. Runtime credential rotation, native authorization, durable receipts
and Console adoption have separate consumer acceptance. The contract is on Proto main
from `a81a0dc`. Both Console builds pinned at `d2efc5f` contain its generated types.
The runtime routes and native confirmation entry are tracked separately in the
[hosted implementation roadmap](https://github.com/plystra/scoplen-docs/blob/main/17-implementation-roadmap.md#official-global-hosting).

D-171 adds Organization-owned Shared vault creation and descriptors, two administrator
recipient reads, and member and epoch messages bound to exact Memberships and reviewed Account
key revisions. The shared codecs require the owning team and check recipient order, uniqueness
and response binding. Both recipient reads require the existing `sync:write` Device scope.
`scoplen_crypto::SharedVaultKeyWrap` seals, verifies and opens the D-171 K-2 artifact using
independently reviewed author and recipient facts. `SharedVaultAuthorityReceipt` additionally
checks the deployment audit signature and the caller's last verified receipt for the admission
and epoch before opening. `SyncSharedVaultKeyDelivery` carries the current admission and the
historical evidence for every served epoch in the Organization-owned key response. Run
`node scripts/generate-shared-vault-wrap-vectors.mjs --check` to check the independently
generated known-answer vectors. Production use requires consumer adoption, durable receipt pins,
authorization and rotation.

D-173 adds the historical writer proof for one retained Organization-owned Shared object
version. `SyncSharedObjectAuthor` transports the original Device certificate and
`SharedObjectAuthorityReceipt` binds the exact envelope and version to the write's
Organization, Membership and vault admission. Readers supply independently trusted Account and
deployment keys. The proof read uses the existing `sync:read` Device scope. Run
`node scripts/generate-shared-object-author-vectors.mjs --check` to verify the independently
produced receipt and CBOR parser seed. Storage, current read admission and desktop verification
require consumer adoption.

D-170 adds the eight browser-only member-link operations and separate self and Owner
withdrawal scopes. The `member_link` module validates empty requests, reviewed tags,
original-writer confirmation keys and response binding to the Organization, Membership
and attempt. The start response is the only link response with provider navigation.
The reference peer exercises explicit confirmation, revision and link generation
fences, scoped withdrawal and original-family receipt recovery after an unknown
commit. The provider exchange and production storage remain consumer responsibilities.

D-174 defines the independent `auth-proof:establish` browser scope, Device chooser,
and linked provider sign-in for one enrolled Device. The `auth_device_proof` codecs
bind attempt status to the reviewed team, link, connection revision and Device.
The reference peer checks single claim, original-family eligibility, binding changes,
and the deadline from the verified authentication time. Deployment adoption, provider exchange,
and certificate issuance have their own acceptance.

D-175 adds the browser-only `auth-governance:manage` scope and three Organization settings
operations. The `auth_governance` codecs validate conditional writes, keep the API key in a
redacting request buffer, and bind responses to the selected Organization and revision.
The reference peer checks that refresh cannot widen an older family's scope.

D-166 adds one untested issuer draft per Organization. The shared `auth_connection_draft`
module validates the exact HTTPS issuer, request conditions, response metadata and Organization
binding. Its reference peer exercises current Device and Account-browser authority,
create/cancel races in their serialized order, original-writer confirmations and atomic audit.
Audit readers can filter its create and cancel events by the recorded draft generation using
`auth_connection_draft`. Upgrade readers before enabling this projection on the server.
Activation requires a separate, explicitly reviewed enterprise connection operation.

D-167 defines browser-only draft login start and status messages in the same module.
Fresh Account-browser login grants `auth-test:run`; refresh preserves the original family
ceiling. The request codec preserves confidential credentials and the response codec binds
an attempt to its Organization and draft. The start response can set a callback correlation
cookie and navigate to the approved issuer origin. Status responses carry no navigation URL.
The callback codec requires the original issuer and its registered path before exposing an
authorization code. The Server owns trust configuration, persistence, token exchange and audit.

D-153 adds `parse_inventory_openssh` and `inventory_openssh_preview` to the same shared
`inventory_import` module. One explicitly selected bounded UTF-8 source produces every
ordered Ready or Blocked candidate; the new `parseInventoryOpenSsh` browser export forwards
to this pure implementation. It interprets only Host/HostName/User/Port, requires explicit
User and refuses applicable unsupported settings. Source-free diagnostics preserve candidate
ordinals and physical lines. Ready fields use D-151's unchanged typed request after explicit
reviewed selection; neither parser allocates identities or performs I/O. Independent vectors,
nonconnecting installed OpenSSH comparisons and packaged WASM checks cover preparation.
Production Console selection, HTTP/storage and independent import-to-SSH acceptance remain
separate consumer outcomes.

D-151 adds `scoplen_api::inventory_import`: one bounded strict CSV parser, flat ordered
Host/default-Login batch messages, conversion to the existing typed inventory creates and
request-bound result validation. Its independent reference peer models current Device/browser
writers, real Cedar authority, atomic objects/sequences/revision/audit/receipt publication and
explicit original confirmation after uncertain outcomes. The shared preview JSON invokes that
same parser and allocates no identities. The thin `scoplen-browser` `parseInventoryCsv` export
forwards to that implementation. These shared
checks do not establish production HTTP/storage, Console interaction or import-to-SSH acceptance.

Maturity: Exploration. Maintenance: Active. The repository baseline (roadmap gate S1) and K-1 object
model (S2) are complete. K-2 gate S3 remains Incomplete under D-125 through D-127; the password
bootstrap implementation below does not complete the pending scoped recovery and retirement work.
The model includes deterministic CBOR, schema-version
handling, per-object limits, merge properties, and executable known-answer vectors. Protocol,
cryptographic, and wire behavior is added only from the canonical specifications in `scoplen-docs`;
the S3 primitive boundary now includes zeroizing secret containers, operating-system randomness,
XChaCha20-Poly1305, HKDF-SHA-256, Argon2id, P-256 and Ed25519 signatures, and HPKE key wrapping
for device and account recipients. The published K-2 known-answer set is exercised through the
`scoplen-crypto` public API, including account/request-bound escrow share contexts and the
administrator recovery verification code and encrypted hierarchy formats.

D-142 adds the named portable JSON Schema and streaming codecs in
[`scoplen-model::portable`](crates/scoplen-model/README.md). They preserve all eleven K-1 types,
exact integers and arbitrary CBOR leaves, and distinguish omitted secrets from complete Objects.
The optional `scoplen-crypto/portable-export` feature supplies standard binary age v1 passphrase
streams through the maintained age 0.11.5 library. Readers must validate JSON EOF and authenticate
the complete age payload before a consumer commits imported state; writers must finish before
publishing output. Neither codec supplies destination authorization, reference remapping,
receipts, imported-trust consent or native import/export interaction. Independent portable
vectors and Go age 1.3.2 interoperability cover the shared boundary. The interoperability
script builds its native helper in release mode so age calibrates its normal work factor and
decryption bound on optimized code. Neither implementation lowers its production defaults.

Historical whole-Account escrow exports do not implement D-126 Organization-scoped recovery;
their removal remains roadmap work.
D-128 adds five native Account entry routes with JSON codecs, exact protected registration/admission
and complete-bootstrap CBOR, additional Account signatures and fresh Device possession inputs.
Registration and admission expose `decode_for_authentication` for complete structural parsing
before transaction-bound challenge/signature checks. Its results are unauthenticated; strict
decoders retain their existing validation, and no parser result grants admission or receipt authority.
D-152 extends the same native ceremony with a third `password_change` request kind and one
bounded endpoint. Dedicated canonical payload/request/confirmation types use a separate
Account-signature domain and the existing fresh Device-proof format, with a historical credential
generation instead of an admitted key revision. A current Device, Account root and recent
old-password capability must all authorize submission; confirmation supplies no current
authority. The password derivation, K-4 artifacts and enrolled native Devices stay unchanged.
This shared surface does not mount a production route or implement native Settings.
The public deployment probe-key helper derives stable synthetic salts, denial verifiers and
private username admission identities with separate HMAC-SHA-256 domains and canonical context.
D-129's Account-only retention digest uses the exact domain and raw UUID bytes, without adding
wire fields or permanent Device, vault or operation identities.
The `account_registration_reference` peer runs real codec/signature checks against shared
serialized fixture storage. It models complete registration, immutable original-key receipts,
fresh-proof confirmation, digest-only retention through deletion and consistent restart images,
checked concurrent capacity, explicit quiesced increases and upgrade-id reservation. Its
content-free pressure class reports the ninety-percent and exhausted thresholds; scripted
precommit, audit, unknown-COMMIT and lost-response faults test atomic outcome behavior.
Complete structural parsing precedes challenge lookup; a live attempt's denied binding or
signature consumes that challenge with its denial audit, and an audit failure rolls both back.
This peer does not supply HTTP transport, durable storage or an audit chain. Its low-level
operations require prior admission; the connected challenge entry is described below.
Maintenance controls model confirmed precommit faults; their own uncertain commits are not covered.
Password options/login now share the registration peer's complete image and Account lock.
Options use one retained deployment probe key, fixed shapes and stable synthetic salts. Login
consumes an attempt with its denial or success audit, verifies the transaction-current password
and complete signed bootstrap, and issues only a bounded digest-keyed admission capability.
Registered Account roots are retained separately from the bootstrap; a pending Personal rotation
or a self-consistent bootstrap with unverified replacement roots is denied with an audited conflict.
The owned login body, comparison buffers and unreturned raw capabilities use zeroizing storage;
capability records retain no raw token, authentication secret or snapshot copy. Unknown commits
return no token and never claim an Account/Device mutation.
Device admission uses that same Account lock to compare the complete current snapshot and publish
the exact next bundle, new Device/certificate, immutable receipt and success audit atomically.
A stale capability commits only its invalidation, challenge consumption and denial audit. Success
and CAS invalidation remove the live capability and both indexes; no spent-token collection grows.
New Device admission checks freshness deployment-wide across both key roles. Ordinary key-to-receipt
indexes retain multiple Account owners and are removed with their Account's Devices and receipts;
only D-129's Account-id digest survives Account deletion. The default receipt ceiling is 65,536
per Account lifetime, including registration. Public submission fixtures exercise the real boundary
with an explicitly lower owned-fixture ceiling; they do not run 65,536 successful admissions.
The multi-owner fixture deliberately repeats keys under the existing registration reference
behavior; compliant clients still generate independent fresh keys.
Password change shares that Account lock, operation uniqueness and receipt ceiling with
registration and admission; its one-use password capability is shared with admission. It checks
current certified Device possession and the complete snapshot before replacing only the credential
and password wrapper. Scripted rollback, stale-state denial, unknown commits, restart and repeated
changes preserve K-4 artifacts
and enrolled Devices. Its original-key confirmation remains historical after later credential,
root, Account-status or Device changes. The separate rate peer includes the sixth endpoint's
source, decoded-Device and verified-Account admission without joining the two storage images.
Exact confirmation checks only the original receipt, Account root and fresh original-Device proof,
including after current credentials, roots, status or revocations changed. It grants no new Device
authority and can never fall through to submission after deletion. Audit/commit faults and restart
images cover both business publication and receipt-only challenge consumption.
Durable rate admission, coordinated probe-key replacement and production HTTP/database/KMS
integration remain separate work.
The independent `account_rate_reference` peer models D-128's fixed source/private windows,
bounded exponential cooldowns, common retry headers and combined 131,072-row ceiling. Admission
has explicit source, decoded/attempt-bound subject and trusted Account-verification stages;
earlier counts survive later rejection. Its complete admission-only image preserves keyed
username identities, time high-water, cooldown debt and the bounded expiry index across restart.
It uses an actual peer address, normalizes IPv4-mapped IPv6 and accepts no forwarding headers.
An Account bucket is selected only after a fixture-supplied verification callback succeeds.
That callback is trusted adapter code: this module supplies no password/signature verification,
capability/nonce consumption, HTTP transport, durable storage or production audit chain. It is
not part of the registration peer's business transactions or complete Account image;
full Account-entry integration, proof-job concurrency and coordinated probe-key replacement
remain separate.
`ReferenceAccountRegistrationPeer::challenge_with_admission` connects only request-challenge
issuance: source admission precedes lazy body collection, strict structural decoding precedes
Device admission, and only admitted requests reach the existing real nonce/expiry transaction.
Earlier counts remain charged after malformed input, private rejection or challenge failure;
issuing a challenge does not clear authentication streaks. Returned nonces work with the existing
signed registration peer. The rate and business peers still have separate checkpoint images,
with no atomic combined restore.
`password_options_with_admission` likewise charges the source before lazy body collection,
strictly decodes the username before keyed private admission, then reuses the existing current
salt/synthetic-salt and one-use attempt transaction. Existing, unknown, inactive and retired
usernames share the same shape and quotas; neither issuance entry clears failure streaks.
`password_login_with_admission` charges the source before reading the zeroizing body and uses only
the stored attempt to select its username bucket. Current password verification establishes the
Account bucket. An expired attempt cannot produce a capability or clear a cooldown. A confirmed
admission rejection preserves the original attempt while retaining earlier charges.
Registration, Device admission and password change still require caller admission through their
original low-level reference APIs. Production authentication, durable recovery, retention,
migration and operator warning delivery remain consumer work.
The codecs check complete body/decoded bounds, canonical values, public K-2/K-4 signatures,
complete recipient equality, retained Personal epochs and exact historical confirmation binding.
Native request metadata rejects session/cookie/header alternatives; response readers enforce
both cache-prevention headers. A confirmation certifies
only the exact original committed bytes; it supplies no current authorization and never
falls through to new submission. Account password derivation and local opening remain D-127
and consumer responsibilities; durable admission, current-state CAS, receipts and mandatory
audit remain production consumer work. Retired Personal invitation, QR/CPace pairing and
replacement-token APIs/proofs/fixtures are removed without aliases. Team invitation needs its
own independent contract.

D-130's `organization` module supplies bounded team creation, caller-specific Resource/Page
and decoded-query codecs. It registers `orgs:create`/`orgs:read` and three exact Device operations;
existing refresh families retain their previous ceiling. The resource contains only the team's
name and current caller membership, with context validation against the authenticated Account.
Unknown role identifiers remain display metadata. Page readers enforce each original item's
4,096-byte bound as well as the 2 MiB complete-page limit. Public independent vectors and
parser seeds cover syntax and bounds. `organization_reference` models policy, current caller
binding, caller-only discovery and atomic creation/owner/audit/24-hour receipt outcomes with
scripted rollback, unknown commit and lost response. It supplies no token/proof verification,
durable database, HTTP route or audit chain. Production team creation, native interaction,
invitations, dissolution and asset permissions remain separate consumer outcomes.

D-144's `audit` module supplies bounded immutable Organization Event/Page codecs, typed
AND-only search predicates, descending sequence continuation and contiguous verification
request/result codecs. Sequence and count values retain all `uint64` values as decimal strings;
Audit times round-trip exact integer milliseconds. Readers bind responses to the captured
Organization, filters, cursor and range, distinguish integrity from included-checkpoint
coverage, and compare adjacent chunk boundaries. `AuditCheckpoint::signed_payload` reconstructs
the unchanged Organization checkpoint bytes; syntax alone authenticates no signature or key.
Both Device and Account-browser finite maps require exact `audit:read`, without widening
older refresh ceilings or changing Cedar roles. The provisional mutable audit-event and UUID
verification declarations are removed from OpenAPI and generated TypeScript. Independent Node
vectors, public Rust reference cases and parser seeds cover missing/null historical attribution,
decimal/calendar boundaries, original encoded-item budgets and malformed evidence. The narrow
`audit::reference` peer rechecks exact profile scopes, current Account/session/membership/tenant
facts and the existing Cedar `view_audit` action for every read. Its immutable original-response
scripts cover request binding, integrity failures, storage failures and complete byte bounds;
it supplies no production projection, database or chain verifier. Production
query projection, current authorization, bounded original-chain verification, storage and the
Console workflow remain consumer outcomes.

D-147's `grant` module defines named-Membership, single-Host Grants with an exact remote user
and explicit whole-second UTC start/end, including mandatory null for no expiry. Typed
POST/PUT, Resource and Page codecs preserve the 4 KiB item and 2 MiB page boundaries. Device
and Account-browser operations reuse policy scopes; no Grant establishes asset visibility.
Generic Grant writes and PATCH are replaced before Stable. The closed Audit resource-kind
registry gains `grant`, which older readers reject; this is a breaking finite-enum extension.

`OrganizationHostGrant::policy_set` creates the canonical Cedar template and linked permit
through typed JSON values. `OrganizationAuthorizer::authorize_connect` preserves the existing
tenant, identity, graph and error boundary and returns an optional exclusive Grant cutoff.
Independent ordinary permits have no Grant-specific cap; applicable Grants are alternatives,
so the latest expiry wins, and a nonexpiring match has no Grant-specific cap. Explicit forbids
and evaluation errors still deny. Consumers use this helper only for explicit `hosts`, require
every target and take the earliest per-Host cap alongside existing request/CA limits.
`host_groups` stays on the ordinary-policy path, without Host Grants. The consumer still owns
transaction-current rows, irreversible withdrawal on member departure, original create and
certificate receipts, production storage/signing/audit, Console and actual HTTPS/SSH acceptance.
Withdrawal stops future issuance under that authority; already issued certificates expire
normally. Syntax and reference-peer success establish none of those production outcomes.

`grant::reference` models current Device/browser management authority, immutable original create
receipts, strong preconditions, equal-field replacement, atomic audit/revision outcomes and
uncertain commits. Its trusted lifecycle snapshots retain withdrawal through restoration and
rejoining; current rows feed the public connect helper and participate in Host deletion guards.
It provides no HTTP authentication, durable database transaction or production audit chain.

D-150's `access_request` module supplies bounded exact-input check/create/decision codecs,
Resource/Page/query readers and original-response binding. It preserves fractional metadata
instants, the exact one-day pending deadline and approval-anchored finite Grant interval.
Unknown statuses remain inert. Six exact operations use independent read, write and decide
scopes in the Device and Account-browser profiles; refresh cannot widen an older family.
The ordinary rule generator accepts a separate `request_access` Host array for a Membership
or Group, granting neither visibility nor connection authority and changing no built-in role
or Cedar schema. The closed Audit primary-kind registry includes `access_request`.

`access_request::reference` evaluates current requester eligibility and non-self approval
routing through real Cedar, retains original writer/payload/precondition receipts, and models
atomic request/Grant/revision/audit publication, pending expiry, lifecycle changes and uncertain
outcomes. Its original approval history cannot restore a withdrawn Grant. Independent vectors,
public tests, generated OpenAPI/TypeScript and parser seeds cover this shared boundary. These
finite-enum extensions require consumer upgrades before Stable. The reference peer supplies
no HTTP authentication, durable database, audit chain or production request/approval/SSH flow.

D-140's independent `account_browser` module supplies four bounded endpoint wrappers over the
existing password/options, transient login, browser-session and true-only logout shapes.
It rejects recursive duplicate names and native bootstrap/admission/refresh fields, validates
the exact `ab1_`/`ar1_` opaque credential encodings and separate SHA-256 digest domains, and
fixes access/family lifetimes, cookie attributes and endpoint credential modes. The separate
finite browser operation map permits only current Account profile and the specified ordinary
team/inventory/group/policy operations. It never widens the Device or Operator maps.
`AccountBrowserWriter` identifies the real Account/family for Organization origins and the
inventory/control create-receipt bindings; it supplies no Device or current authority.
The single-family reference peer retains only credential digests and exercises refresh,
reuse revocation, current-generation denial, confirmed logout and transaction/response faults.
Its trusted inputs are externally verified password/proof/Account facts and independently
generated credentials; it supplies no password authentication, HTTP, durable storage or audit
chain. The fixture has explicit bounded proof/rotation collections, not production admission.
Public `vectors/account-browser.json` independently checks encodings, hash domains, the complete
browser route whitelist and writer metadata. OpenAPI/TypeScript describe the same bounded
profile. Shared wire support alone does not establish a usable browser login, production API
or console; the Rust/WebAssembly Worker and consumer acceptance are separate outcomes.

D-155 adds exactly the five existing Snippet list/read/create/replace/delete routes to that
Account-browser map, using the unchanged fourteen scopes. Only creation uses the existing
browser-family writer receipt; refresh preserves that family. The existing typed Snippet
fields retain all four variable kinds, canonical signed-i64 string defaults, bounded distinct
choices and no stored secret defaults. This pre-Stable K-5 enum extension changes no Device
operation, K-1/K-4 wire shape or path and admits no TrustRecord, GatewayNetwork, CA or command
execution. Production Console management and delivery through the complete native view remain
separate consumer outcomes.

D-134 adds a distinct strict `OrganizationUpdateRequest` codec, required bounded strong
`If-Match` parsing and the exact `orgs:write`/`PATCH /api/v1/orgs/{org}` operation. The
`manage_organization` Cedar action permits the built-in Owner and Administrator roles while
retaining the current Account/Membership and tenant guards. The reference peer exercises
policy before stale-tag comparison, successful same-name no-ops, atomic name/time/audit changes,
caller-projection updates and separate unknown-update outcomes that require refresh rather than
replay. Existing creation uncertainty remains retryable with its original receipt key/payload.
This is a breaking pre-Stable scope-ceiling extension: consumers upgrade their shared pin and
require fresh Device authentication for old refresh families; refresh must never widen a ceiling.
Native settings interaction, HTTP authorization, durable transactions and audit chains remain
consumer responsibilities.

D-136's `team` module adds bounded named-Account invitation, member and dissolution messages,
exact public invitation links and captured-response binding. Creation and acceptance bodies
retain secret fields in redacting zeroizing ownership. The independent K-2 invitation helper
generates eight uniform Crockford symbols and derives the exact origin/team/invitation-bound
verifier; it is neither an Account login password nor an encrypted-vault key exchange.
OpenAPI/TypeScript, independent vectors and parser seeds describe all ten operations.
Production HTTP authentication, current authorization, durable admission/transactions and
native interaction remain consumer responsibilities; these contracts alone do not enable teams.

D-137's `user_ca` module provides strict initial local-user-CA creation and bounded public
Resource/Page codecs. It validates the canonical raw Ed25519 key and its exact OpenSSH blob
fingerprint; response id/query and HTTP cache/ETag helpers preserve captured request bindings.
Authenticated transport retains Organization provenance because the wire has no Organization
field. Concrete OpenAPI/TypeScript definitions replace the generic CA mutation placeholders.
The three CA operations and existing D-88/D-90 issuance have explicit scope mappings; issuance
requires current target authority even on exact original-key receipt confirmation. The initial
Device ceiling contains the seventeen frozen D-137 scopes; old refresh families need fresh
authentication rather than a widened refresh. These shared contracts neither hold a private
CA seed nor implement production provisioning, signing, durable receipts or native team SSH.

D-141's `krl` module encodes and strictly reads the initial unsigned OpenSSH v1 serial-list
profile, including the valid header-only empty snapshot. Input is bounded at 4 MiB and
100,000 ascending unique positive serials; the captured canonical Ed25519 CA and authenticated
request retain provenance, including for empty snapshots. HTTP metadata helpers require the
binary content type and no-store/no-cache/request-id headers. The exact Device KRL read reuses
`ca:read` without widening browser operations or initial scope strings. The distinct
`certificate.revoked` and `certificate.quota_exceeded` problems have definite nonmutating
confirmation semantics; the latter differs from request-body 413 syntax refusal.
`certificate_reference` models current fixture authority, immutable original issuance receipts,
membership serial revocation and restored-member issuance with scripted transaction outcomes.
It supplies no real certificate signing, DPoP, database or HTTP service. Independent vectors,
OpenSSH queries and generated contracts do not establish production membership transactions,
Host installation, automatic KRL delivery or termination of existing SSH sessions.

`TeamReferencePeer` is a bounded independent D-136 fixture using the real codecs, K-2 verifier
and Cedar authorizer. It models designated-recipient attempts/lockout, current issuer and
Owner restrictions, member suspension/removal/re-invitation, self-leave, dissolution and exact
24-hour receipts, including rollback, unknown commit and lost responses. Public tests check
team isolation, no-op audits and historical confirmation without restoring access. Trusted
fixture setters supply current identity and clock state; the peer provides no HTTP, token/DPoP
verification, durable admission/storage or production audit chain.

D-137's `group_policy` module supplies strict Group/Policy create and complete-replacement
requests, bounded Resource/Page readers, strong ETag/cache validation and captured-response
bindings. Group members are distinct Membership ids, sorted by encoders; the server-owned
`local`/`IdP` source is never writable. Policies preserve one bounded non-template Cedar source,
validated against the strict shared schema. Parsed action environments and expressions reject
`context.now` observations in any permit or forbid potentially matching `view_inventory`;
connect-only time conditions remain supported. `policy_references` returns typed locators for
current same-team resolution and rejects foreign explicit Organization literals; it grants no
authority and does not require an explicit owner literal.

D-139's `connect_policy_observes_source_ip` inspects a validated parsed policy for source-IP
observations in schema-valid connect environments, including permit/forbid and whole-context
observations. Comments and string literals do not trigger it. The initial local-user-CA consumer
rejects issuance while any current enabled policy returns true; this helper does not check
enabled state, authorize requests or translate policies into certificate address constraints.

The connect schema's `sso_age_seconds` is optional: a password-only Account supplies no SSO
fact. Policies must guard reads with `context has sso_age_seconds`; they may explicitly allow
its absence or forbid absent/stale SSO. Present ages must be nonnegative. Strict policy
validation rejects unguarded reads, and any evaluation diagnostic denies authorization even
alongside another permit. Consumers provide only verified Organization SSO observations.

`SimpleRuleInput` generates a single bounded permit for one Membership or Group and one
independent view or connect rule. View selectors cover the seven Organization inventory types;
connect selectors name Hosts or current HostGroup members plus one exact remote user. The
generator sorts and escapes selections, validates the generated source and supplies no roles,
time grant, approval, wildcard or dependency-read permission. Previewing source changes no
authorization. Native and console consumers persist it through the same authorized policy API.
The ten exact Group/Policy operations, public TypeScript exports and independent vectors share
the fixed contract. Group writes require `teams:manage` plus `manage_members`; reads require
`policies:read` and either `view_policy` or `manage_members`. Policy reads/writes separately
require `policies:read`/`policies:write` and `view_policy`/`manage_policy`. Current membership,
reference resolution, IdP read-only enforcement, receipts, storage, audit and transaction-current
authority remain production consumer work.
D-137's `inventory` module provides strict, bounded named-field create/replacement, Resource
and Page codecs for the seven ordinary Organization inventory types. It maps to canonical K-1
with server-supplied clocks and Device origins, exposes typed reference locators, and rechecks
the complete 256-KiB object budget at conversion. TrustRecord attribution is server-assigned;
Organization Credentials, Personal credential references, proxy secrets and stored Snippet
secret defaults are unavailable. Readers preserve response-envelope extension tolerance while
rejecting unsupported schemas or unknown typed fields as writable replacements.

The fourteen inventory paths register thirty-five exact read/create/replace/delete operations
and concrete OpenAPI/TypeScript declarations. Initial Device authentication uses D-137's exact
seventeen-scope ceiling; existing refresh families never gain scopes. These shared codecs do
not implement durable authorization, reference resolution, current-view publication or team
SSH. Independent vectors include all seven known-answer K-1 mappings, integer and attribution
boundaries, strict parser failures and encoded-size recipes.

K-1 reference discovery follows the documented object paths, including live membership keys
and Workspace session maps. It excludes cleared entries, account/device provenance and unknown
fields; consumers resolve the returned identifiers against their live object inventory.
Credential kind 8 describes explicit keyboard-interactive login with none binding and no
saved authentication fields. It may retain cleared-field markers when converting a credential;
live device-map entries must also be cleared. The Login still references this descriptor using
its ordinary Credential field. Existing readers reject this new kind, making D-123 a breaking
pre-Stable registry extension. It does not implement desktop prompts or select an implicit
fallback. Independent vectors and named object-decoder corpus seeds are regenerated or checked with
`node scripts/generate-interactive-credential-vectors.mjs [--check]`.
D-111 provides a distinct Operator browser JWT signer, trust set and stateless verifier with
`spl-operator-access+jwt`, `spl-admin/1`, and a required refresh-family `sid`. It rejects device
and organization claims; current Operator/credential/family state, DPoP replay and exact route
authorization remain consumer checks. It does not implement passkey verification or setup.
D-113 adds the complete current-account signed device-statement JSON transport and exact
`account:read` operation mapping. The public codec checks canonical base64url, independent strict
raw-byte array ordering, recursive duplicate names, cache headers and bounded full-body sizes.
Consumers still bind the account, verify every K-2 signature with an already trusted account
key, reject repeated device ids and apply revocations before display. Individual signatures
cannot prove completeness or freshness; the transport adds no new trust root or K-4 format.
D-108 provides typed, versioned device ARK, account signing/KEM, and Personal vault key wraps,
with exact-length decoders and account, device, key, vault, epoch, and purpose binding. Software
keys export only through redacted zeroizing containers for encrypted persistence; hardware keys
remain non-exportable. These wrappers do not establish bundle freshness or write authorization.
The `scoplen-ssh` crate exposes K-7's ordered algorithm policy, role-specific offers, strict key
exchange state, a bounded direct TCP byte transport, and engine-independent authentication
boundaries. `TcpTransport` limits host resolution, uses bounded RFC 8305 style staggered Happy
Eyeballs attempts under one total connect timeout, and enables `TCP_NODELAY`; its synchronous
boundary cancels and joins all async attempts before returning. `Socks5Transport` and `HttpConnectTransport` add bounded no-auth SOCKS5 and HTTP
CONNECT proxy composition with handshake-only socket timeouts. SOCKS5 username/password and HTTP
CONNECT Basic proxy authentication are bounded and keep passwords out of transport state. The
transports do not perform SSH negotiation or authentication. `ProxyCommandTransport` provides
bounded direct child-process stdin/stdout composition without shell interpolation and reaps the
child on shutdown or drop. On Windows it suppresses the child's console window and rejects
`.bat`/`.cmd` programs before spawn because Windows would invoke an implicit command shell;
callers can still select `cmd.exe` explicitly.
`ClientConnection::connect` uses async resolution and family-interleaved Happy Eyeballs dialing
with a ten-second DNS-plus-TCP deadline, followed by a separate ten-second SSH handshake deadline.
`connect_with_timeout` sets the same positive duration for each stage. Direct setup enforces the
255-byte host and sixteen-raw-address bounds, returns typed transport or SSH handshake timeout
errors, and closes pending dials or the engine-owned socket on cancellation. The synchronous
system DNS resolver remains outside the cancellation guarantee.
`ClientConnection::connect_via_socks5` and `connect_via_http_connect` compose the existing bounded
proxy handshakes with the concrete async SSH client, preserving proxy rejection and timeout errors.
Route field 8 carries a separate proxy username, paired with the password Credential reference for
SOCKS5 and HTTP CONNECT routes. The shared model validates its scalar text shape, pairing, route
kind, and printable ASCII bounds, with exact canonical and clear/merge vectors. HTTP CONNECT
checks both Basic fields before dialing: each is 1-255 printable ASCII bytes, and the username
cannot contain `:`. SOCKS5 retains its bounded byte-string credential profile. The proxy
handshakes currently use plain TCP and send configured credentials without transport encryption.
`ClientConnection::connect_via_proxy_command` composes a directly spawned, bounded desktop
ProxyCommand with the same async SSH handoff; command arguments are passed without shell
interpolation. Callers supply an SSH handshake timeout, and timeout or cancellation terminates
and reaps the child.
`GatewayTransport` composes the bounded K-6 client-hello frame over an established byte transport,
handling partial writes and typed failures before the SSH engine consumes the stream.
`GatewayTlsClientConfig` builds a TLS 1.3 client with deployment or OS roots and the required
`spl-gw/1` ALPN, and `connect_and_handshake` performs certificate verification, strict ALPN
checking, and the client hello before the SSH version exchange. `ClientConnection::connect_via_gateway`
now composes bounded edge TCP dialing, TLS, the K-6 prelude, and the SSH handshake; the stream-level
`AsyncGatewayTransport` and `connect_via_gateway_stream` remain available when a caller owns the TLS
stream. The direct route applies a bounded timeout to the gateway handshake and maps a stalled edge
to a typed failure.
Software Ed25519, ECDSA P-256/P-384/P-521, and RSA/SHA-2 signers, FIDO2 security-key signer
integration, RFC 4252 `none`, password and keyboard-interactive codecs, certificate validation, and
host-verification callbacks are available. The concrete client
exposes a `none` probe that reports the server's remaining methods, and handles bounded
keyboard-interactive challenge rounds through an asynchronous responder. It receives an owned
checked `KeyboardInteractiveInfoRequest` and returns a future producing a zeroizing
`KeyboardInteractiveResponse`. The adapter awaits one matching reply at a time, preserving prompt
order and echo flags; counts, field sizes and UTF-8 responses are validated before sending answers
to the SSH engine. Waiting for an OTP or PAM prompt leaves the executor and independent SSH
connections available. This replaces the pre-Stable synchronous callback without a wrapper.
It also authenticates with validated OpenSSH user certificates through the
shared signer boundary, checking the requested principal and subject key before dispatch.
The caller supplies the exact expected certificate principal when constructing `UserCertificate`
and separately establishes CA trust. A scoped principal may differ from the SSH login username;
the server authorizes that mapping, for example through OpenSSH's `AuthorizedPrincipalsFile`.
The signature still binds the exact username, complete certificate, subject key and session. RSA
certificates retain their legacy blob type while selecting the requested SHA-2 certificate
algorithm; signing binds the complete certificate and selected hash. `EcdsaSshSigner` selects the
NIST curve from an imported OpenSSH private key, while `P256SshSigner` remains available for
Scoplen's P-256 key type. Authentication rejection reports `partial_success` and
`remaining_methods` in server order, omitting unknown engine methods.
`ClientConnection::server_rsa_sha2_selection` reads the server's `server-sig-algs` once per
connection and reports SHA-512, SHA-256, an advertised SHA-1-only RSA choice, or an undetermined
choice. It never selects SHA-1 or sends an authentication probe. The complete query has a
two-second deadline; success, timeout, engine failure, and cancellation are terminal cached
outcomes. Callers may explicitly try an existing SHA-2 signer when the result is undetermined.
A complete peer rejection, with either value of `partial_success`, leaves the connection usable
for another factor. A signing provider refusal after a server-accepted public-key or user-certificate
offer returns the original signing error and permits password authentication on the same connection.
Dropping keyboard-interactive authentication after dispatch, a responder
failure, an invalid answer, or an uncertain engine exchange closes that authentication connection;
later authentication, channels and forwarding return `ConnectionClosed` locally. A late reply
cannot be reused by another attempt. The consumer owns timeouts/cancellation and creates a fresh
connection after interruption. Local validation failure before dispatch preserves the connection.
The engine may defer observing peer EOF while a reply is pending, so consumers must bound user
input even after a peer disappears; an observed engine shutdown cancels the pending responder.
Until full authentication succeeds,
channel opens and remote-forwarding operations return `NotAuthenticated` locally. Real SSH tests
cover OTP followed by password, wrong factors, premature channel/forwarding operations, and both
RSA certificate hashes. Once authenticated, all five authentication and probe entrypoints return
`AlreadyAuthenticated` locally, preventing a second authentication call from waiting indefinitely;
channels remain usable on the same connection. Concrete password-change support remains incomplete. Agent support
includes bounded Unix-socket and Windows named-pipe streams, Pageant named-pipe compatibility,
identity and signing requests, an `AgentSshSigner` that binds agent signatures to the concrete
public-key authentication session, add/remove/lock/smart-card management, opaque extensions, and
fail-closed forwarding policy.
Generic extensions use RFC 9987 request 27 and named response 29 with raw opaque contents,
including an empty `query` body. Client responses must echo the requested extension name;
empty success 6 is also accepted. Unknown local extensions return failure 5 and failed supported
extensions return failure 28. Forwarded extensions remain refused with ordinary failure without
terminating a healthy channel; session-bind and destination constraints are not implemented.
Framed agent streams, including Pageant named pipes, become unusable after a write, flush, read,
or response-frame failure. The failing exchange returns its original error; later exchanges return
`ChannelUnusable` without I/O. Callers must reconnect before retrying. Local request rejection and
a complete agent `Failure` response leave the stream usable. This does not add a blocking-I/O
deadline or cancellation guarantee.
Concrete async public-key and certificate authentication await `Signer::sign_async`. Its default
calls the existing synchronous signer; custom signers with blocking I/O must override it. The
built-in `AgentSshSigner` runs its complete exchange and response checks on a Tokio blocking task,
so an agent wait does not occupy the SSH executor. Cancelling authentication leaves that task in
progress until the underlying I/O completes or its existing deadline fails; the channel lock
prevents another request from consuming a late response. Agent connection setup remains synchronous.
Bounded RFC 4254 channel codecs cover session and forwarding requests. The engine-independent
`AuthAgentChannel` composes the `auth-agent@openssh.com` channel lifecycle with bounded agent
framing, per-signature forwarding authorization, peer packet limits, and clean/truncated close
outcomes.

Legacy Pageant `WM_COPYDATA` has a bounded, fail-closed protocol adapter with deterministic
mapping names and an injectable platform backend. On Windows, `connect_native_pageant_agent`
uses the native Win32 transport through the pinned Pageant adapter; the safe protocol boundary
still validates every request and response before returning it.

A bounded SFTP v3 packet boundary covers negotiation, core file, directory/path, and metadata
requests and responses, bounded
request correlation, and the OpenSSH `limits@openssh.com`, `posix-rename@openssh.com`,
`statvfs@openssh.com`, `fstatvfs@openssh.com`, `hardlink@openssh.com`, `fsync@openssh.com`,
`lsetstat@openssh.com`, `expand-path@openssh.com`, and `copy-data` extensions, with binary-safe
handles and extension data. A concrete `russh` adapter now owns TCP or caller-supplied stream
handshakes, validates raw keys and host certificates before invoking the trust callback, supports
password authentication, and exposes opaque session and `direct-tcpip` channels with PTY, shell,
exec, window-change, bounded data, EOF, close, and peer-event operations. `ClientConfig` carries
the endpoint name as the default host-certificate principal and reads Unix time when a presented
certificate is verified, including when a configuration is reused after a delay. If the clock
cannot supply Unix time, validation returns `ClientError::HostKeyClock`. An explicit
`HostKeyPolicy::new(principal, now)` retains its caller-supplied fixed validation time. Invalid
certificates are rejected before the trust callback or authentication. `ClientConfig` also carries
the per-Host `HostAlgorithmPolicy` into russh's ordered concrete offers, appending explicitly
enabled legacy algorithms only when supported by the selected engine. A `ClientChannelStream`
can carry a target handshake through a jump host with
`ClientConnection::connect_via_direct_tcpip`; repeating the operation composes arbitrary jump
depth while retaining each parent connection. One connection multiplexes session and forwarding
channels with a configurable simultaneous-channel cap; channel or stream drop releases a slot.
`ClientConfig::with_rekey_limits` configures outgoing SSH payload-byte and elapsed-time limits per
Host; `with_rekey_read_limit` configures the incoming payload threshold independently. Byte limits
are between one byte and one GiB, inclusive; the engine defaults remain one GiB in either direction
and one hour. Counters exclude packet lengths, padding, and authentication tags. The released
`russh` 0.65.0 engine initiates rekey after either threshold or the elapsed deadline, including
while authenticated connections are idle. Completed exchanges reset counters and the deadline;
the event loop owns the timer and stops on disconnect, transport failure, or connection drop.
Retained channel handles and streams cannot keep a dropped connection alive. Explicit disconnect
allows one second for graceful protocol shutdown, then closes the transport if output is blocked.
For an established channel without a terminal exit, open-failure, or close event,
`next_event` reports `ClientError::NetworkLost` only after a confirmed transport I/O failure or
engine keepalive, inactivity, or connection timeout. A normal shell exit, peer SSH disconnect,
local close or disconnect, and an unknown shutdown end the event stream without that retry signal.
`ClientChannel::into_stream` retains confirmed parent network-loss evidence through Jump
composition. After available bytes, a nonempty read at EOF waits at most one second for the
parent's classification and reports confirmed loss as `io::ErrorKind::ConnectionAborted`.
Pending classification and its original deadline survive a cancelled read. Zero-capacity reads
do not establish EOF; once normal EOF has been returned, later parent loss cannot change it.
Previously observed terminal events and local-close intent retain precedence. Write and flush
keep their behavior, and write shutdown remains a half-close. No channel-event reconstruction
or automatic retry is added; independent consumers own their retry policy and acceptance.
Automatic rekey waits until authentication completes, including a pending keyboard-interactive
prompt, then handles an expired elapsed limit without waiting for channel traffic. Full
OpenSSH cipher-dependent default compatibility remains open.
The public `StrictKeyExchange` helper enforces strict first-packet and non-KEX admission only
through each direction's initial `NEWKEYS`. During later rekeys, ordinary transport packets may
interleave with KEX controls, including after one direction completes; the first KEX control in
each direction still has to be `KEXINIT`. Strict negotiation resets each direction's sequence
immediately after every `NEWKEYS`, while non-strict exchanges keep advancing. The helper's public
state-machine tests do not establish behavior of the separate encrypted `russh` engine.
Rekey durations must fit an event-loop deadline. `ClientConfig::with_inactivity_timeout` also
returns a typed result, rejects zero or unrepresentable enabled durations, and accepts `None` to
disable the timeout. Received traffic resets the configured inactivity timer.
`ClientConfig::with_keepalive` configures encrypted `keepalive@openssh.com` probes per Host and
returns a typed configuration result. Probes are disabled by default, with a missed-reply count
of three. Enabled intervals must be positive and representable as an event-loop deadline, and
the count must be greater than zero and less than `usize::MAX`. `None` disables probes regardless
of the count. While awaiting authentication, elapsed keepalive timers are re-armed without busy
polling; probes begin after authentication. Responsive peers preserve the channel; a silent peer
expires the configured connection. This does not implement the separate `ping@openssh.com` extension.
The adapter keeps the engine types out of the public API. A bounded SOCKS4a/SOCKS5 dynamic
listener now composes the handshake with `direct-tcpip`, including cancellation, concurrency
limits, bidirectional forwarding, EOF/close propagation, and protocol failure mapping.
Cancellation interrupts stalled channel sends and bounds the best-effort close wait, so listener
shutdown is not held open by a peer that stops accepting data. Pageant interoperability still
requires a Windows Pageant installation and remains outside the hosted CI
matrix. `SftpChannel`
now composes the bounded v3 handshake and packet framing over an accepted SSH `session` channel
with bounded subsystem failure and truncation mapping; `SftpSession` adds bounded pipelining and
request correlation, negotiates `limits@openssh.com`, caps transfer chunks to the peer's packet,
read, and write limits, and supports resume-by-offset uploads/downloads with progress callbacks
on that channel. Pipelined downloads fill short-read gaps before advancing contiguous progress;
an early EOF for a caller-specified end offset and an empty data response fail instead of
silently returning a partial file.
`SftpSession::upload_from` reads exactly a declared byte length from an async reader at its current
position and writes at a caller-selected remote offset. It never seeks or reads beyond that length;
the byte-slice `upload` entry point shares its bounded pipeline and contiguous progress behavior.
Both in-flight writes and acknowledged writes waiting for an earlier response occupy pipeline
slots. Premature source EOF and source I/O failures preserve their I/O error and isolate the SFTP
session while the parent SSH connection remains usable.
An interrupted or failed exchange that loses request correlation invalidates only its SFTP
session. The failing call retains its original typed error; later operations return
`SessionUnusable` until the caller opens a new SFTP channel on the same authenticated SSH
connection. Local validation and fully correlated file-status rejections leave the session usable.
An in-process SSH peer that stops replenishing one channel's write window exercises cancellation
while `send_request` is still writing: the pending request slot is cleared, the affected SFTP
session becomes unusable, and another SSH session and fresh SFTP channel remain usable on the
parent connection. An independent peer-induced outbound write I/O error remains unverified;
the locked `russh` stream reports a broken write queue when the connection itself ends.
The concrete adapter also forwards bounded environment and signal requests and accepts
server-opened `auth-agent@openssh.com` channels only while a live session on the connection has
explicitly requested agent forwarding. A locally failed or canceled send and session close or drop
revoke that permission; channel EOF alone retains it. A server failure reply is surfaced to the
caller but cannot be correlated with a specific outstanding channel request.
`ForwardedChannel::serve_agent` reassembles russh channel fragments, rechecks the live opt-in,
applies the fail-closed forwarding policy to
identity queries and signatures, and returns bounded agent responses; in-process russh round trips
cover unsolicited opens, revocation, and the concrete lifecycle.
`ClientConnection::take_forwarded_channels` transfers the existing bounded incoming queue once
to a public `ForwardedChannelReceiver`. Its asynchronous `recv` can wait while the parent opens
sessions, SFTP or direct channels. The old `next_forwarded_channel` API remains available until
extraction; after extraction it and repeated extraction return `None` immediately. Receiver
drop discards queued channels and rejects later incoming admission without disconnecting the
parent. The receiver owns no transport lifetime; parent teardown closes it after queued channels
drain in FIFO order. Queue closure does not classify a network failure. The agent-backed signer
also completes the concrete public-key authentication flow
against the in-process russh server. `pwsh ./scripts/ssh-agent-interop.ps1` starts a disposable
OpenSSH server and a real `ssh-agent` in one Alpine container. The `openssh_agent_interop` example
selects an exact raw identity, signs through the agent protocol, and completes pinned-host-key
raw-key and pinned-user-CA certificate authentication with exact command output and exit status
zero. The fixture rejects a missing agent identity, wrong certificate subject or principal, wrong
local CA pin, and a certificate from a CA the server does not trust, then repeats both valid paths
after each rejection. Only public keys and certificates leave the container; the private key stays
inside the disposable container and signatures come from its agent. `socat` bridges the container's
Unix agent socket to a loopback-published TCP port for the cross-platform test runner. This
verifies real OpenSSH agent messages and signing. `pwsh ./scripts/ssh-agent-unix-interop.ps1`
builds the same example with the pinned Rust toolchain in a disposable Linux container, runs it
through the public `connect_unix_agent` connector against the agent socket, and repeats the raw,
certificate, rejection, and healthy-reconnection cases. The container publishes no ports and
mounts the source read-only; its keys, socket, and build outputs are discarded. The fixture's
per-case process timeout bounds a stalled test; it does not add a cancellation deadline to the
production synchronous agent API. `pwsh ./scripts/ssh-agent-forwarded-interop.ps1` builds a
separate disposable Linux fixture with two loopback-only OpenSSH servers and a real source
`ssh-agent`. The public client requests forwarding on the first hop and extracts its incoming
receiver; a server-opened agent channel is served through `ForwardedChannel::serve_agent` and
`AgentServer`. The remote OpenSSH client
authenticates to the second server using the source agent's private key and checks exact command
output and exit zero. Disabled and denied per-signature policies reject authentication without
reaching the source agent's signing operation; a forwarded standard remove-all request receives
failure, and an identity query on the same channel plus subsequent valid connections prove the
source key remains usable. The source key and build artifacts stay inside the disposable
container; its repository mount is read-only, and it publishes no ports. Each case has a process
deadline; this does not establish a production cancellation bound for the synchronous agent API.
`pwsh ./scripts/ssh-agent-windows-interop.ps1` runs only on an isolated Windows GitHub Actions
runner. It uses the real Windows OpenSSH agent service through `connect_windows_agent`, adds one
newly generated Ed25519 test key, and removes that exact key afterward without enumerating or
changing other identities. The `windows_agent_interop` example authenticates to a disposable
in-process SSH server and requires exact command output and exit status zero. Missing identity,
wrong host-key pin, missing agent pipe, and post-removal identity checks are rejection controls,
with valid connections after each earlier failure. Some Windows OpenSSH agent installations reject
bounded-lifetime key additions, so this fixture uses a disposable runner and exact-key
cleanup rather than adding a key to a developer's persistent agent. The per-case process timeout
bounds the fixture, not production synchronous agent I/O. This does not establish Windows OpenSSH
server or native Pageant interoperability; those and the wider matrix remain unverified.

`pwsh ./scripts/ssh-remote-forwarding-interop.ps1` runs the native public client against a
disposable Alpine OpenSSH server. It checks direct Unix-socket forwarding, remote TCP port
allocation, and remote Unix-socket forwarding with exact binary bytes and EOF in both directions.
It verifies server-opened channel metadata, cancellation refusing later connections, Unix-socket
listener reuse, missing-target rejection, and explicit server policy denying all three paths.
Session commands still return exact output and exit zero after forwarding failures. The fixture
publishes SSH only on loopback, retains its private host key inside the container, and removes
its container and sockets after the run. The SSH client does not require local Unix-socket
support; these are sockets on the remote Linux host. Other server and platform combinations
remain part of the broader matrix.

The `openssh_interop` example provides a disposable external-server smoke test when
one host trust pin and one authentication source are supplied. Set either
`SCOPLEN_OPENSSH_HOST_KEY` to the server's OpenSSH public-key line or
`SCOPLEN_OPENSSH_HOST_CA_KEY` to a CA public-key file, and select
`SCOPLEN_OPENSSH_PASSWORD`, `SCOPLEN_OPENSSH_RSA_KEY`,
`SCOPLEN_OPENSSH_ED25519_KEY`, `SCOPLEN_OPENSSH_P256_KEY`, or
`SCOPLEN_OPENSSH_ECDSA_KEY`. The last selects P-256, P-384, or P-521 from the imported key. The
key variables contain paths to unencrypted OpenSSH private keys and are mutually exclusive. The optional
`SCOPLEN_OPENSSH_RSA_HASH=256|512` selects the RSA-SHA2 signature algorithm (default 512).
Optional host, port, and username variables select the test server. It verifies the selected host
trust pin, authentication, exact command output, and exit status zero. Password,
both RSA-SHA2 variants, Ed25519, and ECDSA P-256/P-384/P-521 passed against a disposable Linux
OpenSSH container; wrong credentials and a wrong host key were rejected. The broader interoperability matrix remains
open.
`pwsh ./scripts/ssh-network-loss-interop.ps1` starts a disposable, loopback-only OpenSSH
listener and runs `network_loss_interop` through a controllable TCP relay. It verifies that
established, unclosed channels report `NetworkLost` after socket EOF, socket reset, or keepalive
blackholing, while a completed shell and a locally closed channel end normally. Public
`connect_via_direct_tcpip` connections through one and two Jump hops retain `NetworkLost` after
parent EOF or reset, with exact ready output before the cut. Completed child shells, returned
stream EOF and explicit local parent disconnect do not become retry signals. The fixture removes
its container after the run; these cases do not establish desktop Jump reconnect or complete
the broader interoperability matrix.
`pwsh ./scripts/ssh-rsa-selection-interop.ps1` starts three disposable OpenSSH listeners with
`PubkeyAcceptedAlgorithms` constrained to RSA-SHA2-256, both RSA SHA-2 variants, and legacy
`ssh-rsa`. The `rsa_selection_interop` example verifies the advertised choice on each listener,
then completes RSA public-key authentication and an exact command on the two SHA-2 listeners.
The SHA-1-only case is discovery-only; it does not opt into SHA-1 authentication. The script
removes the disposable container and key file on exit.
`pwsh ./scripts/ssh-host-certificate-interop.ps1` starts disposable OpenSSH listeners for P-384
and P-521 raw host keys and host certificates, including listeners that offer both identities on
the same connection. For each curve it verifies exact authenticated command output and exit status
zero for a pinned raw key, a trusted valid certificate, and the default client's certificate
selection when both are offered. It rejects wrong CA, wrong principal, and expired certificates
with typed errors in both certificate-only and mixed cases, without falling back to the raw key,
then completes a new valid connection after each rejection. The script removes its container on
exit; this is one external OpenSSH fixture, not the complete host-key interoperability matrix.
`pwsh ./scripts/ssh-algorithm-interop.ps1` starts disposable OpenSSH listeners constrained to
Curve25519/AES-CTR, ML-KEM/ChaCha20, and one legacy-only set. The `algorithm_interop` example
verifies a pinned host key, authenticated command, exact output, and exit status for both modern
sets, handshake rejection by the default policy on the legacy set, a working command after per-Host
legacy opt-in, and rejection by another default Host. Pass
`-LegacyCipher 3des-cbc` to constrain the legacy listener to 3DES instead of AES-CBC.
The concrete engine includes 3DES support, but offers it only when that Host explicitly enables
`3des-cbc` through `HostAlgorithmPolicy::with_legacy`. CI checks both constrained ciphers. The
remaining algorithm and platform interoperability matrix is incomplete.
`HostAlgorithmPolicy::prefer_default` can promote one default algorithm for one Host without
removing other defaults or enabling legacy names. `pwsh ./scripts/ssh-modern-algorithm-interop.ps1`
uses 15 disposable, server-constrained OpenSSH listeners to exercise every modern KEX and cipher
implemented by the current concrete engine, both SHA-2 ETM MACs under AES-CTR, and `none` and
delayed `zlib@openssh.com` compression. Each case checks the host-key pin, password authentication,
64 KiB of exact binary command output, exit status zero, and the negotiated algorithms in OpenSSH
DEBUG3 logs in both directions. A wrong host-key pin fails, and a separate default Host continues
to negotiate `none` against a server that also offers delayed compression. `sntrup761x25519-sha512`
and `umac-128-etm@openssh.com` remain unsupported by the current concrete engine; this fixture
does not establish the full server or platform interoperability matrix.
`ssh-algorithm-interop.ps1` also runs `strict_kex_interop`: a pinned-key, password-authenticated OpenSSH command
succeeds, then a local relay inserts a valid `SSH_MSG_IGNORE` before and after the server's first
KEXINIT in separate connections. The strict client rejects both before host-key verification, while a server that does
not advertise strict KEX accepts the same packets. This covers one initial exchange and the
selected modern algorithms. The same script runs `rekey_interop` against three dedicated OpenSSH
listeners for each of AES256-CTR, ChaCha20-Poly1305, and AES256-GCM. DEBUG3 logs verify the exact
cipher and MAC negotiated in both directions. Client and server 32 KiB payload thresholds
separately trigger authenticated rekey;
a one GiB control must not rekey. Each case verifies 128 KiB of exact binary data echoed over one
session channel and a successful exit status. OpenSSH DEBUG3 logs must show post-authentication
KEXINIT and NEWKEYS in both directions, with the first KEXINIT received by the server for a
client-initiated exchange and sent by it for a server-initiated exchange. The control log must
contain neither message after authentication. The same logs must show strict KEX negotiated before
authentication and pair every initial and post-authentication NEWKEYS in both directions with a
nonzero send/read sequence-number reset. The exact authenticated echo after repeated exchanges
checks that the client and OpenSSH remain synchronized; the client's internal sequence counters
are not logged directly. Cipher-dependent OpenSSH defaults and the wider server, platform, and
algorithm matrix remain open.
With a disposable OpenSSH server, `cargo run -p scoplen-ssh --example proxy_command_interop`
exercises a real SSH handshake through a child process's standard streams. Set
`SCOPLEN_OPENSSH_HOST_KEY` to the server's public-key line and `SCOPLEN_OPENSSH_PASSWORD` to the
test account password; optional `SCOPLEN_OPENSSH_HOST`, `SCOPLEN_OPENSSH_PORT`, and
`SCOPLEN_OPENSSH_USER` select the endpoint. The example checks the pinned host key, password
authentication, command output and exit status, wrong-pin rejection, a missing or failed child,
and handshake timeout with child cleanup. It passed from Windows against a disposable Linux
OpenSSH container; Unix hosts and other server implementations remain unverified for this route.
`cargo run -p scoplen-ssh --example jump_chain_interop` verifies two nested `direct-tcpip`
handshakes through an authenticated OpenSSH server with TCP forwarding enabled. Set the same host
key, password, host, port, and user variables, plus `SCOPLEN_OPENSSH_JUMP_TARGET_PORT` to the
server's SSH port as seen from inside the server. It checks the host pin and password at every
hop, session commands on each connection, wrong-pin and closed-target rejection, and parent
connection reuse after the failures. The disposable OpenSSH script below runs this example.

`pwsh ./scripts/ssh-mixed-jump-interop.ps1` checks alternating OpenSSH 9.9p2 and
Dropbear 2024.86 routes with one, two and three jump hosts, starting through either
implementation. Four independent listeners use distinct host keys, usernames and
passwords; only the two ingress ports are published on loopback. Each next hop is
resolved by its SSH parent. Wrong host keys and passwords fail at every position,
closed targets return a channel-open error, and existing parents still execute
their exact identity commands after refusal, canceled nested handshakes and child
disconnect. Targets echo 131,087 binary bytes with an EOF-only trailer and exit zero.
Each connection has only two channel slots, so retaining one child leaves one slot
for probes and exposes leaked slots after failed or canceled setup.
Server-side counters require all twelve canceled handshakes to reach SSH identification
and then close; no SSH or stalled-handshake socket may remain after reverse teardown.
It requires PowerShell 7 and Docker. Successful runs remove owned resources; failed
runs stop their owned container and retain private diagnostics. This fixture does not
complete the authentication, server or platform interoperability matrix.

`pwsh ./scripts/openssh-interop.ps1` provisions a disposable Alpine 3.21 OpenSSH 9.9p2 server;
`pwsh ./scripts/openssh-interop.ps1 -ServerVersion 10.6p2` runs the same checks against the
current OpenSSH 10.6p2 package from Alpine edge. Both paths check the installed package and SSH
banner before connecting, then run the direct SFTP/forwarding, ProxyCommand, SOCKS, and nested-jump
examples. The fixture also tests raw keys and user certificates with Ed25519, ECDSA
P-256/P-384/P-521, RSA-SHA2-256, and RSA-SHA2-512. A
software-generated authenticator fixture tests raw `sk-ssh-ed25519@openssh.com` and
`sk-ecdsa-sha2-nistp256@openssh.com` authentication, including rejection of signatures from the
wrong key, application, or session payload. The same fixture tests user certificates over both
security-key types, with full certificate binding, wrong subject or application, principal,
validity, CA pin, server CA trust, and KRL serial and key-ID rejection paths. Rejection checks cover
wrong passwords, unauthorized keys including P-384/P-521, wrong P-384/P-521 certificate subjects
and principals, wrong local CA pins, and locally valid certificates from a server-untrusted CA. A
separate trusted CA signs three Ed25519
certificates over one key: a KRL rejects one by serial and one by key ID, while an unrevoked
certificate and the same raw public key still authenticate and run the exact command with exit
status zero. OpenSSH enforces the KRL; the client does not load or parse it. The Linux CI workflow
runs the same script on each change; disposable keys and the container are removed afterward.
`pwsh ./scripts/ssh-keyboard-interactive-interop.ps1` uses Alpine 3.21 with pinned
`openssh-server-pam=9.9_p2-r1` and `linux-pam=1.6.1-r1`. It verifies the package versions, banner
and effective configuration, forces PAM keyboard-interactive with password/public-key fallback
disabled, and checks a valid answer, wrong-answer refusal, and a fresh valid connection. Accepted
connections run an exact command and require its exact output and exit status zero. The fixture
uses a disposable `pam_unix` account and removes its container; it does not establish consumer UI
acceptance or every PAM module's behavior. `async_interactive` exercises real encrypted peers on
a single-thread Tokio executor, pending replies, independent connections, ordered rounds, invalid
answers, cancellation, peer disconnect and late replies. Existing authentication wire vectors
remain unchanged because this contract changes scheduling and connection ownership.
`UserCertificate::parse_and_validate` checks the embedded CA signature, certificate role,
principal, validity, and critical options. The caller still decides whether to trust that CA;
the interoperability example compares it with an explicitly pinned CA public key before calling
`authenticate_certificate`. OpenSSH enforces its configured `TrustedUserCAKeys` and KRL; the
client does not parse the KRL. This fixture does not establish physical-token, libfido2,
Windows WebAuthn, other server implementations or platforms, agent-backed certificate, or broader
certificate-revocation coverage.
To run `security_key_interop auth ed25519` or `security_key_interop auth p256` independently,
set `SCOPLEN_OPENSSH_HOST_KEY` to the server's OpenSSH host public-key line and set
`SCOPLEN_OPENSSH_PORT` and `SCOPLEN_OPENSSH_USER`. For certificate authentication, also set
`SCOPLEN_OPENSSH_USER_CERT` to the OpenSSH user-certificate file and
`SCOPLEN_OPENSSH_USER_CA_KEY` to the pinned CA public-key file.
For host-certificate mode, the concrete adapter checks the certificate signature, host principal,
validity, and critical options before the callback checks the CA pin. A disposable
`linuxserver/openssh-server` container with an Ed25519 `HostCertificate` accepted that path and
rejected an unrelated CA pin. Other host-certificate algorithms and servers remain unverified.
The same example also passed against Dropbear 2025.88 from an Alpine 3.23 disposable container:
install `dropbear`, create a `scoplen` user with a single authorized Ed25519 key, generate an
Ed25519 host key with `dropbearkey`, run Dropbear on port 2222, pin its public key, and set
`SCOPLEN_OPENSSH_ED25519_KEY` to the authorized private-key path. A second private key was
rejected. That historical 2025.88 run does not establish its SFTP or forwarding behavior.
`pwsh ./scripts/dropbear-interop.ps1` now runs the same session-command example against disposable
Dropbear 2024.86 in Alpine 3.21 with password authentication and the pinned OpenSSH 9.9p2 SFTP
subsystem, then checks wrong-password and wrong-host-key rejection. It also runs direct TCP and
SOCKS4a/5 forwarding through an allowed listener and a second Dropbear listener with local
forwarding disabled. The internal loopback echo target waits for data from both peers, returns
every binary payload byte, and emits a fixed trailer only after receiving EOF. Direct channels
and SOCKS4a/5 each transfer 131,087 and 196,613 bytes concurrently with that half-close proof.
Closed-target refusal, forwarding prohibition, subsequent exact session commands, and an active
SOCKS connection's cancellation and listener-port release are checked separately.

The shared examples retain their strict OpenSSH banner check by default. The Dropbear script
sets `SCOPLEN_OPENSSH_SFTP_PROFILE=dropbear-2024.86` for the exact pinned Dropbear banner and
requires `SCOPLEN_DROPBEAR_FORWARD_DENIED_PORT` for its negative listener; an unknown profile
does not select a permissive fallback. No original authentication or SFTP check is skipped.
The existing Linux CI job runs this complete script. Successful runs remove their owned
container; failures stop it and retain its logs for diagnosis. Caller environment variables
are restored after either result. Certificates, other Dropbear versions and the
remaining platform/authentication matrix remain separate acceptance work.
The example also passed against OpenSSH 9.7p1 from a disposable Alpine 3.20 container with
Ed25519 and RSA-SHA2-256/512 public-key authentication and a session command; an unauthorized
RSA key was rejected. The container uses `openssh-server`, an unlocked `scoplen` test account,
authorized test public keys, and generated host keys. This adds one older OpenSSH release to the
interop evidence; the remaining version and platform matrix is open.
`pwsh ./scripts/openssh-8-interop.ps1` runs the same public client example against the pinned
OpenSSH 8.8p1 package in a disposable Alpine 3.15 container. It checks the installed package and
SSH banner, then verifies password, Ed25519, and RSA-SHA2-256/512 authentication, exact command
output and exit status, SFTP v3 operations described below, direct TCP forwarding and a two-hop
jump chain, and rejection of a wrong password, unauthorized Ed25519 and RSA keys, an unrelated
host key, and a nested target's wrong host pin. The jump check also verifies that the parent SSH
connections remain usable after a failed nested connection. The same pinned server accepts a
CA-pinned Ed25519 user certificate and rejects a wrong principal, wrong local CA pin,
server-untrusted CA, and serial- or key-ID-revoked certificates in a real KRL. An unrevoked
certificate succeeds before and after the KRL failures. Separate listeners offer both the raw
Ed25519 host key and its certificate; the public client prefers the certificate, accepts the
trusted valid one, and rejects a wrong CA pin, wrong principal, and expired certificate before
authenticating. A fresh valid connection succeeds after each rejection. Docker publishes only
random loopback ports; the container and temporary test identities are removed afterward. This
Windows-hosted Linux-server run does not cover other algorithms, OpenSSH for Windows, or the
remaining interoperability matrix.
For a user certificate, also set `SCOPLEN_OPENSSH_USER_CERT` to its OpenSSH certificate
file and `SCOPLEN_OPENSSH_USER_CA_KEY` to the pinned CA public-key file. The example checks the
certificate signature, principal, validity, critical options, and CA pin before sending it.
Set `SCOPLEN_OPENSSH_USER_PRINCIPAL` when the expected principal differs from the login username.
The OpenSSH 9.9/10.6 fixture includes a scoped-only certificate mapped to a distinct local
username, plus wrong expected principal, subject, local CA pin and local-user mapping refusals.
A disposable `linuxserver/openssh-server` container with `TrustedUserCAKeys` configured accepted
the certificate; a certificate from another CA was rejected by OpenSSH. The automated Alpine
fixture covers Ed25519, ECDSA P-256/P-384/P-521, and both RSA-SHA2 variants, plus server-side KRL
rejection of serial- and key-ID-revoked Ed25519 certificates. Other certificate revocation forms, algorithms,
platforms, and server versions remain unverified.
Set `SCOPLEN_OPENSSH_SFTP=1` for the same example against a disposable server to additionally
exercise SFTP v3 on the authenticated connection. This verifies advertised OpenSSH transfer
limits, a missing-file response with released request state, `statvfs@openssh.com` filesystem
statistics and missing-path rejection, bounded async-reader upload in two parts with an explicit
remote resume offset and unread source tail, resumed download with
progress and byte comparison, `fsync@openssh.com` and `fstatvfs@openssh.com` on the open upload
handle, rejection of both requests after closing that handle without retaining request state,
standard SFTP v3 `FSTAT` reporting the uploaded file's exact size on the open handle and rejecting
the closed handle without retaining request state, standard `FSETSTAT` growing and restoring its
size on the open handle and rejecting the closed handle without changing the file, standard
`SETSTAT` growing and truncating the file by path with its timestamp and size checked through
`STAT`, missing-path rejection, request-slot release, and subsequent session use, and
`hardlink@openssh.com` success with identical
linked bytes, missing-source and existing-destination
rejection, plus `posix-rename@openssh.com` missing-source rejection, a rename preserving file bytes,
replacement of an existing destination with different contents, `expand-path@openssh.com` returning
an absolute path to the existing file with matching bytes and an absolute path for a missing file
(whose subsequent open fails), and `copy-data` between open handles with source and destination
offsets, byte comparison, invalid-source and closed-destination rejection, request-slot release,
and cleanup of the unique remote paths. It also verifies `lsetstat@openssh.com` on a file and a
symbolic link: the link's changed timestamp is visible through `LSTAT` while `STAT` shows the
target's timestamp unchanged. A missing path is rejected, request slots are released, and the
temporary link is removed.
The 8.8p1 fixture sets `SCOPLEN_OPENSSH_SFTP_PROFILE=8.8p1` for the shared example. It requires
the same advertised `limits`, `statvfs`, `fstatvfs`, `fsync`, `hardlink`, `posix-rename`,
`expand-path`, and `lsetstat` extensions and their success and failure checks. OpenSSH 8.8p1 does
not advertise `copy-data`; the fixture checks its explicit unsupported status and released request
slot. The 9.9p2 and 10.6p2 fixtures continue to require and exercise `copy-data`.
The link setup follows OpenSSH's reversed `SYMLINK` wire order relative to the SFTP v3 draft.
It also checks `READLINK` returns the exact target bytes, rejects a missing link and the removed
link, and releases each request slot. The authenticated in-process server exercises the SFTP v3
draft's `SYMLINK` argument order; the external OpenSSH run exercises its reversed wire order.
The same run verifies `REALPATH` resolves the current directory and normalizes both an existing
file's `./` path and a missing final component to the expected absolute bytes. Resolving through a
regular file fails, and every request slot is released; the authenticated in-process server covers
those success and failure responses too.
The standard SFTP v3 `RENAME` request separately checks missing-source rejection, refusal to
replace an existing file, byte-preserving moves in both directions, request-slot release, and
cleanup. The authenticated in-process server covers the same lifecycle.
The transfer uses 100,000 bytes cycling through every byte value. Four pipelined writes to a
read-only handle must return a remote status failure and leave that SFTP session unusable. A
fresh SFTP channel reads the unchanged file, and an independent SSH session still opens on the
same authenticated connection.
The 9.9p2 script also sets `SCOPLEN_OPENSSH_SHARED_CONNECTION=1` for one separate run of the
same example. One authenticated connection keeps a raw PTY terminal, an SFTP session, and a
`direct-tcpip` forwarding channel open together. The forward carries another authenticated SSH
session to the same disposable peer. During the existing binary SFTP workflow, both live sessions
exchange exact bytes. They still work after the failed-pipeline SFTP session is replaced and after
a separate SFTP channel is deliberately dropped with one outstanding
request. A new SFTP channel receives its own response, and the four-channel limit is reached and
released before the connection disconnects. The deliberate drop checks local close isolation; it
does not simulate an arbitrary server-side SFTP failure or establish client connection ownership.
The same SFTP run creates a unique directory and file, reads directory entries until EOF, rejects
a missing directory, a nonempty directory removal, and a read from a closed directory handle,
then removes both paths and checks that the directory is gone. Each response releases its request
slot.
The earlier SFTP paths passed against a disposable `linuxserver/openssh-server` container; the
directory lifecycle also passed against disposable Alpine OpenSSH 9.9p2. Other SFTP operations,
server implementations, and platforms remain unverified.
Set `SCOPLEN_OPENSSH_FORWARD=1` to verify an RFC 4254 `direct-tcpip` channel to the disposable
server's own SSH listener at `127.0.0.1:2222`, then a refused connection to port 1 and a fresh
session open. The `linuxserver/openssh-server` image disables TCP forwarding by default; this
smoke test passed after setting `AllowTcpForwarding yes` in the disposable container's
`/config/sshd/sshd_config` and reloading its SSH listener. Other forwarding directions,
targets, servers, and platforms remain unverified.
With the same disposable server and forwarding setting, run
`cargo run -p scoplen-ssh --example dynamic_socks_interop` using the host-key and password
environment variables above. The example binds a local dynamic listener and verifies concurrent
SOCKS5 and SOCKS4a routes to the server's SSH listener, refusal and closure for a closed target,
a fresh forwarded connection and session command on the same authenticated SSH connection, and
listener cancellation releasing its local port. It passed from Windows against a disposable Linux
OpenSSH container; other host platforms, destinations, and server implementations remain
unverified for this route. The disposable OpenSSH CI script above also runs this example.
The `scoplen-api` crate exposes the K-3 error-code registry, RFC 9457 problem details, and device
challenge, signed-device request, native/browser refresh request, and token response JSON codecs,
plus K-4 session, change-feed,
write-batch, bounded conflict problem, acknowledgement, snapshot, version-history, content-free
notification, notification WebSocket opening context, first-message authentication and ready
acknowledgement, account key-bundle, shared-vault creation, key retrieval, epoch-publication,
member-addition, and epoch-retirement response codecs. The K-3 messages use JSON and the K-4
messages use deterministic CBOR. K-5/K-6 includes bounded gateway-ticket issuance JSON
messages, an ordered edge-address response, and the `gateway.invalid_request` problem code. The
bounded D-88 user-certificate issuance request codec accepts exactly one ordered Host or HostGroup
selector, a canonical raw SSH public key, a preserved SSH username, and an integer TTL. Its
`certificate.invalid_request` 400/413 problem vectors are published. The D-90 response codec
accepts a bounded 201 certificate Resource with exact ETag and no-cache headers, a canonical
OpenSSH user-certificate line, and a separate request-subject comparison. Parsing does not verify
the certificate signature, CA trust, current validity, requested scope, policy, or revocation;
the SSH consumer must check these before use. Issuance, authorization, and durable idempotency
belong to the server.
The D-99 current-account `AccountProfile` codec accepts a complete 4 KiB Resource response with
required `data.email` as a preserved bounded string or JSON null. It rejects missing email,
duplicate names at every depth, invalid Resource metadata, and mismatched ETag or cache headers.
The Cedar `Account.email` attribute is optional; policies reading it must use a `has` guard.
The D-126 `OrganizationAuthorizer` binds custom policies to one Organization and combines
them with immutable tenant guards and explicit role policies. Its trusted context selects the
verified Account, current Membership and server time; roles come only from that Membership.
It revalidates requests and the complete hydrated entity graph against the canonical schema,
rejects inactive identities, foreign owners/references, wrong-device and substituted action
context, and fails closed on every evaluation error even alongside a permissive policy.
`view_inventory` covers Host, HostGroup, GatewayNetwork, AccessProfile, Route, TrustRecord and
Snippet independently. Members need explicit scoped read/access policies; a global Group named
`owner` or `member` confers no role. Direct Hosts omit `gateway_network`; optional email and
TrustRecord Host references also use absence. Public role/action and negative-binding fixtures
live in `crates/scoplen-api/tests/fixtures/tenant-authorization.json`.
This is a breaking pre-Stable K-5 schema/context and role change, not a new HTTP wire contract.
The consumer must load current trusted policies, identities and membership transactionally,
combine inventory read permission with the operation's permission, check current enrolled
devices, approval routing and requester eligibility, and recheck at commit and delivery.
It must scope the graph to one Organization and hydrate every referenced entity. A returned
Allow is for one action and supplied snapshot; it is not durable authorization evidence.
These contracts do not authenticate the account or verify an address. The production GET route and
email enrollment remain server work.

`scoplen-crypto` also signs and statelessly verifies D-100 enrolled-device access tokens as bounded
Ed25519 compact JWS values. The `spl-device-access+jwt` profile uses its own trusted issuer and
configured keyring, an exact 600-second lifetime, complete ordered organization and SSO snapshots,
bounded scopes, and a thumbprint computed from the verified device signing public key at issuance.
Public signed and rejection vectors are in `vectors/device-access-token.json`. Consumers still own
current-state checks, DPoP proof and replay verification, and route authorization; the K-3 JSON
response continues to treat the token as opaque.

`scoplen-api::auth` publishes D-107's `DeviceAccessScope`, `INITIAL_DEVICE_ACCESS_SCOPE`,
and `DeviceAccessOperation`. Initial first-party device issuance uses exactly
`access-requests:decide access-requests:read access-requests:write account:read audit:read auth-drafts:manage ca:read ca:write certificates:issue inventory:read inventory:write keys:read keys:write orgs:create orgs:read orgs:write policies:read policies:write sync:read sync:write teams:join teams:manage`. Refresh may preserve or narrow its
recorded ceiling, never widen it. The operation registry requires router-owned canonical
methods and route templates. Unknown protected routes fail closed for this device profile.
`accepted_scopes()` exposes exact any-of scope alternatives and `has_accepted_scope()` checks
their presence. Invitation read accepts team administration or recipient scope; member removal
accepts administration or self-leave scope. Current role/recipient/self checks remain mandatory.
Notification route lookup accepts both the classic `GET` and HTTP/2 extended `CONNECT` at
exactly `/sync/v1/notify`, each requiring `sync:read`. Its canonical `http_method()` remains
`GET`; consumers bind the DPoP target to the actual opening method reported in the context,
using the HTTPS target without query or fragment. Method, path and query aliases remain unmapped.
Unknown syntactically valid JWT scopes still parse but grant no registered rights. Scope
membership is exact, with no wildcard, prefix, role, or implied read-from-write matches.
Consumers check signatures, DPoP, replay, and current account/device state before scope, then
check membership, vault kind, signatures, SSO, and operation policy as applicable. Missing
scope is `403 policy.denied`, `changed=false`, `retryable=false`, without resource disclosure.
Notification authentication, subscriptions, and delivery all retain their scope check. The
registry does not authorize browser, operator, or service-principal profiles; scope checks
alone do not authorize any request. Public mappings and rejection cases are in
`vectors/auth-scopes.json`.

The gateway-ticket issuance codecs validate syntax and size; their ticket field remains opaque.
`scoplen-crypto` signs and statelessly verifies the D-96 dedicated Ed25519 gateway-ticket profile with a trusted
issuer and ticket-only keyring, exact 60-second validity, UUIDv7 claims, and DPoP-key and SSH-key
hashes. It checks fallible signer output and redacts ticket diagnostics. Consumers still own
authenticated issuance, authorization, SSH-key use, and atomic single-use consumption. The D-97
raw-TLS proof uses a separate `spl-gw-proof+jwt` ES256 profile, signs the exact ticket hash, and
requires the verified ticket's device-key thumbprint and 60-second window. The shared verifier
checks ticket and proof together; edge adoption, current policy, and replay storage remain
consumer work. K-6 also includes
the bounded gateway client-hello frame (`ticket` and `dpop_proof`) with a published vector and
failure-path coverage. OpenAPI
resources now have an authored OpenAPI 3.1 document at `crates/scoplen-api/openapi/v1.yaml`,
generated Rust envelope/query types, and the local `@scoplen/api` TypeScript package surface.
The control-plane and shared `ProblemDetails` Rust paths use the same validated eight-field
JSON/CBOR error type. The OpenAPI schema and generated TypeScript declaration require `type`,
`title`, `status`, `detail`, `instance`, `code`, `changed`, and `retryable`; decoders accept unknown
response fields and syntactically valid future error codes.
`ProblemDetails::from_json` checks the caller's endpoint byte budget before parsing and rejects
invalid UTF-8, a BOM, trailing JSON and duplicate names recursively, including ignored extension
objects. D-128 callers use its existing 4,096-byte bound; this adds no global response-size cap.
Consumers separately verify HTTP status, content type and required cache headers before using
the problem's recovery flags.

The six successful K-4 key-management mutation responses expose request/path-aware validators:
vault creation, epoch publication and retirement, member addition and removal, and account-key
PUT. Callers validate the echoed id, epoch, account, or revision against the original request or
typed path value before applying local metadata. These checks do not establish authorization,
cryptographic validity, or durable server mutation; response CBOR and additive extensions are
unchanged.

`SyncAckResponse::validate_for_request` checks that a decoded acknowledgement returns at least
the cursor sent. A higher stored maximum is valid when another acknowledgement has already
advanced it. Call this before applying acknowledgement metadata locally; the check does not
establish the current vault sequence or server persistence. Existing CBOR bytes remain valid.

`SyncChangesQuery::from_query` rejects raw change-feed and snapshot queries longer than 37 bytes
before parsing; canonical `after` and `limit` values fit within that bound in either order.
`SyncAckRequest::from_cbor` rejects complete request bodies longer than the 17-byte maximum for
the exact `{cursor: uint}` map before CBOR parsing. These checks retain the existing valid wire
shapes and return the shared invalid-input error; HTTP consumers must bound collection as well.

The K-4 session request codec caps its complete CBOR body at 4,096 bytes. Session responses use a
4 MiB default complete-body budget; `SyncSessionResponse` also provides
`validate_with_body_limit`, `to_cbor_with_body_limit`, and `from_cbor_with_body_limit` for a positive
caller-selected budget. Encoders preflight exact bytes before copying version strings or vaults;
decoders reject over-budget input, including ignored extensions, before CBOR parsing. Choose the
response budget from local policy, not the advertised vault quota. A rejected response must not
replace the consumer's current vault list, and HTTP consumers must also bound decompressed bytes
while collecting the response.

D-137 Organization descriptors require `organization: Some(OrganizationVaultContext)` with
the durable owner and a positive `view_revision`; other kinds use `None` and retain their bytes.
`SyncOrganizationViewQuery` and `SyncOrganizationViewResponse` implement the complete `/view`
page with explicit read budgets, live K-1 payload/id checks and source/revision/query correlation.
`SyncOrganizationAckRequest`/`Response` carry the separate revision-bound progress. Notification
events add `OrganizationViewChanged` and an id-free `MembershipsChanged`; their known fields are
rejected in other protocol states. These codecs do not authorize requests, stage/publish local
views or implement server revision transactions. Consumers own those behaviors and the required
periodic full refresh. Personal/Shared session, notification and acknowledgement bytes stay unchanged.

Change-feed, snapshot, and version-history responses accept an explicit `SyncReadLimits` profile
through their `*_with_limits` methods, including query/path-aware validators. The independent
default read budgets are 260 KiB per opaque payload and 266,295,039 bytes for the complete CBOR
body. Select positive budgets from trusted local policy; retained payloads may exceed the current
write limit. Decoders reject over-budget complete input, including ignored extensions, before CBOR
parsing. Encoders check exact encoded size before copying payloads. HTTP consumers must also bound
decompressed bytes while collecting the response; a codec check alone cannot limit that allocation.

Atomic write exchanges accept an explicit `SyncWriteLimits` profile in their `*_with_limits`
methods. Select positive envelope, object-count, and encoded batch-byte budgets from trusted
configuration or acceptable session values; an announcement does not authorize an allocation.
Requests, assignments, conflicts, and their request-aware validators use the same profile.
Defaults remain 260 KiB, 500 objects, and 4 MiB; the complete conflict cap stays fixed at 128 MiB.
The request encoder checks its exact size before copying payloads, and decoders check complete
body limits before CBOR parsing. `vectors/sync-write-limits.json` publishes exact CBOR hex and
explicit profiles with `accept`/`reject` outcomes. Tests also round-trip 501-entry exchanges and
requests above 4 MiB. Storage/router adoption remains separate.

The K-3 authentication boundary now validates strict, bounded challenge and signed-device JSON
requests, canonical HTTPS origins, and the exact domain-separated P-256 signature input. The
shared `validate_server_origin` entrypoint applies the same canonical-origin rules to trusted
deployment configuration without constructing a challenge or accepting request headers. The
native refresh body requires one opaque token (at most 2,048 UTF-8 bytes); the browser body is
exactly `{}` with its HttpOnly refresh cookie supplied by the browser. Both JSON bodies are capped
at 4,096 encoded bytes. The browser response omits and rejects any `refresh_token` field while
retaining unrelated response extensions. OpenAPI and generated TypeScript types describe all three
authentication paths, including the DPoP-only refresh operation and distinct browser response.
Callers pass the returned bytes to the fallible K-2 `DeviceSigner::sign` boundary and propagate
signer failures, including hardware-device failures. `scoplen-crypto` also constructs and verifies
bounded ES256 DPoP proofs through `DpopTarget`, `DpopToken`, and `DpopProof`. Targets combine a
trusted canonical HTTPS origin with the router's canonical absolute path; protected proofs bind an
ASCII access token with `ath`, while refresh proofs omit it. Verification returns a JWK thumbprint,
proof identifier, creation time, and last accepted second. It checks the signature, request,
key/token binding, nonce, and 60-second past/future window, but does not authorize or prevent replay.
`DpopProof::verify` requires an independently trusted expected key thumbprint.
`verify_presented_key` applies the same proof checks and returns the verified presented-key
thumbprint for an initial Operator ceremony before a binding exists, or for a consumer that
independently enforces the binding. Presented-key possession establishes no account identity,
credential ownership, or route authority; it cannot replace an existing trusted key binding.
Consumers must atomically claim `(jkt, jti)` across instances through the inclusive acceptance
boundary before authorizing or rotating credentials. The published RFC 9449 vector exercises a
signature and token hash from an independent source.
Challenge storage, credential verification, and token issuance are server responsibilities; this
library does not implement a production authentication service. Origin and cookie handling,
atomic refresh rotation, and reuse detection remain server responsibilities.

`ObjectEnvelope::verify_signature` checks an opaque encrypted object's version, epoch,
identifiers, ciphertext/tag size, and certified device signature against trusted vault/object
ids without decrypting it. `decrypt` uses the same verification path. Servers must separately
check current device and vault write authority in their mutation transaction; this check
does not validate the plaintext or grant permission to write.
For D-110, public JSON and independently encoded CBOR problem vectors retain
`503 sync.storage_unavailable` for both known precommit rollback (`changed: false`,
`retryable: true`) and an uncertain object-write or acknowledgement commit (`changed: true`,
`retryable: false`). An uncertain result does not establish success or permit automatic batch
replay: clients retain edits and keys, then pull and reconcile before another write. A confirmed
acknowledgement no-op has no business-state mutation. The generic problem codec does not infer
transaction state or enforce endpoint-specific flag combinations; storage adapters and consumers
remain responsible for those decisions.
For D-115, account-key PUT problem vectors retain the same code and flags for confirmed unchanged
failure and an uncertain new-update commit. Clients keep their local keys and exact signed pending
request, then retrieve and verify the current bundle. Its revision and device-specific projection
cannot establish exact replay because GET omits the other wraps and PUT signature. A subsequent
explicit recovery sends the retained bytes with fresh DPoP and current authorization: a stored
revision needs complete exact comparison, while a still-next revision needs every new-update
transaction check and a confirmed commit. Only a successful response bound to that request
confirms publication. A newer revision requires verified reconciliation; the error never permits
automatic replay, local identity replacement or a newly signed plan. Storage adapters must
recheck the original identity/proof-key binding and current authority inside the account
transaction, including for exact replay; the latter makes no second business audit and does not
reverify stored bytes against a later signing root. Signature/recipient validation, revision CAS,
projected response bounds, audit and serialization with Account admission remain consumer duties. These
shared codecs do not implement account-root rotation, device revocation or a transaction store.
`AuthTokenResponse` redacts both opaque tokens in debug output while retaining token type and
lifetimes for diagnostics.
For D-106, `auth::AuthRateLimitHeaders` supplies the separate `"authentication"` response
profile with a 1..300-second retry delay. `AuthJwk` and `AuthJwks` encode and decode public
Ed25519 discovery documents, limited to 4,096 complete UTF-8 bytes and one or two distinct key
identifiers. The reader checks canonical unpadded base64url, exact public fields, recursively
duplicate JSON names, and private `d` presence of any type on a key entry. It accepts unordered
keys and non-private extensions; the writer sorts by `kid` and writes `kty`, `crv`, `x`, `kid`,
`alg`, and `use` in order. This document codec performs no network fetch and does not establish
issuer or keyring trust. OpenAPI declares the root `/.well-known/jwks.json` operation separately
from `/api/v1`, no-store authentication responses, bounded admission headers, consumed-nonce
and refresh-reuse denials, and known rollback versus unknown-commit recovery. Refresh families
expire absolutely 30 days after initial authentication or browser bootstrap; rotation reports
the remaining positive whole seconds without extending expiry. The public reader continues
accepting any positive lifetime. Durable admission, nonce consumption, key rotation, and
refresh transactions remain server responsibilities.

The D-111 `operator_auth` module provides four bounded byte-oriented request codecs and
three public registration/login result codecs for the independent deployment Operator.
Requests reject unknown fields, recursive duplicate names, noncanonical UUIDv7/base64url,
and complete-body or decoded-byte overflow. Embedded client-data JSON, attestation CBOR,
authenticator data and DER signatures remain opaque: lexical success does not authenticate
a passkey. Live bound finish consumption and verification belong to the maintained server
WebAuthn verifier. Options enforce discoverable resident credentials, ES256, required user
verification, no attestation and bounded saved challenge/expiry projections; response extensions
are ignored after recursive duplicate checks. Setup finish returns only `operator_id`, never
a session. Login reuses `BrowserAuthTokenResponse` and the browser refresh cookie profile.
OpenAPI exposes the four POSTs, independent root `/.well-known/operator-jwks.json` using
`AuthJwks`, authentication admission/recovery errors, and no-store/no-cache/no-referrer headers.
The existing Operator scope codec retains `personal-invitation:issue` as a reserved legacy
encoding. D-125 retires its former Personal invitation business mapping and the Cedar
`issuePersonalInvitation` action; the Organization authorizer accepts no deployment action
and grants no Operator rights. Consumers must not mount the retired business operation from
that legacy registry entry. `vectors/operator-auth.json` and named `api_json` seeds cover
the public wire independently, including malformed embedded bytes and complete-body limits.
The shared UUID dependency is pinned to 1.28.0 to satisfy the maintained WebAuthn verifier's
compatible UUID requirement, preserving existing canonical UUIDv7 identities and vectors.

D-124 adds strict 256-byte `OperatorLogoutRequest`/`OperatorLogoutResponse` codecs for
`POST /api/v1/auth/operator/logout`: exactly `{}` and `{"revoked":true}`, with no identity,
token or cookie carriage. The operation registry now returns an explicit
`OperatorAccessRequirement`, distinguishing a scope-required business action from authenticated
self-session termination. This replaces the pre-Stable `required_scope` API without a shim;
the issued scope and JWT bytes are unchanged. Consumers verify the unexpired Operator token,
token-bound DPoP, exact Origin, replay and current durable family/identity state, including an
eligible already-revoked confirmation. They never read or change the refresh cookie here.
The single-family `operator_logout_reference` test peer scripts current-binding denial,
proof-id replay, known rollback, both unknown commit outcomes and lost responses. It returns
only logout confirmation and is not production authentication, auditing or storage. Logout's
unknown revocation commit is explicitly retryable with a fresh proof while eligible; existing
login/refresh uncertainty remains non-retryable. Independent vectors and parser bounds are
regenerated or checked with `node scripts/generate-operator-logout-vectors.mjs [--check]`.

`SyncNotificationAuth` also redacts its token and proof in debug output. Its deterministic CBOR
codec enforces the 4 KiB token, 8 KiB proof, and 16 KiB complete-message bounds and compact-JWS
lexical form; it does not verify a JWT, DPoP claims, device state, proof replay, or the WebSocket
lifecycle. Notification context and ready readers accept unknown response extensions but reject
fields from other known notification message types.
Challenge timestamps use the K-3 pre-Stable UTC profile: uppercase `T` and `Z`, optional fractional
seconds, and seconds from `00` through `59` without leap-second labels.
The internal `spl.gateway.v1.Control` and `spl.agent.v1.Agent` protobuf source contracts are
also checked in under `crates/scoplen-api/proto`. The built-in Cedar schema and role policies are
parsed and strictly validated in the API crate's tests. The API crate now generates bounded Rust
message bindings and publishes the internal descriptor set, plus deterministic TypeScript message,
oneof, enum, and service metadata bindings at `@scoplen/api/proto`. `ControlService` and
`AgentService` provide bounded concrete implementations for the internal gateway and host-agent
RPCs, with cursor-based event streams, liveness responses, audit/configuration counters, and
registration/enrollment responses. `server_tls_config` requires client certificates signed by the
configured CA, while `client_tls_config` configures the matching CA, client identity, and bounded
server name; an in-process test proves an authenticated client succeeds and a client without an
identity is rejected. The services are deliberately in-memory wiring primitives; durable policy,
identity, and audit storage remain owned by the server application.

## Repository shape

`scoplen-crypto` implements D-127's fixed password bootstrap profile through
`PasswordSecrets::create`, `PasswordKdfContext::derive`, `PasswordArkWrap`, and
`PasswordBootstrapContext::derive_and_open`. New credentials generate their salt internally;
every seal generates a new nonce. The KEK stays private to the shared crypto implementation.
The combined opener validates artifacts before allocating Argon2's fixed 64 MiB workspace,
authenticates the ARK, and requires both D108 Account private artifacts to reconstruct the
expected public roots. The exact 73-byte envelope binds canonical origin/username, UUIDv7
Account/Personal vault ids, both roots, positive credential generation, profile and salt.

Application-owned raw/NFC/partial buffers, Argon2 blocks, intermediate material, explicit PRK,
AuthSecret, KEK and temporary ARK use zeroizing storage. Unicode normalization uses the maintained
Unicode 17 implementation; its private iterator scratch, upstream cryptographic temporaries,
compiler/register copies and OS-managed copies are not guaranteed erased. This is a TLS
password-equivalent authentication secret with a SHA-256 verifier, not a PAKE. A self-consistent
bootstrap does not prove current generation or authorize device admission. Registration/login
transport, freshness, atomic credential lifecycle and production Account login remain consumer
work under the separate D-128 contract; this crypto boundary does not implement that transport.

Synthetic normalization and intermediate/envelope known answers are independently produced in
`vectors/password-bootstrap.json` using Node's Argon2id, HMAC and ChaCha20-Poly1305 implementations
with a test-only HChaCha20 adapter checked against its published block answer. The producer also
checks RFC 9106's Argon2id-v19 answer. Run
`node scripts/generate-password-bootstrap-vectors.mjs [--check]` with Node 24.7 or later and
Unicode 17.0 tables. The Rust build checks its Unicode version at compile time. Password parser
fuzzing normalizes bounded input and checks metadata/artifact decoders without invoking Argon2.

The Cargo workspace contains `scoplen-ssh`, `scoplen-model`, `scoplen-crypto`, `scoplen-api`,
`scoplen-browser` and `scoplen-test-vectors`. The thin browser adapter reuses shared password,
invitation and strict simple-rule implementations; its pinned WASM build, local consumer
package and real-browser checks are documented in
[crates/scoplen-browser/README.md](crates/scoplen-browser/README.md). It derives only AuthSecret
and does not open Personal material or supply browser authentication/HTTP integration.
`scoplen-api` keeps internal gRPC transport enabled by default through `internal-grpc`; browser
dependencies disable this feature without replacing the shared Cedar validator.
K-1 vectors are in `vectors/baseline.json`; K-2 cryptographic vectors are
in `vectors/crypto.json`. D-128/D-152 native entry/protected-map/signature vectors are in
`vectors/account-admission.json`, independently produced by
`node scripts/generate-account-admission-vectors.mjs [--check]`. The Node producer verifies
and retains a prior ECDSA proof for deterministic regeneration. Run its corresponding Node test
to check retained proofs, generation/intent separation and exact raw-seed drift. Ciphertext fixtures establish
public format/signature boundaries; they do not establish successful private-key opening.
The published K-3 auth and API problem, sync session, change-feed, and
remaining K-4 message vectors are in `vectors/api-auth.json`, `vectors/auth-admission.json`,
`vectors/auth-scopes.json`, `vectors/api-dpop.json`, `vectors/api-problem.json`,
`vectors/sync-session.json`, `vectors/sync-session-limits.json`, `vectors/sync-changes.json`, `vectors/sync-messages.json`,
`vectors/sync-read-limits.json`,
`vectors/sync-notifications.json`, `vectors/sync-notification-auth.json`, `vectors/sync-keys.json`,
`vectors/sync-keys-failures.json`,
`vectors/sync-vaults.json`, `vectors/sync-vault-keys.json`, `vectors/sync-vault-epochs.json`,
`vectors/sync-vault-members.json`, `vectors/gateway.json`, `vectors/gateway-ticket-issuance.json`,
`vectors/certificate-issuance-request.json`, `vectors/certificate-issuance-response.json`,
`vectors/account-profile.json`, `vectors/account-devices.json` and `vectors/account-admission.json`.
The shared loader is usable by both workstreams.

## Development

`crates/scoplen-api/openapi/v1.yaml` is the authored HTTP contract. The repository generator
emits checked-in TypeScript under `crates/scoplen-api/openapi/`. Console consumers sync
`types.ts` and build private `@scoplen/browser` WASM from the same exact published
source pin. [Browser build and provenance](crates/scoplen-browser/README.md)

Rust 1.99.0 is pinned in `rust-toolchain.toml` and is the minimum supported version, aligned with
the other implementation repositories. The Pageant dependency remains patched locally for its
bounded native WM_COPYDATA mapping and current-thread query names required by K-7.
The `ssh-key` dependency uses the runtime source in `vendor/ssh-key` to accept valid short
ECDSA private scalars in OpenSSH files. Its provenance, narrow patch and removal condition are
recorded in [vendor/ssh-key/PATCHES.md](vendor/ssh-key/PATCHES.md). A consumer using these crates
must apply the same `ssh-key` patch in its own Cargo workspace; dependency patches do not propagate.

The age dependency's translation proc macros still use the unmaintained `basic-toml` and
`proc-macro-error2` build dependencies. Their maintenance advisories report no vulnerability;
`deny.toml` records these two explicit compile-time exceptions until age replaces them.

```text
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets --all-features -- -D warnings
node scripts/generate-openssh-import-vectors.mjs --check
node --test scripts/generate-openssh-import-vectors.test.mjs scripts/openssh-import-interop.test.mjs
node scripts/portable-age-interop.mjs
node crates/scoplen-api/openapi/generate.mjs --check
node --test crates/scoplen-api/openapi/generate-operator.test.mjs
node scripts/generate-operator-logout-vectors.mjs --check
node --test scripts/generate-operator-logout-vectors.test.mjs
node scripts/generate-password-bootstrap-vectors.mjs --check
node --test scripts/generate-password-bootstrap-vectors.test.mjs
node scripts/generate-organization-vectors.mjs --check
node --test scripts/generate-organization-vectors.test.mjs
node --test crates/scoplen-api/openapi/generate-organizations.test.mjs
node scripts/generate-group-policy-vectors.mjs --check
node --test scripts/generate-group-policy-vectors.test.mjs
node --test crates/scoplen-api/openapi/generate-group-policy.test.mjs
node scripts/generate-inventory-vectors.mjs --check
node --test scripts/generate-inventory-vectors.test.mjs
node --test crates/scoplen-api/openapi/generate-inventory.test.mjs
node scripts/generate-account-browser-vectors.mjs --check
node scripts/generate-audit-vectors.mjs --check
node --test scripts/generate-audit-vectors.test.mjs crates/scoplen-api/openapi/generate-audit.test.mjs
npm exec --yes --package typescript@5.9.3 -- tsc --strict --noEmit --target es2022 --module esnext --moduleResolution bundler crates/scoplen-api/openapi/audit.types.test.ts
node --test crates/scoplen-api/openapi/generate-account-browser.test.mjs
node scripts/generate-user-ca-krl-vectors.mjs --check
node scripts/generate-certificate-problem-vectors.mjs --check
node --test scripts/generate-user-ca-krl-vectors.test.mjs scripts/user-ca-krl-openssh.test.mjs scripts/generate-certificate-problem-vectors.test.mjs
npm exec --yes --package typescript@5.9.3 -- tsc --strict --noEmit --target es2022 --module esnext --moduleResolution bundler crates/scoplen-api/openapi/user-ca-krl.types.test.ts
npm exec --yes --package typescript@5.9.3 -- tsc --strict --noEmit --target es2022 --module esnext --moduleResolution bundler crates/scoplen-api/openapi/account-browser.types.test.ts
```

The OpenAPI generator checks the authored error and authentication schemas and detects drift in
the generated path list and TypeScript declarations. Run it without `--check` to regenerate those sections;
the Rust CI matrix runs the drift check on every supported desktop runner.
The pinned TypeScript check exercises browser-session fields through the public export,
including required-field and native-credential refusals.

For a paired same-host comparison with OpenSSH under the two required S4 ciphers, run
`pwsh ./scripts/ssh-throughput.ps1`. Each cipher fails the command when its measured median
throughput is below 80% of OpenSSH's on this host. The setup, measurement method, local results,
and release-evidence limits are in [docs/ssh-throughput.md](docs/ssh-throughput.md).

For diagnostic one-byte SSH echo latency comparisons against direct `russh` and a disposable
OpenSSH server/client pair, run `pwsh ./scripts/ssh-keystroke-latency.ps1`. The local engine
comparison runs with `cargo run --locked --release -p scoplen-ssh --example keystroke_latency`.
The methods and limits are in [docs/ssh-keystroke-latency.md](docs/ssh-keystroke-latency.md).

The tracked `fuzz/corpus/<target>/seed-*` files provide synthetic valid and malformed
inputs for the parser targets. Valid model and certificate inputs come from the published
known-answer vectors in `vectors/baseline.json` and `vectors/crypto.json`; SSH, SFTP, and agent
frames follow the public codec tests. The `sync_notification` target checks context, credentials,
acknowledgements, and events through their public codecs and requires accepted messages to
survive a canonical encode/decode round trip. Its seeds include the published notification
vectors, truncated credentials, a zero sequence, and contexts exactly at and above the 16 KiB
bound. `sync_control` and `sync_data` select each remaining public K-4 request, response, or query
parser by a one-byte prefix, including the ordinary K-4 CBOR problem body. They check accepted
values through the public encoder and decoder,
including canonical encoding stability after ignored response extensions. Explicit low and raised
resource profiles exercise the bounded session, read, write, and version-history entrypoints.
Their synthetic seeds derive from published K-4 vectors and include malformed key updates,
truncated CBOR, and the exact and exceeded session, query, and acknowledgement input bounds.
The `model_portable` target checks the strict public streaming JSON reader,
including the independent `vectors/model-portable.json` examples and malformed framing.
The Linux change check replays every target's corpus, and
the daily five-minute fuzz run starts from the same seeds. Both use `nightly-2026-10-26` and
`cargo-fuzz` 0.13.2. On Linux, replay one target with
`cargo +nightly-2026-10-26 fuzz run sftp_decoder fuzz/corpus/sftp_decoder -- -runs=0`.
The `crypto_decoders` target additionally parses and statelessly verifies DPoP against fixed RFC
9449 context and signed gateway tickets and D-100 device access tokens against separate fixed
synthetic keyrings. Tracked seeds include the RFC proof, published gateway and access tokens,
signed wrong-purpose and wrong-audience access tokens, signed duplicate header and nested claims,
malformed signatures, truncation, a proof one byte over the 8 KiB bound, and access tokens at and
one byte over their 4 KiB bound.
The `api_json` target exercises the shared problem body, all seven authentication/refresh message
types, both gateway-ticket issuance messages, the certificate issuance request and response, and
the current-account profile and complete signed device-statement snapshot
through public decoders, including D-106 public JWKS and every D-128/D-152 native message and protected CBOR map.
It also prepares D-153 OpenSSH sources through the public parser and checks all Ready fields
against the existing K-1 validator. Independent source seeds preserve their exact raw bytes.
D-128/D-152 seeds cover explicit intent/capability pairs, exact signature domains, complete-body bounds,
protected extensions/trailing bytes and malicious declared collection lengths before allocation.
Its seeds cover sorted and
unordered keys, recursive duplicate members, duplicate identifiers, private `d`, malformed
public fields, and exact and exceeded 4 KiB bodies. Authentication failure seeds preserve the
shared problem body. Accepted messages must preserve their values across canonical encoding,
and a second encode must preserve those bytes. Gateway request checks also
enforce rejection of an idempotency header. Seeds include the published JSON vectors, duplicate
fields, forbidden browser refresh tokens, ambiguous edge hosts, nested response extensions,
invalid certificate selectors and duplicate fields, signed certificate response Resource vectors,
current-account email/null profiles and failures, duplicate nested response fields, truncation,
and complete bodies at and one byte above request and response limits. This checks
message syntax; token authentication, ticket signatures, and authorization remain consumer work.
Fuzz-discovered mutations remain ignored; review, minimize, and name useful regression inputs
before tracking them as new seeds. The scheduled run's results and performance targets remain
separate Gate S4 acceptance work.

The `ssh_protocol` target also exercises security-key public keys and both signature-body
algorithms, requiring accepted inputs to round-trip, and parses and validates SSH user/host
certificates at a fixed clock and principal. Its identity seeds use the software-generated
security-key interoperability identities and a disposable OpenSSH Ed25519 CA; signature-body
seeds test syntax rather than prove a hardware signature. Malformed flags and truncated bodies
are included. No production private keys or token credentials are part of the corpus.

The local Cargo patch file used for cross-repository development is intentionally ignored. Do not
publish crates, tags, or packages from an agent checkout.

## Security

Report vulnerabilities privately to `scoplen-security@plystra.com`; see [SECURITY.md](SECURITY.md).
Do not put secrets or private infrastructure details in issues, examples, vectors, or logs.

## License

The source code is Apache-2.0. See [LICENSE](LICENSE).

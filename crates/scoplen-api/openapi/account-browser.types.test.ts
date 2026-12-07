// SPDX-License-Identifier: Apache-2.0
import type {
  AccountBrowserPasswordLoginResponse,
  AccountBrowserRefreshResponse,
  HostedTeamBindingAttempt,
  HostedTeamBindingReceipt,
  HostedTeamBindingStart,
  OrganizationAuthGovernanceEnable,
  OrganizationAuthGovernanceSetting,
} from "./index";
import { hostedTeamBindingConsolePath } from "./index";

declare const refresh: AccountBrowserRefreshResponse;
declare const login: AccountBrowserPasswordLoginResponse;

const access: `ab1_${string}` = refresh.access_token;
const scheme: "DPoP" = refresh.token_type;
const accessSeconds: 600 = refresh.expires_in;
const familySeconds: number = refresh.refresh_expires_in;
const initialFamilySeconds: 2592000 = login.refresh_expires_in;
const extension: unknown = refresh.future_extension;
const nativeRefresh: undefined = refresh.refresh_token;
const admission: undefined = refresh.admission_token;
const bootstrap: undefined = refresh.snapshot;

const session: AccountBrowserRefreshResponse = {
  access_token: "ab1_example",
  token_type: "DPoP",
  expires_in: 600,
  refresh_expires_in: 3600,
  future_extension: true,
};

// @ts-expect-error A browser session still requires its token type.
const missingScheme: AccountBrowserRefreshResponse = { access_token: "ab1_example", expires_in: 600, refresh_expires_in: 3600 };
// @ts-expect-error Refresh lifetime remains a required numeric field.
const missingLifetime: AccountBrowserRefreshResponse = { access_token: "ab1_example", token_type: "DPoP", expires_in: 600 };
// @ts-expect-error Native refresh credentials cannot appear in a browser session.
const nativeSession: AccountBrowserRefreshResponse = { ...session, refresh_token: "native" };
// @ts-expect-error Admission capabilities cannot appear in a browser session.
const admissionSession: AccountBrowserRefreshResponse = { ...session, admission_token: "native" };
// @ts-expect-error Browser sessions carry the DPoP token type.
const bearerSession: AccountBrowserRefreshResponse = { ...session, token_type: "Bearer" };
// @ts-expect-error The login response has the full initial family lifetime.
const shortLogin: AccountBrowserPasswordLoginResponse = { ...session, refresh_expires_in: 3600 };

declare const governance: OrganizationAuthGovernanceSetting;
declare const enableGovernance: OrganizationAuthGovernanceEnable;
const submittedKey: string = enableGovernance.api_key;
if (governance.status === "disabled") {
  const connection: null = governance.connection_revision;
  void connection;
} else {
  const connection: string = governance.connection_revision;
  void connection;
}
// @ts-expect-error The public setting omits the dedicated credential.
const returnedKey = governance.api_key;
// @ts-expect-error A disabled setting has no active or retired installation.
const staleInstallation: OrganizationAuthGovernanceSetting = {
  organization_id: "org", revision: "rev", status: "disabled",
  connection_revision: null, application_id: null, installation_id: "ins_fixture",
};

declare const hostedAttempt: HostedTeamBindingAttempt;
declare const hostedReceipt: HostedTeamBindingReceipt;
const hostingEntry: "/bind-team" = hostedTeamBindingConsolePath;
const bindingStatus: "pending" | "approved" | "redeemed" = hostedAttempt.status;
const registeredHostingOrigin: string = hostedReceipt.hosting_origin;
const hostedStart: HostedTeamBindingStart = { id: hostedAttempt.id, hosting_tenant_id: hostedAttempt.hosting_tenant_id };
const selectedOrganization: string = hostedReceipt.organization_id;
// @ts-expect-error The old provider-specific field set was removed before Stable.
const legacyHostingOrigin = hostedReceipt.cloud_origin;
// @ts-expect-error The start has only the opaque hosting tenant identifier.
const legacyHostingAccount = hostedStart.cloud_account_id;
// @ts-expect-error The credential does not cross into the browser-visible receipt.
const hostingCredential = hostedReceipt.service_credential;
// @ts-expect-error An unredeemed attempt does not assert an Organization.
const pendingOrganization = hostedAttempt.organization_id;

void [access, scheme, accessSeconds, familySeconds, initialFamilySeconds, extension,
  nativeRefresh, admission, bootstrap, session, missingScheme, missingLifetime,
  nativeSession, admissionSession, bearerSession, shortLogin, submittedKey,
  returnedKey, staleInstallation, hostingEntry, bindingStatus, registeredHostingOrigin, hostedStart,
  selectedOrganization, legacyHostingOrigin, legacyHostingAccount, hostingCredential, pendingOrganization];

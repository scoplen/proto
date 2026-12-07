// SPDX-License-Identifier: Apache-2.0
import { isDeepStrictEqual } from "node:util";
import { header, headers, object, org, response, schema, uuid } from "./generate-auth-connection-draft.mjs";

const servicePath = "/hosting/team-bindings";
const redeemPath = `${servicePath}/{attempt}/redeem`;
const browserPath = "/orgs/{org}/hosting/team-bindings/{attempt}";
const approvePath = `${browserPath}/approve`;
const scope = "hosting:bind";
const attempt = { in: "path", required: true, name: "attempt", schema: uuid };
const browserOrigin = header("Origin", { type: "string", format: "uri", description: "Exact trusted native Console origin." });
const identifier = { type: "string", minLength: 1, maxLength: 96, pattern: "^[a-z0-9][a-z0-9_-]{0,95}$" };
const origin = { type: "string", format: "uri", maxLength: 253, pattern: "^https://[^/?#@]+$" };
const timestamp = { type: "string", format: "date-time", pattern: "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-5][0-9](\\.[0-9]{0,2}[1-9])?Z$" };
const hostingTenant = { ...identifier, description: "Opaque tenant identifier in the authenticated hosting service." };
const context = {
  id: uuid,
  hosting_origin: { ...origin, description: "Canonical HTTPS origin of the registered hosting service." },
  deployment_origin: { ...origin, description: "Canonical HTTPS origin of the allocated Scoplen deployment." },
  allocation_id: { ...identifier, description: "Opaque allocation identifier in the registered hosting service." },
  hosting_tenant_id: hostingTenant,
};
const attemptSchema = "HostedTeamBindingAttempt";
const receiptSchema = "HostedTeamBindingReceipt";
const startSchema = "HostedTeamBindingStart";

const errors = {
  400: response("OrganizationInvalidRequest"), 401: response("OrganizationAuthenticationRequired"),
  403: response("OrganizationDenied"), 404: response("OrganizationNotFound"),
  429: response("GroupPolicyRateLimited"), 503: response("OrganizationStorageUnavailable"),
};
const writeErrors = {
  409: response("OrganizationConflict"),
  503: { description: "Confirmed rollback or uncertain commit. Recover using the same authorized attempt before expiry.", headers,
    content: { "application/problem+json": { schema: { oneOf: [
      schema("OrganizationStorageUnavailableProblem"), schema("OrganizationCommitOutcomeUnknownProblem"),
    ] } } } },
};
const result = (name, description) => ({ description, headers, content: { "application/json": { schema: schema(name) } } });

function operation(operationId, description, parameters, responses, { browser = false, write = false, body = false } = {}) {
  return { operationId, description, parameters,
    security: browser ? [{ accountBrowserAccess: [], dpopProof: [] }] : [{ hostedTeamServiceAccess: [] }],
    ...(browser ? { "x-scoplen-required-browser-scope": scope, "x-scoplen-fetch-credentials": "omit",
      "x-scoplen-cedar-action": "manage_organization", "x-scoplen-required-membership-roles-any": ["owner"],
      ...(write ? { "x-scoplen-original-password-max-age-seconds": 300 } : {}),
    } : {}),
    "x-scoplen-request-max-bytes": body ? 1024 : 0,
    "x-scoplen-response-max-bytes": 4096, "x-scoplen-problem-max-bytes": 4096,
    ...(body ? { requestBody: { required: true, content: { "application/json": { schema: schema(startSchema) } } } } : {}),
    responses: { ...errors, ...(write ? writeErrors : {}), ...responses } };
}

export function hostedTeamBrowserOperations() {
  return [
    { method: "GET", path: "/api/v1" + browserPath, scopes: [scope], writerReceipt: false },
    { method: "POST", path: "/api/v1" + approvePath, scopes: [scope], writerReceipt: true },
  ];
}

export function hostedTeamBindingDefinitions() {
  const security = { type: "http", scheme: "bearer", bearerFormat: "sph_",
    description: "Dedicated hosted Team service credential. Exactly sph_ plus canonical unpadded base64url of 32 random bytes. The live credential is bound to the registered hosting service origin, allocated Scoplen deployment origin and opaque allocation identifier." };
  const schemas = {
    [startSchema]: { ...object({ id: uuid, hosting_tenant_id: hostingTenant }, false), "x-scoplen-max-bytes": 1024 },
    [attemptSchema]: { ...object({ ...context, status: { type: "string", enum: ["pending", "approved", "redeemed"] }, expires_at: timestamp }, false),
      "x-scoplen-max-bytes": 4096 },
    [receiptSchema]: { ...object({ ...context, organization_id: uuid, redeemed_at: timestamp }, false), "x-scoplen-max-bytes": 4096 },
  };
  const strict = "Reject query strings, cookies, conditional headers, duplicate inputs and Idempotency-Key. ";
  const state = result(attemptSchema, "Exact original attempt and fixed expiry.");
  const paths = {
    [servicePath]: { post: operation("startHostedTeamBinding", strict +
      "Start a bounded attempt for the credential's allocation. An authorized exact retry returns the original attempt without extending its expiry.",
      [], { 201: state, 413: response("GrantBodyTooLarge"), 415: response("OrganizationContentType") }, { write: true, body: true }) },
    [redeemPath]: { post: operation("redeemHostedTeamBinding", strict +
      "Verify the approving Owner and native authority again. Return the exact receipt or the pending attempt. Send no body or Content-Type.",
      [attempt], { 200: result(receiptSchema, "Original credential-free committed receipt."), 202: state }, { write: true }) },
    [browserPath]: { get: operation("readHostedTeamBinding", strict +
      "Review the exact Team allocation as a current native Owner. Send no body or Content-Type. Validate Origin if supplied.",
      [org, attempt, { ...browserOrigin, required: false }], { 200: state }, { browser: true }) },
    [approvePath]: { post: operation("approveHostedTeamBinding", strict +
      "Confirm this Organization in the current native family after recent password authentication. Send no body or Content-Type.",
      [org, attempt, browserOrigin], { 200: state }, { browser: true, write: true }) },
  };
  return { security, schemas, paths };
}

export function generateHostedTeamBindingTypes(document) {
  const { security, schemas, paths } = hostedTeamBindingDefinitions();
  if (!isDeepStrictEqual(document.components?.securitySchemes?.hostedTeamServiceAccess, security)) throw new Error("D-181 service credential drift");
  for (const [path, definition] of Object.entries(paths)) {
    if (!isDeepStrictEqual(document.paths?.[path], definition)) throw new Error(`D-181 endpoint drift: ${path}`);
  }
  const usesServiceCredential = security => security?.some(requirement => Object.hasOwn(requirement, "hostedTeamServiceAccess"));
  if (usesServiceCredential(document.security)) throw new Error("D-181 service credential cannot be a global requirement");
  for (const [path, operations] of Object.entries(document.paths)) {
    if (path === servicePath || path === redeemPath) continue;
    if (Object.values(operations).some(operation => usesServiceCredential(operation?.security))) {
      throw new Error(`D-181 service credential used on another path: ${path}`);
    }
  }
  for (const [name, definition] of Object.entries(schemas)) {
    if (!isDeepStrictEqual(document.components?.schemas?.[name], definition)) throw new Error(`D-181 schema drift: ${name}`);
  }
  return `export const hostedTeamBindingConsolePath = "/bind-team" as const;
export interface HostedTeamBindingStart {
  id: string;
  hosting_tenant_id: string;
}
export interface HostedTeamBindingContext extends HostedTeamBindingStart {
  hosting_origin: string;
  deployment_origin: string;
  allocation_id: string;
}
export interface HostedTeamBindingAttempt extends HostedTeamBindingContext {
  status: "pending" | "approved" | "redeemed";
  expires_at: string;
}
export interface HostedTeamBindingReceipt extends HostedTeamBindingContext {
  organization_id: string;
  redeemed_at: string;
}
`;
}

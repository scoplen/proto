// SPDX-License-Identifier: Apache-2.0
import { isDeepStrictEqual } from "node:util";
import { header, headers, object, org, response, schema, tag, uuid } from "./generate-auth-connection-draft.mjs";

const path = "/orgs/{org}/auth-governance";
const scope = "auth-governance:manage";
const origin = header("Origin", { type: "string", format: "uri", description: "Exact trusted browser Origin." });
const match = header("If-Match", tag);
const empty = header("If-None-Match", { type: "string", const: "*" });
const key = { type: "string", writeOnly: true, maxLength: 1024, pattern: "^ply_sk_[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$" };
const id = prefix => ({ type: "string", maxLength: 128, pattern: `^${prefix}_[A-Za-z0-9]+$` });
const identity = { organization_id: uuid, revision: uuid };
const binding = { connection_revision: uuid, application_id: id("app"), installation_id: id("ins") };
const absentBinding = Object.fromEntries(Object.keys(binding).map(name => [name, { type: "null" }]));
const setting = {
  description: "Current setting for the selected Organization. The strong ETag quotes its revision. Credentials are never returned.",
  headers: { ...headers, ETag: { required: true, schema: tag } },
  content: { "application/json": { schema: schema("OrganizationAuthGovernanceSetting") } },
};
const errors = {
  400: response("OrganizationInvalidRequest"), 401: response("OrganizationAuthenticationRequired"),
  403: response("OrganizationDenied"), 404: response("OrganizationNotFound"),
  429: response("GroupPolicyRateLimited"), 503: response("OrganizationStorageUnavailable"),
};
const writeErrors = {
  409: response("OrganizationConflict"), 412: response("OrganizationPreconditionFailed"),
  428: response("OrganizationPreconditionRequired"),
  503: { description: "Unavailable or unconfirmed write. Read the current revision before retrying.", headers,
    content: { "application/problem+json": { schema: { oneOf: [
      schema("OrganizationStorageUnavailableProblem"), schema("OrganizationUpdateCommitOutcomeUnknownProblem"),
    ] } } } },
};

function operation(operationId, description, parameters, responses, limits) {
  const [request, result] = limits;
  return { operationId, description, parameters,
    security: [{ accountBrowserAccess: [], dpopProof: [] }],
    "x-scoplen-required-browser-scope": scope, "x-scoplen-fetch-credentials": "omit",
    "x-scoplen-cedar-action": "manage_organization", "x-scoplen-required-membership-roles-any": ["owner"],
    "x-scoplen-request-max-bytes": request, "x-scoplen-response-max-bytes": result,
    "x-scoplen-problem-max-bytes": 4096, responses: { ...errors, ...responses } };
}

export function governanceDefinitions() {
  const schemas = {
    OrganizationAuthGovernanceEnable: { ...object({ connection_revision: uuid, api_key: key }, false),
      "x-scoplen-max-bytes": 2048 },
    OrganizationAuthGovernanceSetting: { oneOf: [
      object({ ...identity, status: { type: "string", enum: ["enabled", "needs_review"] }, ...binding }, false),
      object({ ...identity, status: { type: "string", const: "disabled" }, ...absentBinding }, false),
    ], "x-scoplen-max-bytes": 4096 },
  };
  const strict = "Reject query strings, cookies, duplicate fields or conditions and Idempotency-Key. ";
  const freshness = { "x-scoplen-original-password-max-age-seconds": 300 };
  return { schemas, operations: {
    get: operation("readOrganizationAuthGovernance",
      strict + "Read the current setting without calling the provider. Send no conditions, Content-Type or body. Validate Origin if supplied.",
      [org, { ...origin, required: false }], { 200: setting }, [0, 4096]),
    put: {
      ...operation("enableOrganizationAuthGovernance",
        strict + "Verify the dedicated key and installation against the active login revision. Send exactly one condition: If-None-Match for creation or If-Match for replacement.",
        [org, origin, { ...match, required: false }, { ...empty, required: false }],
        { 200: setting, ...writeErrors, 413: response("GrantBodyTooLarge"), 415: response("OrganizationContentType") }, [2048, 4096]),
      ...freshness,
      requestBody: { required: true, content: { "application/json": { schema: schema("OrganizationAuthGovernanceEnable") } } },
    },
    delete: {
      ...operation("disableOrganizationAuthGovernance",
        strict + "Disable an armed requirement at the exact revision. Send no Content-Type or body. No provider call is required.",
        [org, origin, match], { 204: { description: "Disabled. Empty body.", headers }, ...writeErrors }, [0, 0]),
      ...freshness,
    },
  } };
}

export function governanceBrowserOperations() {
  return Object.keys(governanceDefinitions().operations).map(method => ({
    method: method.toUpperCase(), path: "/api/v1" + path, scopes: [scope], writerReceipt: false,
  }));
}

export function generateGovernanceTypes(document) {
  const { schemas, operations } = governanceDefinitions();
  if (!isDeepStrictEqual(Object.keys(document.paths).filter(route => route.startsWith(path)), [path]) ||
      !isDeepStrictEqual(document.paths[path], operations)) throw new Error("D-175 operation drift");
  for (const [name, definition] of Object.entries(schemas)) {
    if (!isDeepStrictEqual(document.components.schemas[name], definition)) throw new Error(`D-175 schema drift: ${name}`);
  }
  return `export interface OrganizationAuthGovernanceEnable {
  connection_revision: string;
  api_key: string;
}
export type OrganizationAuthGovernanceSetting = { organization_id: string; revision: string } & (
  { status: "enabled" | "needs_review"; connection_revision: string; application_id: string; installation_id: string } |
  { status: "disabled"; connection_revision: null; application_id: null; installation_id: null }
);
`;
}

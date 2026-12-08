// SPDX-License-Identifier: Apache-2.0
import { isDeepStrictEqual } from "node:util";
import { headers as organizationHeaders, object, response, schema, uuid } from "./generate-auth-connection-draft.mjs";

const headers = { "Cache-Control": organizationHeaders["Cache-Control"], Pragma: organizationHeaders.Pragma };

const servicePath = "/hosting/personal-registration-grants";
const grantPath = `${servicePath}/{grant}`;
const challengePath = "/auth/accounts/hosted-registration-challenges";
const serviceScheme = "hostedPersonalRegistrationServiceAccess";
const grant = { in: "path", required: true, name: "grant", schema: uuid };
const identifier = { type: "string", minLength: 1, maxLength: 96, pattern: "^[a-z0-9][a-z0-9_-]{0,95}$" };
const origin = { type: "string", format: "uri", maxLength: 253, pattern: "^https://[^/?#@]+$" };
const timestamp = { type: "string", format: "date-time", pattern: "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-5][0-9](\\.[0-9]{0,2}[1-9])?Z$" };
const fixedBytes = { type: "string", contentEncoding: "base64url", minLength: 43, maxLength: 43,
  pattern: "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$", "x-scoplen-decoded-bytes": { minimum: 32, maximum: 32 } };
const boundedObject = (fields, limit) => ({ ...object(fields, false), "x-scoplen-max-bytes": limit });
const jsonBody = name => ({ required: true, content: { "application/json": { schema: schema(name) } } });
const jsonResponse = (name, description) => ({ description, headers, content: { "application/json": { schema: schema(name) } } });
const commonInput = "Reject duplicate inputs, query strings, cookies, conditions and Idempotency-Key. ";
const emptyInput = "Send no body or Content-Type. ";
const errors = { 400: response("AccountEntryInvalidRequest"), 401: response("AccountEntryAuthenticationRequired"),
  403: response("AccountEntryPolicyDenied"), 503: response("AccountEntryStorageUnavailable"),
  default: response("AccountEntryProblem") };
const bodyErrors = { 413: response("AccountEntryBodyTooLarge"), 415: response("AccountEntryMediaType") };
const writeErrors = { 409: response("AccountEntryRegistrationDenied"), 503: response("AccountEntryStorageFailure") };
const notFound = { 404: response("HostedPersonalGrantNotFound") };

function serviceOperation(operationId, description, parameters, responses, request, responseLimit = 4096) {
  const transport = "Use the registered native HTTPS origin and certificate trust and reject redirects. ";
  const body = request
    ? "Require application/json optionally charset=utf-8, strict UTF-8 without BOM and absent or identity content encoding. "
    : emptyInput;
  return { operationId, description: transport + commonInput + body + description, parameters,
    tags: ["Hosted Personal registration"], security: [{ [serviceScheme]: [] }],
    "x-scoplen-request-max-bytes": request ? 1024 : 0,
    "x-scoplen-response-max-bytes": responseLimit, "x-scoplen-problem-max-bytes": 4096,
    ...(request ? { requestBody: jsonBody(request) } : {}),
    responses: { ...errors, ...(request ? bodyErrors : {}), ...responses } };
}

export function hostedPersonalRegistrationDefinitions() {
  const security = { type: "http", scheme: "bearer", bearerFormat: "spr_",
    description: "Dedicated hosted Personal registration service credential. Exactly spr_ plus canonical unpadded base64url of 32 random bytes. Valid only at the exact registered hosting and native deployment origins and current credential generation." };
  const grantFields = {
    id: uuid,
    hosting_origin: { ...origin, description: "Canonical HTTPS origin of the registered hosting service." },
    deployment_origin: { ...origin, description: "Canonical HTTPS origin of the native Scoplen deployment." },
    hosting_tenant_id: { ...identifier, description: "Opaque tenant identifier in the hosting service." },
    allocation_id: { ...identifier, description: "Opaque allocation identifier in the hosting service." },
    expires_at: { ...timestamp, description: "Normalized UTC timestamp at grant UUIDv7 creation time plus 600,000 milliseconds." },
  };
  const schemas = {
    HostedPersonalGrantStart: boundedObject({ id: uuid, hosting_tenant_id: identifier, allocation_id: identifier,
      grant_digest: { ...fixedBytes, description: "SHA-256 of the 32 raw grant secret bytes." } }, 1024),
    HostedPersonalGrant: boundedObject(grantFields, 4096),
    HostedPersonalReceipt: boundedObject({ ...grantFields, account_id: uuid,
      registered_at: { ...timestamp, description: "Original committed native registration time before grant expiry." } }, 4096),
    HostedRegistrationChallengeRequest: boundedObject({ grant_id: uuid,
      grant_secret: { ...fixedBytes, writeOnly: true, description: "The independent raw grant secret. Send only in this native request body and keep it out of diagnostics, URLs and general frontend state." },
      operation_id: uuid, device_id: uuid }, 1024),
    HostedPersonalGrantNotFoundProblem: { allOf: [schema("ProblemDetails"), { type: "object", properties: {
      status: { const: 404 }, code: { const: "hosting.grant_not_found" },
      changed: { const: false }, retryable: { const: false },
    } }] },
  };
  const responses = {
    HostedPersonalGrantNotFound: { description: "The grant is absent, expired while pending or outside the authenticated service's scope.", headers,
      "x-scoplen-response-max-bytes": 4096, content: { "application/problem+json": { schema: schema("HostedPersonalGrantNotFoundProblem") } } },
  };
  const pending = jsonResponse("HostedPersonalGrant", "Original pending grant and its fixed expiry, with no secret or digest.");
  const paths = {
    [servicePath]: { post: serviceOperation("issueHostedPersonalGrant",
      "Issue a grant within the current registered service. An exact live retry recovers the original grant and expiry.",
      [], { ...writeErrors, 413: response("AccountEntryTooLarge"), 201: pending }, "HostedPersonalGrantStart") },
    [grantPath]: {
      get: serviceOperation("readHostedPersonalGrant",
        "Read the live pending grant or the original committed receipt. A current credential for the same registered service can recover a committed receipt after expiry or credential rotation.",
        [grant], { ...notFound, 200: jsonResponse("HostedPersonalReceipt", "Immutable native Account receipt for the exact allocation."), 202: pending }),
      delete: serviceOperation("cancelHostedPersonalGrant",
        "Cancel a pending grant or repeat an exact live cancellation. A committed grant conflicts and its native Account and Device are unaffected.",
        [grant], { ...notFound, ...writeErrors, 204: { description: "Cancellation confirmed. The response has no body.", headers } }, null, 0),
    },
    [challengePath]: { post: {
      operationId: "hostedRegistrationChallenge", security: [], tags: ["Account authentication"],
      description: commonInput + "Use native HTTPS with verified origin and reject redirects, Authorization and DPoP. Require application/json optionally charset=utf-8, strict UTF-8 without BOM and absent or identity content encoding. Origin may be absent and must match the native deployment if supplied. Share the native request-challenge source quota. Verify the current pending grant and associate it with a D-128 register/submit challenge for the specified operation and Device.",
      "x-scoplen-request-max-bytes": 1024, "x-scoplen-response-max-bytes": 1024,
      "x-scoplen-problem-max-bytes": 4096, "x-scoplen-request-attempt-lifetime-ms": 120000,
      requestBody: jsonBody("HostedRegistrationChallengeRequest"),
      responses: { ...errors, ...bodyErrors, 429: response("AccountEntryRateLimited"),
        200: jsonResponse("AccountRequestChallengeResponse", "Fresh native request challenge bound to this grant and registration operation.") },
    } },
  };
  return { security, schemas, responses, paths };
}

export function generateHostedPersonalRegistrationTypes(document) {
  const { security, schemas, responses, paths } = hostedPersonalRegistrationDefinitions();
  if (!isDeepStrictEqual(document.components?.securitySchemes?.[serviceScheme], security)) {
    throw new Error("D-182 service credential drift");
  }
  for (const [path, operation] of Object.entries(paths)) {
    if (!isDeepStrictEqual(document.paths?.[path], operation)) throw new Error(`D-182 endpoint drift: ${path}`);
  }
  const usesCredential = security => security?.some(entry => Object.hasOwn(entry, serviceScheme));
  if (usesCredential(document.security)) throw new Error("D-182 service credential cannot be a global requirement");
  for (const [path, operations] of Object.entries(document.paths)) {
    if (path === servicePath || path === grantPath) continue;
    if (Object.values(operations).some(operation => usesCredential(operation?.security))) {
      throw new Error(`D-182 service credential used on another path: ${path}`);
    }
  }
  for (const [name, definition] of Object.entries(schemas)) {
    if (!isDeepStrictEqual(document.components?.schemas?.[name], definition)) throw new Error(`D-182 schema drift: ${name}`);
  }
  for (const [name, definition] of Object.entries(responses)) {
    if (!isDeepStrictEqual(document.components?.responses?.[name], definition)) throw new Error(`D-182 response drift: ${name}`);
  }
  return `export interface HostedPersonalGrantStart {
  id: string;
  hosting_tenant_id: string;
  allocation_id: string;
  grant_digest: string;
}
export interface HostedPersonalGrantContext {
  id: string;
  hosting_origin: string;
  deployment_origin: string;
  hosting_tenant_id: string;
  allocation_id: string;
}
export interface HostedPersonalGrant extends HostedPersonalGrantContext {
  expires_at: string;
}
export interface HostedPersonalReceipt extends HostedPersonalGrant {
  account_id: string;
  registered_at: string;
}
export interface HostedRegistrationChallengeRequest {
  grant_id: string;
  grant_secret: string;
  operation_id: string;
  device_id: string;
}
export type HostedPersonalGrantNotFoundProblem = ProblemDetails & {
  status: 404;
  code: "hosting.grant_not_found";
  changed: false;
  retryable: false;
};
`;
}

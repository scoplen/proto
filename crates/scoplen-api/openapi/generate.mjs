// SPDX-License-Identifier: Apache-2.0
// The authored v1.yaml is JSON-compatible YAML, so generation needs no
// network-installed toolchain. This script checks the contract and emits the
// deterministic path-name fragment and problem type consumed by @scoplen/api.
import { readFile, writeFile } from "node:fs/promises";
import { generateOperatorTypes } from "./generate-operator.mjs";
import { generateAccountDeviceTypes } from "./generate-account-devices.mjs";
import { generateAccountAdmissionTypes } from "./generate-account-admission.mjs";
import { generateOrganizationTypes } from "./generate-organizations.mjs";
import { generateTeamTypes, initialTeamDeviceScope } from "./generate-team.mjs";
import { generateUserCaTypes } from "./generate-user-ca.mjs";
import { generateInventoryTypes } from "./generate-inventory.mjs";
import { generateGroupPolicyTypes } from "./generate-group-policy.mjs";
import { generateAccountBrowserTypes } from "./generate-account-browser.mjs";
import { generateAuditTypes } from "./generate-audit.mjs";
import { generateGrantTypes } from "./generate-grants.mjs";
import { generateAuthDraftTypes } from "./generate-auth-connection-draft.mjs";
import { generateAuthConnectionTypes } from "./generate-auth-connection.mjs";
import { generateMemberLinkTypes } from "./generate-member-link.mjs";
import { generateDeviceProofTypes } from "./generate-auth-device-proof.mjs";
import { generateGovernanceTypes } from "./generate-auth-governance.mjs";
import { generateHostedPersonalRegistrationTypes } from "./generate-hosted-personal-registration.mjs";
import { generateHostedTeamBindingTypes } from "./generate-hosted-team-binding.mjs";
import { generateAccessRequestTypes } from "./generate-access-requests.mjs";

const root = new URL(".", import.meta.url);
const document = JSON.parse(await readFile(new URL("v1.yaml", root), "utf8"));
if (document.openapi !== "3.1.0") throw new Error("expected OpenAPI 3.1.0");
const paths = Object.keys(document.paths ?? {}).sort();
if (paths.length < 30) throw new Error(`control-plane contract has only ${paths.length} paths`);
for (const path of paths) {
  if (!path.startsWith("/")) throw new Error(`invalid path: ${path}`);
  const operations = document.paths[path];
  if (!Object.keys(operations).some((method) => ["get", "post", "put", "patch", "delete"].includes(method))) {
    throw new Error(`path has no HTTP operation: ${path}`);
  }
}
const requiredProblemFields = ["type", "title", "status", "detail", "instance", "code", "changed", "retryable"];
const problem = document.components?.schemas?.ProblemDetails;
if (problem?.type !== "object" || problem.additionalProperties !== true) {
  throw new Error("ProblemDetails must allow response extensions");
}
if (!Array.isArray(problem.required) ||
    JSON.stringify([...problem.required].sort()) !== JSON.stringify([...requiredProblemFields].sort())) {
  throw new Error("ProblemDetails must require the eight shared error fields");
}
const problemTypes = { type: "string", title: "string", status: "integer", detail: "string", instance: "string", code: "string", changed: "boolean", retryable: "boolean" };
for (const field of ["type", "title", "detail", "instance"]) {
  if (problem.properties?.[field]?.minLength !== 1) {
    throw new Error(`ProblemDetails.${field} must be non-empty`);
  }
}
if (problem.properties.status.minimum !== 100 || problem.properties.status.maximum !== 599 ||
    problem.properties.code.pattern !== "^[a-z0-9_]+\\.[a-z0-9_]+$") {
  throw new Error("ProblemDetails status or code constraints differ from the shared error contract");
}
const changedDescription = "False guarantees no business-state mutation from the failed operation; true means a mutation occurred or cannot be ruled out, not that success was established. Admission counters and failure-audit records are not business-state mutations.";
const retryableDescription = "Whether the same request may safely be retried; false forbids automatic replay.";
if (problem.properties.changed.description !== changedDescription ||
    problem.properties.retryable.description !== retryableDescription) {
  throw new Error("ProblemDetails mutation and retry semantics differ from D-105");
}
const problemLines = ["export interface ProblemDetails {"];
for (const field of requiredProblemFields) {
  if (problem.properties?.[field]?.type !== problemTypes[field]) {
    throw new Error(`ProblemDetails.${field} has the wrong type`);
  }
  if (field === "changed" || field === "retryable") {
    problemLines.push(`  /** ${field === "changed" ? changedDescription : retryableDescription} */`);
  }
  problemLines.push(`  ${field}: ${problemTypes[field] === "integer" ? "number" : problemTypes[field]};`);
}
problemLines.push("  [extension: string]: unknown;", "}");

const authShapes = {
  AuthChallengeRequest: ["device_id"],
  AuthChallengeResponse: ["nonce", "server_time"],
  AuthDeviceRequest: ["device_id", "nonce", "signature"],
  AuthRefreshRequest: ["refresh_token"],
  BrowserAuthRefreshRequest: [],
  AuthTokenResponse: ["access_token", "token_type", "expires_in", "refresh_token", "refresh_expires_in"],
  BrowserAuthTokenResponse: ["access_token", "token_type", "expires_in", "refresh_expires_in"],
};
const authPatterns = {
  device_id: "^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
  nonce: "^[0-9a-f]{64}$",
  signature: "^[0-9a-f]{128}$",
  server_time: "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-5][0-9](\\.[0-9]+)?Z$",
};
const authLines = [];
for (const [name, fields] of Object.entries(authShapes)) {
  const schema = document.components?.schemas?.[name];
  if (schema?.type !== "object" ||
      schema.additionalProperties !== !name.endsWith("Request") ||
      JSON.stringify(schema.required) !== JSON.stringify(fields) ||
      JSON.stringify(Object.keys(schema.properties ?? {})) !== JSON.stringify(fields)) {
    throw new Error(`${name} differs from the shared authentication shape`);
  }
  if (name === "BrowserAuthRefreshRequest") {
    authLines.push("export type BrowserAuthRefreshRequest = Record<string, never>;", "");
    continue;
  }
  authLines.push(`export interface ${name} {`);
  for (const field of fields) {
    const property = schema.properties[field];
    const expectedType = field.endsWith("_in") ? "integer" : "string";
    if (property.type !== expectedType ||
        (field in authPatterns && property.pattern !== authPatterns[field]) ||
        (["device_id", "server_time"].includes(field) &&
          property.format !== (field === "device_id" ? "uuid" : "date-time")) ||
        (field === "token_type" && property.const !== "DPoP") ||
        (["access_token", "refresh_token"].includes(field) && property.minLength !== 1) ||
        (expectedType === "integer" && property.minimum !== 1)) {
      throw new Error(`${name}.${field} differs from the shared authentication contract`);
    }
    authLines.push(`  ${field}: ${field === "token_type" ? '"DPoP"' : expectedType === "integer" ? "number" : "string"};`);
  }
  if (name === "AuthRefreshRequest" &&
      !schema.properties.refresh_token.description?.includes("2048 UTF-8 bytes")) {
    throw new Error("AuthRefreshRequest must document its UTF-8 credential limit");
  }
  if (name === "BrowserAuthTokenResponse") {
    if (JSON.stringify(schema.not) !== JSON.stringify({ required: ["refresh_token"] })) {
      throw new Error("BrowserAuthTokenResponse must reject native refresh_token presence");
    }
    authLines.push("  refresh_token?: never;");
  }
  if (schema.additionalProperties) authLines.push("  [extension: string]: unknown;");
  authLines.push("}", "");
}
for (const [path, requestName, responseName, maxBytes] of [
  ["/auth/challenge", "AuthChallengeRequest", "AuthChallengeResponse", 256],
  ["/auth/device", "AuthDeviceRequest", "AuthTokenResponse", 4096],
]) {
  const operation = document.paths?.[path]?.post;
  const request = operation?.requestBody;
  if (JSON.stringify(operation?.security) !== "[]" || request?.required !== true ||
      !request.description?.includes(`${maxBytes} bytes`) ||
      request.content?.["application/json"]?.schema?.$ref !== `#/components/schemas/${requestName}` ||
      operation.responses?.["200"]?.content?.["application/json"]?.schema?.$ref !== `#/components/schemas/${responseName}` ||
      !["400", "403", "413", "415", "default"].every((status) => operation.responses?.[status]?.$ref === "#/components/responses/AuthProblem")) {
    throw new Error(`${path} differs from the shared authentication endpoint`);
  }
}
if (document.paths["/auth/device"].post.responses?.["401"]?.$ref !== "#/components/responses/AuthAuthenticationRequired") {
  throw new Error("/auth/device must describe authentication failure");
}
const refresh = document.paths?.["/auth/refresh"]?.post;
const initialDeviceScope = initialTeamDeviceScope;
const deviceAuthentication = document.paths["/auth/device"].post;
if (deviceAuthentication["x-scoplen-initial-device-scope"] !== initialDeviceScope ||
    !deviceAuthentication.responses["200"].description.includes(`exactly ${initialDeviceScope}`) ||
    !deviceAuthentication.responses["200"].description.includes("Request bodies cannot propose scopes") ||
    !refresh.responses["200"].description.includes("never widen it") ||
    !refresh.responses["200"].description.includes("require reauthentication and issue no token")) {
  throw new Error("enrolled-device issuance and refresh scope ceiling differ from D-107");
}
const refreshRequest = refresh?.requestBody;
const refs = (schema) => schema?.oneOf?.map((member) => member.$ref);
if (JSON.stringify(refresh?.security) !== JSON.stringify([{ dpopProof: [] }]) ||
    refreshRequest?.required !== true ||
    !refreshRequest.description?.includes("4096 bytes") ||
    !refreshRequest.description?.includes("2048 UTF-8 bytes") ||
    JSON.stringify(refs(refreshRequest.content?.["application/json"]?.schema)) !==
      JSON.stringify(["#/components/schemas/AuthRefreshRequest", "#/components/schemas/BrowserAuthRefreshRequest"]) ||
    JSON.stringify(refs(refresh.responses?.["200"]?.content?.["application/json"]?.schema)) !==
      JSON.stringify(["#/components/schemas/AuthTokenResponse", "#/components/schemas/BrowserAuthTokenResponse"]) ||
    !refresh.responses?.["200"]?.headers?.["Set-Cookie"] ||
    refresh.responses?.["400"]?.content?.["application/problem+json"]?.schema?.$ref !==
      "#/components/schemas/ProblemDetails" ||
    !refresh.responses?.["400"]?.headers?.["DPoP-Nonce"] ||
    refresh.responses?.["401"]?.$ref !== "#/components/responses/AuthAuthenticationRequired" ||
    !["403", "413", "415", "default"].every((status) =>
      refresh.responses?.[status]?.$ref === "#/components/responses/AuthProblem")) {
  throw new Error("/auth/refresh differs from the shared refresh contract");
}

const authCacheHeaders = {
  "Cache-Control": { required: true, schema: { const: "no-store" } },
  Pragma: { required: true, schema: { const: "no-cache" } },
};
const authBoundedDelay = "(?:[1-9]|[1-9][0-9]|[12][0-9]{2}|300)";
const authRateHeaders = {
  "Retry-After": { required: true, schema: { type: "string", pattern: `^${authBoundedDelay}$` } },
  "RateLimit-Policy": { required: true, schema: { const: '"authentication";q=30;w=60' } },
  RateLimit: { required: true, schema: { type: "string", pattern: `^"authentication";r=0;t=${authBoundedDelay}$` }, description: "The t delay equals Retry-After." },
  ...authCacheHeaders,
};
const authenticationResponses = document.components?.responses;
if (JSON.stringify(authenticationResponses?.AuthRateLimited?.headers) !== JSON.stringify(authRateHeaders) ||
    !authenticationResponses.AuthRateLimited.description.includes("1..300 seconds") ||
    !authenticationResponses.AuthRateLimited.description.includes("draft-ietf-httpapi-ratelimit-headers-11")) {
  throw new Error("authentication rate-limit headers differ from D-106");
}
for (const name of ["AuthProblem", "AuthAuthenticationRequired", "AuthStorageUnavailable", "AuthStorageFailure"]) {
  if (JSON.stringify(authenticationResponses?.[name]?.headers) !== JSON.stringify(authCacheHeaders)) {
    throw new Error(`${name} must prohibit caching`);
  }
}
for (const [name, status, code, changed, retryable] of [
  ["AuthRateLimitedProblem", 429, "auth.rate_limited", false, true],
  ["AuthAuthenticationRequiredProblem", 401, "auth.authentication_required", undefined, false],
  ["AuthStorageUnavailableProblem", 503, "auth.storage_unavailable", false, true],
  ["AuthCommitOutcomeUnknownProblem", 503, "auth.commit_outcome_unknown", true, false],
]) {
  const properties = { status: { const: status }, code: { const: code } };
  if (changed !== undefined) properties.changed = { const: changed };
  properties.retryable = { const: retryable };
  if (JSON.stringify(document.components?.schemas?.[name]?.allOf) !== JSON.stringify([
    { $ref: "#/components/schemas/ProblemDetails" }, { type: "object", properties },
  ])) throw new Error(`${name} differs from D-106`);
  authLines.push(
    `export type ${name} = Omit<ProblemDetails, "status" | "code" | "changed" | "retryable"> & {`,
    `  status: ${status};`, `  code: "${code}";`,
    `  changed: ${changed === undefined ? "boolean" : changed};`, `  retryable: ${retryable};`,
    "};", "",
  );
}
for (const [response, schema] of [
  ["AuthProblem", "ProblemDetails"],
  ["AuthRateLimited", "AuthRateLimitedProblem"],
  ["AuthAuthenticationRequired", "AuthAuthenticationRequiredProblem"],
  ["AuthStorageUnavailable", "AuthStorageUnavailableProblem"],
  ["AuthJwksUnavailable", "AuthStorageUnavailableProblem"],
]) {
  if (authenticationResponses[response].content?.["application/problem+json"]?.schema?.$ref !==
      `#/components/schemas/${schema}`) throw new Error(`${response} uses the wrong problem schema`);
}
if (JSON.stringify(authenticationResponses.AuthStorageFailure.content?.["application/problem+json"]?.schema?.oneOf) !==
    JSON.stringify([
      { $ref: "#/components/schemas/AuthStorageUnavailableProblem" },
      { $ref: "#/components/schemas/AuthCommitOutcomeUnknownProblem" },
    ]) || !authenticationResponses.AuthStorageFailure.description.includes("Never automatically replay") ||
    !authenticationResponses.AuthStorageFailure.description.includes("fresh challenge")) {
  throw new Error("authentication storage failure and recovery differ from D-106");
}
for (const path of ["/auth/challenge", "/auth/device", "/auth/refresh"]) {
  const operation = document.paths[path].post;
  const headers = operation.responses["200"].headers;
  if (!Object.entries(authCacheHeaders).every(([name, value]) =>
      JSON.stringify(headers?.[name]) === JSON.stringify(value)) ||
      operation.responses?.["429"]?.$ref !== "#/components/responses/AuthRateLimited" ||
      operation.responses?.["503"]?.$ref !== `#/components/responses/${path === "/auth/challenge" ? "AuthStorageUnavailable" : "AuthStorageFailure"}` ||
      !operation.description.includes("Idempotency-Key") ||
      !operation.description.includes("failure-audit storage failure takes precedence")) {
    throw new Error(`${path} admission, cache, or storage response differs from D-106`);
  }
}
if (!Object.entries(authCacheHeaders).every(([name, value]) =>
    JSON.stringify(refresh.responses["400"].headers?.[name]) === JSON.stringify(value)) ||
    !refresh.responses["200"].description.includes("does not extend") ||
    !refresh.responses["200"].description.includes("rounded down")) {
  throw new Error("refresh nonce errors or absolute family lifetime differ from D-106");
}
const jwks = document.components?.schemas?.AuthJwks;
const jwk = document.components?.schemas?.AuthJwk;
const jwksOperation = document.paths?.["/.well-known/jwks.json"]?.get;
if (jwks?.type !== "object" || jwks.additionalProperties !== true ||
    JSON.stringify(jwks.required) !== '["keys"]' ||
    jwks.properties?.keys?.type !== "array" || jwks.properties.keys.minItems !== 1 ||
    jwks.properties.keys.maxItems !== 2 || jwks.properties.keys.items?.$ref !== "#/components/schemas/AuthJwk" ||
    !jwks.description?.includes("4096 bytes") || !jwks.description.includes("duplicate JSON members") ||
    jwk?.type !== "object" || jwk.additionalProperties !== true ||
    JSON.stringify(jwk.required) !== '["kty","crv","x","kid","alg","use"]' ||
    JSON.stringify(Object.keys(jwk.properties ?? {})) !== JSON.stringify(jwk.required) ||
    JSON.stringify(jwk.not) !== '{"required":["d"]}' ||
    jwk.properties.kty.const !== "OKP" || jwk.properties.crv.const !== "Ed25519" ||
    jwk.properties.alg.const !== "Ed25519" || jwk.properties.use.const !== "sig" ||
    jwk.properties.kid.type !== "string" || jwk.properties.kid.minLength !== 1 || jwk.properties.kid.maxLength !== 128 ||
    jwk.properties.kid.pattern !== "^[A-Za-z0-9._-]{1,128}$" ||
    jwk.properties.x.type !== "string" || jwk.properties.x.minLength !== 43 || jwk.properties.x.maxLength !== 43 ||
    jwk.properties.x.pattern !== "^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$" ||
    JSON.stringify(document.servers) !== '[{"url":"/api/v1"}]' ||
    JSON.stringify(jwksOperation?.servers) !== '[{"url":"/"}]' ||
    JSON.stringify(jwksOperation.security) !== "[]" || jwksOperation.operationId !== "getAuthJwks" ||
    jwksOperation.responses?.["200"]?.content?.["application/json"]?.schema?.$ref !== "#/components/schemas/AuthJwks" ||
    JSON.stringify(jwksOperation.responses["200"].headers) !== JSON.stringify({ "Cache-Control": authCacheHeaders["Cache-Control"] }) ||
    JSON.stringify(authenticationResponses.AuthJwksUnavailable.headers) !== JSON.stringify({ "Cache-Control": authCacheHeaders["Cache-Control"] }) ||
    jwksOperation.responses?.["503"]?.$ref !== "#/components/responses/AuthJwksUnavailable") {
  throw new Error("public root JWKS discovery differs from D-106");
}
authLines.push(
  "export interface AuthJwk {", '  kty: "OKP";', '  crv: "Ed25519";',
  "  /** Canonical unpadded base64url, exactly 32 decoded bytes. */", "  x: string;",
  "  /** 1..128 ASCII letters, digits, dots, hyphens, or underscores. */", "  kid: string;",
  '  alg: "Ed25519";', '  use: "sig";', "  d?: never;", "  [extension: string]: unknown;", "}", "",
  "export interface AuthJwks {", "  /** One or two distinct kid values; the complete document is at most 4096 bytes. */",
  "  keys: [AuthJwk] | [AuthJwk, AuthJwk];", "  [extension: string]: unknown;", "}", "",
  "export interface AuthRateLimitHeaders {", "  /** Decimal 1..300 seconds; RateLimit.t equals this delay. */",
  '  "Retry-After": string;', '  "RateLimit-Policy": \'"authentication";q=30;w=60\';',
  "  RateLimit: string;", '  "Cache-Control": "no-store";', '  Pragma: "no-cache";', "}", "",
  "export type AuthStorageFailureProblem = AuthStorageUnavailableProblem | AuthCommitOutcomeUnknownProblem;", "",
);

const typesUrl = new URL("types.ts", root);
const existingTypes = (await readFile(typesUrl, "utf8")).replaceAll("\r\n", "\n");
const start = "// BEGIN GENERATED ProblemDetails\n";
const end = "// END GENERATED ProblemDetails";
const startIndex = existingTypes.indexOf(start);
const endIndex = existingTypes.indexOf(end, startIndex + start.length);
if (startIndex < 0 || endIndex < 0) throw new Error("types.ts is missing its generated problem section");
const generatedTypes = `${existingTypes.slice(0, startIndex + start.length)}${problemLines.join("\n")}\n${existingTypes.slice(endIndex)}`;
const authStart = "// BEGIN GENERATED Authentication\n";
const authEnd = "// END GENERATED Authentication";
const authStartIndex = generatedTypes.indexOf(authStart);
const authEndIndex = generatedTypes.indexOf(authEnd, authStartIndex + authStart.length);
if (authStartIndex < 0 || authEndIndex < 0) throw new Error("types.ts is missing its generated authentication section");
const allGeneratedTypes = `${generatedTypes.slice(0, authStartIndex + authStart.length)}${authLines.join("\n")}${generatedTypes.slice(authEndIndex)}`;
const gatewayShapes = {
  GatewayTicketRequest: { fields: ["host", "remote_user", "ssh_public_key"], extensions: false },
  GatewayEdgeAddress: { fields: ["host", "port"], extensions: true },
  GatewayTicketResponse: { fields: ["ticket", "edge_addresses", "gateway_host_ca_public_key"], extensions: true },
};
const gatewayTypes = {
  host: "string",
  remote_user: "string",
  ssh_public_key: "string",
  port: "number",
  ticket: "string",
  edge_addresses: "GatewayEdgeAddress[]",
  gateway_host_ca_public_key: "string",
};
const gatewayLines = [];
for (const [name, { fields, extensions }] of Object.entries(gatewayShapes)) {
  const schema = document.components?.schemas?.[name];
  if (schema?.type !== "object" || schema.additionalProperties !== extensions ||
      JSON.stringify(schema.required) !== JSON.stringify(fields) ||
      JSON.stringify(Object.keys(schema.properties ?? {})) !== JSON.stringify(fields)) {
    throw new Error(`${name} differs from the gateway-ticket contract`);
  }
  gatewayLines.push(`export interface ${name} {`);
  for (const field of fields) {
    const property = schema.properties[field];
    const expected = gatewayTypes[field];
    if ((expected === "GatewayEdgeAddress[]" &&
         (property.type !== "array" || property.items?.$ref !== "#/components/schemas/GatewayEdgeAddress")) ||
        (expected !== "GatewayEdgeAddress[]" && property.type !== (expected === "number" ? "integer" : "string"))) {
      throw new Error(`${name}.${field} differs from the gateway-ticket contract`);
    }
    gatewayLines.push(`  ${field}: ${expected};`);
  }
  if (extensions) gatewayLines.push("  [extension: string]: unknown;");
  gatewayLines.push("}", "");
}
const gatewayRequest = document.components.schemas.GatewayTicketRequest.properties;
const gatewayResponse = document.components.schemas.GatewayTicketResponse.properties;
const gatewayEdge = document.components.schemas.GatewayEdgeAddress.properties;
if (gatewayRequest.host.pattern !== authPatterns.device_id ||
    gatewayRequest.remote_user.minLength !== 1 ||
    !gatewayRequest.remote_user.description?.includes("255 UTF-8 bytes") ||
    gatewayRequest.ssh_public_key.maxLength !== 8192 ||
    gatewayResponse.ticket.maxLength !== 4096 ||
    gatewayResponse.edge_addresses.minItems !== 1 ||
    gatewayResponse.edge_addresses.maxItems !== 16 ||
    gatewayResponse.gateway_host_ca_public_key.maxLength !== 8192 ||
    gatewayEdge.host.maxLength !== 253 ||
    gatewayEdge.port.minimum !== 1 || gatewayEdge.port.maximum !== 65535) {
  throw new Error("gateway-ticket field bounds differ from D-84");
}
const gatewayPath = document.paths?.["/orgs/{org}/gateway-tickets"];
const gatewayPost = gatewayPath?.post;
if (!gatewayPath || JSON.stringify(Object.keys(gatewayPath)) !== JSON.stringify(["post"]) ||
    document.paths["/orgs/{org}/gateway-tickets/{id}"] ||
    gatewayPost.operationId !== "issueGatewayTicket" ||
    JSON.stringify(gatewayPost.parameters) !== JSON.stringify([{ $ref: "#/components/parameters/org" }]) ||
    !gatewayPost.description?.includes("Idempotency-Key is forbidden") ||
    gatewayPost.requestBody?.required !== true ||
    !gatewayPost.requestBody.description?.includes("16384 bytes") ||
    gatewayPost.requestBody.content?.["application/json"]?.schema?.$ref !== "#/components/schemas/GatewayTicketRequest" ||
    gatewayPost.responses?.["200"]?.content?.["application/json"]?.schema?.$ref !== "#/components/schemas/GatewayTicketResponse" ||
    !gatewayPost.responses["200"].description?.includes("32768 bytes") ||
    gatewayPost.responses["200"].headers?.["Cache-Control"]?.schema?.const !== "no-store" ||
    gatewayPost.responses["200"].headers?.Pragma?.schema?.const !== "no-cache" ||
    !["400", "413", "default"].every((status) => gatewayPost.responses?.[status]?.$ref === "#/components/responses/Problem")) {
  throw new Error("gateway-ticket endpoint differs from D-84");
}
const gatewayStart = "// BEGIN GENERATED GatewayTicket\n";
const gatewayEnd = "// END GENERATED GatewayTicket";
const gatewayStartIndex = allGeneratedTypes.indexOf(gatewayStart);
const gatewayEndIndex = allGeneratedTypes.indexOf(gatewayEnd, gatewayStartIndex + gatewayStart.length);
if (gatewayStartIndex < 0 || gatewayEndIndex < 0) throw new Error("types.ts is missing its generated gateway-ticket section");
const gatewayGeneratedTypes = `${allGeneratedTypes.slice(0, gatewayStartIndex + gatewayStart.length)}${gatewayLines.join("\n")}${allGeneratedTypes.slice(gatewayEndIndex)}`;
const certificatePost = document.paths?.["/orgs/{org}/certificates"]?.post;
const certificate = document.components.schemas.CertificateRequest;
const certificateVariants = ["CertificateHostRequest", "CertificateHostGroupRequest"];
if (certificatePost?.operationId !== "createCertificates" ||
    JSON.stringify(certificatePost.parameters) !== JSON.stringify([
      { $ref: "#/components/parameters/org" },
      { name: "Idempotency-Key", in: "header", required: true, schema: { type: "string", format: "uuid", pattern: authPatterns.device_id } },
    ]) ||
    certificatePost["x-scoplen-required-device-scope"] !== "certificates:issue" ||
    JSON.stringify(certificatePost.security) !== JSON.stringify([{ accessToken: [], dpopProof: [] }]) ||
    certificatePost["x-scoplen-request-max-bytes"] !== 16384 ||
    certificatePost["x-scoplen-response-max-bytes"] !== 131072 ||
    certificatePost.responses?.["503"]?.content?.["application/problem+json"]?.schema?.oneOf?.map(value => value.$ref).join("|") !== "#/components/schemas/OrganizationStorageUnavailableProblem|#/components/schemas/OrganizationCommitOutcomeUnknownProblem" ||
    certificatePost.requestBody?.required !== true ||
    !certificatePost.requestBody.description?.includes("16384 bytes") ||
    certificatePost.requestBody.content?.["application/json"]?.schema?.$ref !== "#/components/schemas/CertificateRequest" ||
    !certificatePost.responses?.["201"]?.description?.includes("131072 bytes") ||
    certificatePost.responses?.["201"]?.content?.["application/json"]?.schema?.$ref !==
      "#/components/schemas/CertificateIssuanceResponse" ||
    certificatePost.responses?.["201"]?.headers?.ETag?.required !== true ||
    !certificatePost.responses?.["201"]?.headers?.ETag?.description?.includes("exactly equal") ||
    certificatePost.responses?.["201"]?.headers?.["Cache-Control"]?.schema?.const !== "no-store" ||
    certificatePost.responses?.["201"]?.headers?.Pragma?.schema?.const !== "no-cache" ||
    !["400", "default"].every((status) => certificatePost.responses?.[status]?.$ref === "#/components/responses/Problem") ||
    certificatePost.responses?.["409"]?.$ref !== "#/components/responses/CertificateConflict" ||
    certificatePost.responses?.["413"]?.$ref !== "#/components/responses/CertificateTooLarge" ||
    JSON.stringify(refs(certificate)) !== JSON.stringify(certificateVariants.map((name) => `#/components/schemas/${name}`))) {
  throw new Error("certificate issuance endpoint differs from D-88");
}
const certificateLines = [];
for (const [name, selector] of [[certificateVariants[0], "hosts"], [certificateVariants[1], "host_groups"]]) {
  const schema = document.components.schemas[name];
  const fields = ["public_key", selector, "remote_user", "ttl_seconds"];
  const properties = schema?.properties;
  if (schema?.type !== "object" || schema.additionalProperties !== false ||
      JSON.stringify(schema.required) !== JSON.stringify(fields) ||
      JSON.stringify(Object.keys(properties ?? {})) !== JSON.stringify(fields) ||
      properties.public_key.type !== "string" || properties.public_key.minLength !== 1 ||
      properties.public_key.maxLength !== 8192 ||
      properties.remote_user.type !== "string" || properties.remote_user.minLength !== 1 ||
      !properties.remote_user.description?.includes("255 UTF-8 bytes") ||
      properties[selector].type !== "array" || properties[selector].minItems !== 1 ||
      properties[selector].maxItems !== 64 || properties[selector].uniqueItems !== true ||
      properties[selector].items?.pattern !== authPatterns.device_id ||
      properties.ttl_seconds.type !== "integer" || properties.ttl_seconds.minimum !== 1 ||
      properties.ttl_seconds.maximum !== 86400) {
    throw new Error(`${name} differs from the bounded certificate request`);
  }
  const otherSelector = selector === "hosts" ? "host_groups" : "hosts";
  certificateLines.push(
    `export interface ${name} {`,
    "  public_key: string;",
    `  ${selector}: string[];`,
    `  ${otherSelector}?: never;`,
    "  remote_user: string;",
    "  ttl_seconds: number;",
    "}",
    "",
  );
}
certificateLines.push("export type CertificateRequest = CertificateHostRequest | CertificateHostGroupRequest;", "");
const certificateStart = "// BEGIN GENERATED CertificateRequest\n";
const certificateEnd = "// END GENERATED CertificateRequest";
const certificateStartIndex = gatewayGeneratedTypes.indexOf(certificateStart);
const certificateEndIndex = gatewayGeneratedTypes.indexOf(certificateEnd, certificateStartIndex + certificateStart.length);
if (certificateStartIndex < 0 || certificateEndIndex < 0) throw new Error("types.ts is missing its generated certificate-request section");
const requestGeneratedTypes = `${gatewayGeneratedTypes.slice(0, certificateStartIndex + certificateStart.length)}${certificateLines.join("\n")}${gatewayGeneratedTypes.slice(certificateEndIndex)}`;
const responseSchema = document.components.schemas.CertificateIssuanceResponse;
const responseFields = ["id", "etag", "created_at", "updated_at", "data"];
const responseProperties = responseSchema?.properties;
const responseData = responseProperties?.data;
if (responseSchema?.type !== "object" || responseSchema.additionalProperties !== true ||
    JSON.stringify(responseSchema.required) !== JSON.stringify(responseFields) ||
    JSON.stringify(Object.keys(responseProperties ?? {})) !== JSON.stringify(responseFields) ||
    responseProperties.id.pattern !== authPatterns.device_id ||
    responseProperties.etag.pattern !== '^"[!#-~]*"$' ||
    responseProperties.etag.minLength !== 2 || responseProperties.etag.maxLength !== 256 ||
    !["created_at", "updated_at"].every((field) =>
      responseProperties[field]?.type === "string" &&
      responseProperties[field]?.format === "date-time" &&
      responseProperties[field]?.pattern === authPatterns.server_time) ||
    responseData?.type !== "object" || responseData.additionalProperties !== true ||
    JSON.stringify(responseData.required) !== JSON.stringify(["certificate"]) ||
    JSON.stringify(Object.keys(responseData.properties ?? {})) !== JSON.stringify(["certificate"]) ||
    responseData.properties.certificate.type !== "string" ||
    responseData.properties.certificate.maxLength !== 90112 ||
    !responseData.properties.certificate.description?.includes("65536 bytes")) {
  throw new Error("certificate issuance response differs from D-90");
}
const responseLines = [
  "export interface CertificateIssuanceResponse {",
  "  id: string;",
  "  etag: string;",
  "  created_at: string;",
  "  updated_at: string;",
  "  data: CertificateIssuanceData;",
  "  [extension: string]: unknown;",
  "}",
  "",
  "export interface CertificateIssuanceData {",
  "  certificate: string;",
  "  [extension: string]: unknown;",
  "}",
];
const responseStart = "// BEGIN GENERATED CertificateIssuanceResponse\n";
const responseEnd = "// END GENERATED CertificateIssuanceResponse";
const responseStartIndex = requestGeneratedTypes.indexOf(responseStart);
const responseEndIndex = requestGeneratedTypes.indexOf(responseEnd, responseStartIndex + responseStart.length);
if (responseStartIndex < 0 || responseEndIndex < 0) throw new Error("types.ts is missing its generated certificate-response section");
const finalGeneratedTypes = `${requestGeneratedTypes.slice(0, responseStartIndex + responseStart.length)}${responseLines.join("\n")}\n${requestGeneratedTypes.slice(responseEndIndex)}`;
const accountGet = document.paths?.["/accounts/me"]?.get;
const accountSchema = document.components?.schemas?.AccountProfile;
const accountProperties = accountSchema?.properties;
const accountData = accountProperties?.data;
const accountFields = ["id", "etag", "created_at", "updated_at", "data"];
if (accountGet?.operationId !== "getCurrentAccount" || accountGet.requestBody ||
    accountGet["x-scoplen-required-device-scope"] !== "account:read" ||
    !accountGet.description?.includes("403 policy.denied, changed=false and retryable=false") ||
    !accountGet.description?.includes("unmapped protected routes fail closed") ||
    !accountGet.description?.includes("4096 bytes") ||
    accountGet.responses?.["200"]?.content?.["application/json"]?.schema?.$ref !== "#/components/schemas/AccountProfile" ||
    accountGet.responses["200"].headers?.ETag?.required !== true ||
    !accountGet.responses["200"].headers.ETag.description?.includes("exactly equal") ||
    accountGet.responses["200"].headers.ETag.schema?.pattern !== '^"[!#-~]*"$' ||
    accountGet.responses["200"].headers.ETag.schema?.minLength !== 2 ||
    accountGet.responses["200"].headers.ETag.schema?.maxLength !== 256 ||
    accountGet.responses["200"].headers?.["Cache-Control"]?.required !== true ||
    accountGet.responses["200"].headers?.["Cache-Control"]?.schema?.const !== "no-store" ||
    accountGet.responses["200"].headers?.Pragma?.required !== true ||
    accountGet.responses["200"].headers?.Pragma?.schema?.const !== "no-cache" ||
    accountGet.responses?.default?.$ref !== "#/components/responses/Problem" ||
    accountSchema?.type !== "object" || accountSchema.additionalProperties !== true ||
    JSON.stringify(accountSchema.required) !== JSON.stringify(accountFields) ||
    JSON.stringify(Object.keys(accountProperties ?? {})) !== JSON.stringify(accountFields) ||
    accountProperties.id.pattern !== authPatterns.device_id ||
    accountProperties.etag.pattern !== '^"[!#-~]*"$' ||
    accountProperties.etag.minLength !== 2 || accountProperties.etag.maxLength !== 256 ||
    !["created_at", "updated_at"].every((field) =>
      accountProperties[field]?.type === "string" &&
      accountProperties[field]?.format === "date-time" &&
      accountProperties[field]?.pattern === authPatterns.server_time) ||
    accountData?.type !== "object" || accountData.additionalProperties !== true ||
    JSON.stringify(accountData.required) !== JSON.stringify(["email"]) ||
    JSON.stringify(Object.keys(accountData.properties ?? {})) !== JSON.stringify(["email"]) ||
    JSON.stringify(accountData.properties.email.type) !== JSON.stringify(["string", "null"]) ||
    accountData.properties.email.minLength !== 1 ||
    accountData.properties.email.maxLength !== 320 ||
    !accountData.properties.email.description?.includes("320 UTF-8 bytes")) {
  throw new Error("current-account profile differs from D-99");
}
const accountLines = [
  "export interface AccountProfile {",
  "  id: string;",
  "  etag: string;",
  "  created_at: string;",
  "  updated_at: string;",
  "  data: AccountProfileData;",
  "  [extension: string]: unknown;",
  "}",
  "",
  "export interface AccountProfileData {",
  "  email: string | null;",
  "  [extension: string]: unknown;",
  "}",
];
const accountStart = "// BEGIN GENERATED AccountProfile\n";
const accountEnd = "// END GENERATED AccountProfile";
const accountStartIndex = finalGeneratedTypes.indexOf(accountStart);
const accountEndIndex = finalGeneratedTypes.indexOf(accountEnd, accountStartIndex + accountStart.length);
if (accountStartIndex < 0 || accountEndIndex < 0) throw new Error("types.ts is missing its generated account-profile section");
const completeGeneratedTypes = `${finalGeneratedTypes.slice(0, accountStartIndex + accountStart.length)}${accountLines.join("\n")}\n${finalGeneratedTypes.slice(accountEndIndex)}`;
const generatedPaths = `// SPDX-License-Identifier: Apache-2.0\n// Generated by openapi/generate.mjs.\nexport const controlPlanePaths = ${JSON.stringify(paths, null, 2)} as const;\n`;
const operatorStart = "// BEGIN GENERATED OperatorAuthentication\n";
const operatorEnd = "// END GENERATED OperatorAuthentication";
const operatorStartIndex = completeGeneratedTypes.indexOf(operatorStart);
const operatorEndIndex = completeGeneratedTypes.indexOf(operatorEnd, operatorStartIndex + operatorStart.length);
if (operatorStartIndex < 0 || operatorEndIndex < 0) throw new Error("types.ts is missing its generated Operator section");
const completeOperatorTypes = `${completeGeneratedTypes.slice(0, operatorStartIndex + operatorStart.length)}${generateOperatorTypes(document)}${completeGeneratedTypes.slice(operatorEndIndex)}`;
const deviceStart = "// BEGIN GENERATED AccountDeviceStatements\n";
const deviceEnd = "// END GENERATED AccountDeviceStatements";
const deviceStartIndex = completeOperatorTypes.indexOf(deviceStart);
const deviceEndIndex = completeOperatorTypes.indexOf(deviceEnd, deviceStartIndex + deviceStart.length);
if (deviceStartIndex < 0 || deviceEndIndex < 0) throw new Error("types.ts is missing its generated account-device section");
const completeDeviceTypes = `${completeOperatorTypes.slice(0, deviceStartIndex + deviceStart.length)}${generateAccountDeviceTypes(document)}${completeOperatorTypes.slice(deviceEndIndex)}`;
const accountStartMarker = "// BEGIN GENERATED AccountAdmission\n";
const accountEndMarker = "// END GENERATED AccountAdmission";
const accountBegin = completeDeviceTypes.indexOf(accountStartMarker);
const accountFinish = completeDeviceTypes.indexOf(accountEndMarker, accountBegin + accountStartMarker.length);
if (accountBegin < 0 || accountFinish < 0) throw new Error("types.ts lacks AccountAdmission markers");
const completeAccountTypes = `${completeDeviceTypes.slice(0, accountBegin + accountStartMarker.length)}${generateAccountAdmissionTypes(document)}${completeDeviceTypes.slice(accountFinish)}`;
const orgStart = "// BEGIN GENERATED Organizations\n";
const orgEnd = "// END GENERATED Organizations";
const orgBegin = completeAccountTypes.indexOf(orgStart);
const orgFinish = completeAccountTypes.indexOf(orgEnd, orgBegin + orgStart.length);
if (orgBegin < 0 || orgFinish < 0) throw new Error("types.ts lacks Organizations markers");
const completeOrganizationTypes = `${completeAccountTypes.slice(0, orgBegin + orgStart.length)}${generateOrganizationTypes(document)}${completeAccountTypes.slice(orgFinish)}`;
const teamStart = "// BEGIN GENERATED TeamMembership\n";
const teamEnd = "// END GENERATED TeamMembership";
const teamBegin = completeOrganizationTypes.indexOf(teamStart);
const teamFinish = completeOrganizationTypes.indexOf(teamEnd, teamBegin + teamStart.length);
if (teamBegin < 0 || teamFinish < 0) throw new Error("types.ts lacks TeamMembership markers");
const completeTeamTypes = `${completeOrganizationTypes.slice(0, teamBegin + teamStart.length)}${generateTeamTypes(document)}${completeOrganizationTypes.slice(teamFinish)}`;
const inventoryStart = "// BEGIN GENERATED OrganizationInventory\n";
const inventoryEnd = "// END GENERATED OrganizationInventory";
const inventoryBegin = completeTeamTypes.indexOf(inventoryStart);
const inventoryFinish = completeTeamTypes.indexOf(inventoryEnd, inventoryBegin + inventoryStart.length);
if (inventoryBegin < 0 || inventoryFinish < 0) throw new Error("types.ts lacks OrganizationInventory markers");
const completeInventoryTypes = completeTeamTypes.slice(0, inventoryBegin + inventoryStart.length) +
  generateInventoryTypes(document) + completeTeamTypes.slice(inventoryFinish);
const groupPolicyStart = "// BEGIN GENERATED GroupPolicy\n";
const groupPolicyEnd = "// END GENERATED GroupPolicy";
const groupPolicyBegin = completeInventoryTypes.indexOf(groupPolicyStart);
const groupPolicyFinish = completeInventoryTypes.indexOf(groupPolicyEnd, groupPolicyBegin + groupPolicyStart.length);
if (groupPolicyBegin < 0 || groupPolicyFinish < 0) throw new Error("types.ts lacks GroupPolicy markers");
const completeGroupPolicyTypes = `${completeInventoryTypes.slice(0, groupPolicyBegin + groupPolicyStart.length)}${generateGroupPolicyTypes(document)}${completeInventoryTypes.slice(groupPolicyFinish)}`;
const caStart = "// BEGIN GENERATED UserCa\n";
const caEnd = "// END GENERATED UserCa";
const caBegin = completeGroupPolicyTypes.indexOf(caStart);
const caFinish = completeGroupPolicyTypes.indexOf(caEnd, caBegin + caStart.length);
if (caBegin < 0 || caFinish < 0) throw new Error("types.ts lacks UserCa markers");
const completeCaTypes = `${completeGroupPolicyTypes.slice(0, caBegin + caStart.length)}${generateUserCaTypes(document)}${completeGroupPolicyTypes.slice(caFinish)}`;
const browserStart = "// BEGIN GENERATED AccountBrowser\n";
const browserEnd = "// END GENERATED AccountBrowser";
const browserBegin = completeCaTypes.indexOf(browserStart);
const browserFinish = completeCaTypes.indexOf(browserEnd, browserBegin + browserStart.length);
if (browserBegin < 0 || browserFinish < 0) throw new Error("types.ts lacks AccountBrowser markers");
const completeBrowserTypes = completeCaTypes.slice(0, browserBegin + browserStart.length) +
  generateAccountBrowserTypes(document) + completeCaTypes.slice(browserFinish);
const auditStart = "// BEGIN GENERATED Audit\n";
const auditEnd = "// END GENERATED Audit";
const auditBegin = completeBrowserTypes.indexOf(auditStart);
const auditFinish = completeBrowserTypes.indexOf(auditEnd, auditBegin + auditStart.length);
if (auditBegin < 0 || auditFinish < 0) throw new Error("types.ts lacks Audit markers");
const completeAuditTypes = completeBrowserTypes.slice(0, auditBegin + auditStart.length) +
  generateAuditTypes(document) + completeBrowserTypes.slice(auditFinish);
const grantStart = "// BEGIN GENERATED Grants\n";
const grantEnd = "// END GENERATED Grants";
const grantBegin = completeAuditTypes.indexOf(grantStart);
const grantFinish = completeAuditTypes.indexOf(grantEnd, grantBegin + grantStart.length);
if (grantBegin < 0 || grantFinish < 0) throw new Error("types.ts lacks Grants markers");
const completeGrantTypes = completeAuditTypes.slice(0, grantBegin + grantStart.length) +
  generateGrantTypes(document) + completeAuditTypes.slice(grantFinish);
const accessRequestStart = "// BEGIN GENERATED AccessRequests\n";
const accessRequestEnd = "// END GENERATED AccessRequests";
const accessRequestBegin = completeGrantTypes.indexOf(accessRequestStart);
const accessRequestFinish = completeGrantTypes.indexOf(accessRequestEnd, accessRequestBegin + accessRequestStart.length);
if (accessRequestBegin < 0 || accessRequestFinish < 0) throw new Error("types.ts lacks AccessRequests markers");
const completeAccessRequestTypes = completeGrantTypes.slice(0, accessRequestBegin + accessRequestStart.length) +
  generateAccessRequestTypes(document) + completeGrantTypes.slice(accessRequestFinish);
const draftStart = "// BEGIN GENERATED AuthConnectionDraft\n";
const draftEnd = "// END GENERATED AuthConnectionDraft";
const draftBegin = completeAccessRequestTypes.indexOf(draftStart);
const draftFinish = completeAccessRequestTypes.indexOf(draftEnd, draftBegin + draftStart.length);
if (draftBegin < 0 || draftFinish < 0) throw new Error("types.ts lacks AuthConnectionDraft markers");
const completeDraftTypes = completeAccessRequestTypes.slice(0, draftBegin + draftStart.length) +
  generateAuthDraftTypes(document) + completeAccessRequestTypes.slice(draftFinish);
const connectionStart = "// BEGIN GENERATED AuthConnection\n";
const connectionEnd = "// END GENERATED AuthConnection";
const connectionBegin = completeDraftTypes.indexOf(connectionStart);
const connectionFinish = completeDraftTypes.indexOf(connectionEnd, connectionBegin + connectionStart.length);
if (connectionBegin < 0 || connectionFinish < 0) throw new Error("types.ts lacks AuthConnection markers");
const completeConnectionTypes = completeDraftTypes.slice(0, connectionBegin + connectionStart.length) +
  generateAuthConnectionTypes(document) + completeDraftTypes.slice(connectionFinish);
const linkStart = "// BEGIN GENERATED OrganizationMemberLink\n";
const linkEnd = "// END GENERATED OrganizationMemberLink";
const linkBegin = completeConnectionTypes.indexOf(linkStart);
const linkFinish = completeConnectionTypes.indexOf(linkEnd, linkBegin + linkStart.length);
if (linkBegin < 0 || linkFinish < 0) throw new Error("types.ts lacks OrganizationMemberLink markers");
const completeLinkTypes = completeConnectionTypes.slice(0, linkBegin + linkStart.length) +
  generateMemberLinkTypes(document) + generateDeviceProofTypes(document) +
  generateGovernanceTypes(document) + generateHostedTeamBindingTypes(document) + completeConnectionTypes.slice(linkFinish);
const personalStart = "// BEGIN GENERATED HostedPersonalRegistration\n";
const personalEnd = "// END GENERATED HostedPersonalRegistration";
const personalBegin = completeLinkTypes.indexOf(personalStart);
const personalFinish = completeLinkTypes.indexOf(personalEnd, personalBegin + personalStart.length);
if (personalBegin < 0 || personalFinish < 0) throw new Error("types.ts lacks HostedPersonalRegistration markers");
const completeTypes = completeLinkTypes.slice(0, personalBegin + personalStart.length) +
  generateHostedPersonalRegistrationTypes(document) + completeLinkTypes.slice(personalFinish);
const outputs = [[new URL("generated-paths.ts", root), generatedPaths], [typesUrl, completeTypes]];
if (process.argv.includes("--check")) {
  for (const [url, expected] of outputs) {
    const actual = (await readFile(url, "utf8")).replaceAll("\r\n", "\n");
    if (actual !== expected) throw new Error(`${url.pathname} is stale; run the OpenAPI generator`);
  }
} else {
  for (const [url, generated] of outputs) {
    const existing = (await readFile(url, "utf8")).replaceAll("\r\n", "\n");
    if (existing !== generated) await writeFile(url, generated);
  }
}
console.log(`validated OpenAPI 3.1 contract with ${paths.length} paths`);

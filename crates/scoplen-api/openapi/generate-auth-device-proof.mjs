// SPDX-License-Identifier: Apache-2.0
import { isDeepStrictEqual } from "node:util";
import { header, headers, object, org, response, schema, tag, time, uuid } from "./generate-auth-connection-draft.mjs";

const root = "/orgs/{org}/auth-proof";
const scope = "auth-proof:establish";
const attempt = { name: "attempt", in: "path", required: true, schema: uuid };
const origin = header("Origin", { type: "string", format: "uri", description: "Exact trusted browser Origin." });
const readOrigin = { ...origin, required: false };
const context = { organization_id: uuid, membership_id: uuid };
const attemptFields = { id: uuid, ...context, device_id: uuid, link_id: uuid,
  connection_revision: uuid, expires_at: time };
const privateFields = ["sub", "subject", "subject_digest", "subject_comparison", "comparison_value",
  "claims", "client_secret", "access_token", "refresh_token", "id_token"];

function publicObject(fields, cap, excluded = []) {
  return { ...object(fields, true), "x-scoplen-max-bytes": cap,
    not: { anyOf: [...privateFields, ...excluded].map(name => ({ required: [name] })) } };
}

const errors = {
  400: response("OrganizationInvalidRequest"), 401: response("OrganizationAuthenticationRequired"),
  403: response("OrganizationDenied"), 404: response("OrganizationNotFound"),
  429: response("GroupPolicyRateLimited"), 503: response("OrganizationStorageUnavailable"),
};
const unknown = { description: "Unconfirmed write. The original attempt can be inspected or left to expire.",
  headers, content: { "application/problem+json": { schema: { oneOf: [
    schema("OrganizationStorageUnavailableProblem"), schema("OrganizationUpdateCommitOutcomeUnknownProblem"),
  ] } } } };
const json = (name, description, fields = headers) => ({ description, headers: fields,
  content: { "application/json": { schema: schema(name) } } });

function operation(operationId, description, parameters, responses, cap, options = {}) {
  return { operationId, description, parameters, security: [{ accountBrowserAccess: [], dpopProof: [] }],
    "x-scoplen-required-browser-scope": scope, "x-scoplen-fetch-credentials": "omit",
    "x-scoplen-request-max-bytes": 0, "x-scoplen-response-max-bytes": cap,
    "x-scoplen-problem-max-bytes": 4096, responses: { ...errors, ...responses }, ...options };
}

export function deviceProofDefinitions() {
  const schemas = {
    OrganizationDeviceProofStartRequest: { ...object({ device_id: uuid }, false), "x-scoplen-max-bytes": 512 },
    OrganizationProofDevice: object({ id: uuid, display_name: { type: "string", maxLength: 128,
      "x-scoplen-max-utf8-bytes": 128, pattern: "^[^\\u0000-\\u001f\\u007f-\\u009f]*$" }, enrolled_at: time }, false),
    OrganizationProofDevicePage: publicObject({ ...context,
      items: { type: "array", maxItems: 50, items: schema("OrganizationProofDevice") },
      next_cursor: { anyOf: [uuid, { type: "null" }] } }, 65536, ["authorization_url", "proof_expires_at"]),
    OrganizationDeviceProofAttempt: { oneOf: [
      publicObject({ ...attemptFields, status: { type: "string", enum: ["pending", "failed"] } }, 8192,
        ["authorization_url", "proof_expires_at"]),
      publicObject({ ...attemptFields, status: { type: "string", const: "verified" }, proof_expires_at: time }, 8192,
        ["authorization_url"]),
    ] },
    OrganizationDeviceProofStarted: publicObject({ ...attemptFields, status: { type: "string", const: "pending" },
      authorization_url: { type: "string", format: "uri", pattern: "^[Hh][Tt][Tt][Pp][Ss]://" } }, 8192, ["proof_expires_at"]),
  };
  const cookie = { required: true, schema: { type: "string" },
    description: "__Host-spl-auth-proof-<state_digest>. Path=/; HttpOnly; Secure; SameSite=Lax; no Domain. Expiry is bounded by the attempt." };
  const paths = {
    [root + "/devices"]: { get: operation("listOrganizationProofDevices",
      "List the active linked member's own eligible Devices in ascending ID order. Validate Origin when supplied.",
      [org, readOrigin, { name: "limit", in: "query", schema: { type: "integer", minimum: 1, maximum: 50, default: 50 } },
        { name: "cursor", in: "query", schema: uuid }],
      { 200: json("OrganizationProofDevicePage", "Eligible Device metadata owned by this Account.") }, 65536) },
    [root + "/attempts"]: { post: operation("startOrganizationDeviceProof",
      "Start provider sign-in for the selected eligible Device, current link and reviewed connection. A lost start is never replayed.",
      [org, origin, header("If-Match", tag)], { 201: json("OrganizationDeviceProofStarted", "Pending attempt and provider navigation.",
        { ...headers, "Set-Cookie": cookie }), 409: response("OrganizationConflict"),
      412: response("OrganizationPreconditionFailed"), 428: response("OrganizationPreconditionRequired"), 503: unknown,
      413: { description: "Start body exceeds 512 bytes.", headers, content: { "application/problem+json": { schema: schema("ProblemDetails") } } },
      415: { description: "Start requires application/json.", headers, content: { "application/problem+json": { schema: schema("ProblemDetails") } } } }, 8192,
      { "x-scoplen-fetch-credentials": "same-origin", "x-scoplen-request-max-bytes": 512,
        "x-scoplen-original-password-max-age-seconds": 300,
        requestBody: { required: true, content: { "application/json": { schema: schema("OrganizationDeviceProofStartRequest") } } } }) },
    [root + "/attempts/{attempt}"]: {
      get: operation("readOrganizationDeviceProof", "Read only the original eligible family's attempt. Validate Origin when supplied.",
        [org, attempt, readOrigin], { 200: json("OrganizationDeviceProofAttempt", "Current outcome of the original attempt.") }, 8192),
      delete: operation("abandonOrganizationDeviceProof", "Abandon a pending attempt without withdrawing existing Device evidence.",
        [org, attempt, origin], { 204: { description: "Abandoned. Empty body.", headers },
          409: response("OrganizationConflict"), 503: unknown }, 0),
    },
  };
  return { schemas, paths };
}

export function deviceProofBrowserOperations() {
  return Object.entries(deviceProofDefinitions().paths).flatMap(([path, operations]) =>
    Object.keys(operations).map(method => ({ method: method.toUpperCase(), path: "/api/v1" + path,
      scopes: [scope], writerReceipt: false })));
}

export function generateDeviceProofTypes(document) {
  const definitions = deviceProofDefinitions();
  if (!isDeepStrictEqual(Object.keys(document.paths).filter(path => path.startsWith(root)).sort(),
    Object.keys(definitions.paths).sort())) throw new Error("D-174 path set drift");
  for (const [name, value] of Object.entries(definitions.schemas)) {
    if (!isDeepStrictEqual(document.components.schemas[name], value)) throw new Error(`D-174 schema drift: ${name}`);
  }
  for (const [path, value] of Object.entries(definitions.paths)) {
    if (!isDeepStrictEqual(document.paths[path], value)) throw new Error(`D-174 operation drift: ${path}`);
  }
  return `export interface OrganizationDeviceProofStartRequest { device_id: string; }
export interface OrganizationProofDevice { id: string; display_name: string; enrolled_at: string; }
export interface OrganizationProofDevicePage extends OrganizationLinkContext {
  items: OrganizationProofDevice[]; next_cursor: string | null; authorization_url?: never; proof_expires_at?: never;
}
interface OrganizationDeviceProofFields extends OrganizationLinkContext {
  id: string; device_id: string; link_id: string; connection_revision: string; expires_at: string;
}
export type OrganizationDeviceProofAttempt = OrganizationDeviceProofFields & (
  { status: "pending" | "failed"; proof_expires_at?: never; authorization_url?: never } |
  { status: "verified"; proof_expires_at: string; authorization_url?: never }
);
export interface OrganizationDeviceProofStarted extends OrganizationDeviceProofFields {
  status: "pending"; authorization_url: string; proof_expires_at?: never;
}
`;
}

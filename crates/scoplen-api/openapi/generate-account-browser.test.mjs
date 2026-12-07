// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import test from "node:test";
import { readFile } from "node:fs/promises";
import { accountBrowserDefinitions, generateAccountBrowserTypes, initialAccountBrowserScope } from "./generate-account-browser.mjs";
import { generateGovernanceTypes } from "./generate-auth-governance.mjs";
import { generateHostedTeamBindingTypes } from "./generate-hosted-team-binding.mjs";

const authored = JSON.parse(await readFile(new URL("v1.yaml", import.meta.url), "utf8"));

test("D-140 exact four endpoints reuse shared shapes and independent principal", async () => {
  const expected = accountBrowserDefinitions();
  assert.equal(Object.keys(expected.paths).length, 4);
  assert.equal(expected.operations.length, 92);
  assert.equal(new Set(expected.operations.map(({ method, path }) => `${method} ${path}`)).size, 92);
  const types = generateAccountBrowserTypes(authored);
  assert.match(types, /AccountBrowserPasswordLoginRequest = AccountPasswordLoginRequest/);
  assert.match(types, /AccountBrowserLogoutResponse = OperatorLogoutResponse/);
  const index = await readFile(new URL("index.ts", import.meta.url), "utf8");
  const declarations = await readFile(new URL("types.ts", import.meta.url), "utf8");
  for (const name of ["AccountBrowserPasswordOptionsRequest", "AccountBrowserPasswordOptionsResponse", "AccountBrowserPasswordLoginRequest", "AccountBrowserPasswordLoginResponse", "AccountBrowserRefreshRequest", "AccountBrowserRefreshResponse", "AccountBrowserLogoutRequest", "AccountBrowserLogoutResponse", "initialAccountBrowserScope", "accountBrowserOperations"]) assert.ok(index.includes(name), `public export ${name}`);
  for (const name of Object.keys(expected.schemas)) assert.ok(declarations.includes(`${name}: ${name};`), `components schema ${name}`);
  assert.equal(initialAccountBrowserScope.split(" ").length, 21);
  assert.equal(authored.paths["/auth/accounts/browser/password/login"].post["x-scoplen-initial-browser-scope"], initialAccountBrowserScope);
  const refresh = authored.paths["/auth/accounts/browser/refresh"].post;
  assert.equal(refresh["x-scoplen-initial-browser-scope"], undefined);
  assert.equal(refresh["x-scoplen-refresh-scope-ceiling"], "original-family");
  for (const kind of ["trust-records", "gateway-networks", "certificate-authorities", "certificates", "/sync/", "/admin/", "/accounts/me/devices"]) assert.ok(expected.operations.every(operation => !operation.path.includes(kind)));
  assert.equal(expected.operations.filter(operation => operation.writerReceipt).length, 18);
});

test("D-155 adds exactly five existing Snippet routes with unchanged inventory scopes", () => {
  const { operations } = accountBrowserDefinitions();
  assert.deepEqual(operations.filter(operation => operation.path.includes("/snippets")), [
    { method: "GET", path: "/api/v1/orgs/{org}/snippets", scopes: ["inventory:read"], writerReceipt: false },
    { method: "GET", path: "/api/v1/orgs/{org}/snippets/{id}", scopes: ["inventory:read"], writerReceipt: false },
    { method: "POST", path: "/api/v1/orgs/{org}/snippets", scopes: ["inventory:write"], writerReceipt: true },
    { method: "PUT", path: "/api/v1/orgs/{org}/snippets/{id}", scopes: ["inventory:write"], writerReceipt: false },
    { method: "DELETE", path: "/api/v1/orgs/{org}/snippets/{id}", scopes: ["inventory:write"], writerReceipt: false },
  ]);
  assert.equal(initialAccountBrowserScope, "access-requests:decide access-requests:read access-requests:write account:read audit:read auth-connection:manage auth-drafts:manage auth-governance:manage auth-links:self auth-links:withdraw auth-proof:establish auth-test:run inventory:read inventory:write orgs:create orgs:read orgs:write policies:read policies:write teams:join teams:manage");
});

test("D-175 governance is browser-only and returns no credential", () => {
  const path = "/orgs/{org}/auth-governance";
  assert.deepEqual(accountBrowserDefinitions().operations.filter(op => op.path === "/api/v1" + path),
    ["GET", "PUT", "DELETE"].map(method => ({
      method, path: "/api/v1" + path, scopes: ["auth-governance:manage"], writerReceipt: false,
    })));
  assert.match(generateGovernanceTypes(authored), /status: "disabled"; connection_revision: null/);
  for (const mutate of [
    d => d.paths[path].get.security.push({ accessToken: [], dpopProof: [] }),
    d => { delete d.paths[path].put["x-scoplen-original-password-max-age-seconds"]; },
    d => { d.components.schemas.OrganizationAuthGovernanceSetting.oneOf[0].properties.api_key = { type: "string" }; },
    d => { d.paths[path + "/"] = d.paths[path]; },
  ]) {
    const copy = structuredClone(authored); mutate(copy);
    assert.throws(() => generateGovernanceTypes(copy), /D-175/);
  }
});

test("D-140 generator rejects byte limits, profile, cookie, scopes and writer drift", () => {
  for (const mutate of [
    d => { d.paths["/auth/accounts/browser/refresh"].post["x-scoplen-request-max-bytes"] = 4096; },
    d => { d.components.schemas.AccountBrowserRefreshResponse.allOf[1].properties.expires_in.const = 601; },
    d => { d.components.schemas.AccountBrowserRefreshResponse.allOf[1].not.anyOf.pop(); },
    d => { delete d.paths["/auth/accounts/browser/password/login"].post.responses["200"].headers["Set-Cookie"]; },
    d => { d["x-scoplen-account-browser-operations"][0].scopes = ["keys:read"]; },
    d => { d["x-scoplen-account-browser-operations"].find(operation => operation.writerReceipt).writerReceipt = false; },
    d => { delete d.components.securitySchemes.accountBrowserAccess; },
    d => { delete d.paths["/orgs/{org}/hosts"].get; },
    d => { delete d.paths["/orgs/{org}/snippets"].post; },
    d => { delete d.paths["/orgs/{org}/snippets/{id}"].put; },
    d => { d["x-scoplen-account-browser-operations"].find(operation => operation.path.endsWith("/snippets") && operation.method === "POST").writerReceipt = false; },
  ]) {
    const copy = structuredClone(authored); mutate(copy);
    assert.throws(() => generateAccountBrowserTypes(copy), /D-140/);
  }
});

test("D-181 defines exact neutral hosting schemas and keeps native Owner operations separate", () => {
  const service = "/hosting/team-bindings";
  const review = "/orgs/{org}/hosting/team-bindings/{attempt}";
  assert.deepEqual(authored.paths[service].post.security, [{ hostedTeamServiceAccess: [] }]);
  assert.deepEqual(authored.paths[review + "/approve"].post.security, [{ accountBrowserAccess: [], dpopProof: [] }]);
  assert.equal(authored.paths[review + "/approve"].post["x-scoplen-original-password-max-age-seconds"], 300);
  const uncertain = authored.paths[service + "/{attempt}/redeem"].post.responses["503"].content["application/problem+json"].schema.oneOf[1].$ref;
  assert.equal(uncertain, "#/components/schemas/OrganizationCommitOutcomeUnknownProblem");
  assert.equal(authored.components.schemas.OrganizationCommitOutcomeUnknownProblem.allOf[1].properties.retryable.const, true);
  assert.equal(authored.paths["/auth/accounts/browser/password/login"].post["x-scoplen-hosted-team-browser-scope"], "hosting:bind");
  assert.ok(!initialAccountBrowserScope.includes("hosting:bind"));
  const schemas = authored.components.schemas;
  const context = ["id", "hosting_origin", "deployment_origin", "allocation_id", "hosting_tenant_id"];
  for (const [name, fields] of [
    ["HostedTeamBindingStart", ["id", "hosting_tenant_id"]],
    ["HostedTeamBindingAttempt", [...context, "status", "expires_at"]],
    ["HostedTeamBindingReceipt", [...context, "organization_id", "redeemed_at"]],
  ]) {
    assert.equal(schemas[name].additionalProperties, false);
    assert.deepEqual(schemas[name].required, fields);
    assert.deepEqual(Object.keys(schemas[name].properties), fields);
  }
  assert.match(generateHostedTeamBindingTypes(authored), /interface HostedTeamBindingReceipt/);
  for (const mutate of [
    d => { d.paths[service].post.security = [{ accountBrowserAccess: [], dpopProof: [] }]; },
    d => { delete d.paths[review + "/approve"].post["x-scoplen-original-password-max-age-seconds"]; },
    d => { d.components.schemas.HostedTeamBindingReceipt.additionalProperties = true; },
    d => { d.components.schemas.HostedTeamBindingStart.required[1] = "cloud_account_id"; },
    d => { d.components.schemas.HostedTeamBindingReceipt.properties.cloud_origin = { type: "string" }; },
    d => { d.security = [{ hostedTeamServiceAccess: [] }]; },
    d => { d.paths["/orgs/{org}/members"].get.security.push({ hostedTeamServiceAccess: [] }); },
  ]) {
    const copy = structuredClone(authored); mutate(copy);
    assert.throws(() => generateHostedTeamBindingTypes(copy), /D-181/);
  }
});

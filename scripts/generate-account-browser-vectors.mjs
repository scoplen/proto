// SPDX-License-Identifier: Apache-2.0
// Independent Node SHA-256 known answers and D-140 lexical/route examples.
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";

const vectors = [];
const add = (id, kind, input, expected = "rejected") => vectors.push({ id: `account-browser-${id}-v1`, kind: `account.browser.${kind}`, input: typeof input === "string" ? input : JSON.stringify(input), expected: typeof expected === "string" ? expected : JSON.stringify(expected) });
const bytes = Buffer.from(Array.from({ length: 32 }, (_, i) => i));
const access = `ab1_${bytes.toString("base64url")}`, refresh = `ar1_${bytes.toString("base64url")}`;
for (const [kind, token, domain] of [["access", access, "spl-account-browser-access-v1"], ["refresh", refresh, "spl-account-browser-refresh-v1"]]) {
  add(`${kind}-digest`, `${kind}.digest`, token, createHash("sha256").update(domain, "ascii").update(Buffer.from([0])).update(token, "ascii").digest("hex"));
  for (const [name, value] of [["padding", `${token}=`], ["short", token.slice(0, -1)], ["long", `${token}A`], ["wrong-profile", kind === "access" ? refresh : access], ["jwt", "eyJhbGciOiJFZERTQSJ9.e30.c2ln"], ["tail", token.slice(0, -1) + "_"], ["space", ` ${token}`]]) add(`${kind}-${name}`, `${kind}.reject`, value);
}
const options = { attempt_id: bytes.toString("base64url"), profile: 1, salt: bytes.subarray(0, 16).toString("base64url"), expires_at_ms: "1700000120000" };
const login = { attempt_id: options.attempt_id, auth_secret: Buffer.alloc(32, 7).toString("base64url") };
const session = { access_token: access, token_type: "DPoP", expires_in: 600, refresh_expires_in: 2592000 };
for (const [kind, value] of [["options.request", { username: "alice" }], ["options.response", options], ["login.request", login], ["login.response", session], ["refresh.request", {}], ["refresh.response", { ...session, refresh_expires_in: 123 }], ["logout.request", {}], ["logout.response", { revoked: true }]]) {
  add(`${kind}-valid`, kind, value, value);
  add(`${kind}-duplicate`, `${kind}.reject`, JSON.stringify(value).replace(/}$/, ',"duplicate":{"x":1,"x":2}}'));
  add(`${kind}-trailing`, `${kind}.reject`, `${JSON.stringify(value)}{}`);
}
for (const kind of ["login.response", "refresh.response"]) {
  add(`${kind}-extensions`, kind, { ...session, extra: { safe: true } }, session);
  for (const field of ["refresh_token", "admission_token", "snapshot"]) for (const [label, value] of [["null", null], ["string", ""], ["object", {}]]) add(`${kind}-${field}-${label}`, `${kind}.reject`, { ...session, [field]: value });
  for (const [field, value] of [["expires_in", 599], ["expires_in", 601], ["refresh_expires_in", 0], ["refresh_expires_in", 2592001], ["access_token", refresh]]) add(`${kind}-${field}-${value}`, `${kind}.reject`, { ...session, [field]: value });
}
add("login-response-short-family", "login.response.reject", { ...session, refresh_expires_in: 123 });
add("logout-false", "logout.response.reject", { revoked: false });
add("logout-extension", "logout.response.reject", { revoked: true, extra: null });
add("options-extension", "options.response", { ...options, extra: 1 }, options);
add("options-request-field", "options.request.reject", { username: "alice", family_id: "chosen" });
add("login-request-field", "login.request.reject", { ...login, device_id: "chosen" });
add("scope", "scope", "initial", "access-requests:decide access-requests:read access-requests:write account:read audit:read auth-connection:manage auth-drafts:manage auth-governance:manage auth-links:self auth-links:withdraw auth-proof:establish auth-test:run inventory:read inventory:write orgs:create orgs:read orgs:write policies:read policies:write teams:join teams:manage");
const operation = (method, path, scopes, writerReceipt = false, fetchCredentials) => add(`operation-${vectors.length}`, "operation", { method, path }, { scopes, writerReceipt, fetchCredentials });
operation("GET", "/api/v1/accounts/me", ["account:read"]);
for (const [method, suffix, scopes] of [["POST", "", ["orgs:create"]], ["GET", "", ["orgs:read"]], ["GET", "/{org}", ["orgs:read"]], ["PATCH", "/{org}", ["orgs:write"]]]) operation(method, `/api/v1/orgs${suffix}`, scopes);
for (const [method, path, scopes] of [["GET", "invitations", ["teams:manage"]], ["POST", "invitations", ["teams:manage"]], ["GET", "invitations/{invitation}", ["teams:join", "teams:manage"]], ["DELETE", "invitations/{invitation}", ["teams:manage"]], ["POST", "invitations/{invitation}/accept", ["teams:join"]], ["GET", "members", ["teams:manage"]], ["GET", "members/{membership}", ["teams:manage"]], ["PATCH", "members/{membership}", ["teams:manage"]], ["DELETE", "members/{membership}", ["teams:join", "teams:manage"]], ["POST", "dissolve", ["teams:manage"]]]) operation(method, `/api/v1/orgs/{org}/${path}`, scopes);
for (const kind of ["hosts", "host-groups", "access-profiles", "routes", "groups", "policies", "grants"]) for (const [method, suffix] of [["GET", ""], ["POST", ""], ["GET", "/{id}"], ["PUT", "/{id}"], ["DELETE", "/{id}"]]) {
  const scope = kind === "groups" ? method === "GET" ? "policies:read" : "teams:manage" : ["policies", "grants"].includes(kind) ? method === "GET" ? "policies:read" : "policies:write" : method === "GET" ? "inventory:read" : "inventory:write";
  operation(method, `/api/v1/orgs/{org}/${kind}${suffix}`, [scope], method === "POST");
}
operation("POST", "/api/v1/orgs/{org}/inventory/imports", ["inventory:write"], true);
add("operation-logout", "operation.logout", { method: "POST", path: "/api/v1/auth/accounts/browser/logout" }, "self-session-termination");
for (const suffix of ["", "/verify"]) operation("GET", `/api/v1/orgs/{org}/audit-events${suffix}`, ["audit:read"]);
for (const [method, suffix, scope, receipt] of [
  ["POST", "/check", "write", false], ["POST", "", "write", true],
  ["GET", "", "read", false], ["GET", "/{id}", "read", false],
  ["POST", "/{id}/decisions", "decide", true], ["POST", "/{id}/cancel", "write", true],
]) operation(method, `/api/v1/orgs/{org}/access-requests${suffix}`, [`access-requests:${scope}`], receipt);
for (const [method, suffix] of [["PATCH", "/{id}"], ["DELETE", "/{id}"], ["POST", "/{id}"], ["GET", "/check"], ["GET", "/{id}/decisions"], ["DELETE", "/{id}/cancel"]]) {
  add(`operation-denied-${vectors.length}`, "operation.reject", { method, path: `/api/v1/orgs/{org}/access-requests${suffix}` });
}
for (const [method, path] of [["GET", "/api/v1/accounts/me/devices"], ["GET", "/sync/v1/keys"], ["POST", "/api/v1/orgs/{org}/certificates"], ["POST", "/api/v1/auth/operator/logout"], ["POST", "/api/v1/orgs/{org}/trust-records"], ["PATCH", "/api/v1/orgs/{org}/snippets/{id}"], ["GET", "/api/v1/orgs/{org}/gateway-networks"], ["GET", "/api/v1/admin/accounts"], ["GET", "/api/v1/orgs/"], ["get", "/api/v1/accounts/me"]]) add(`operation-denied-${vectors.length}`, "operation.reject", { method, path });
add("writer", "writer", { account_id: "0191d3e0-8000-7000-8000-000000000001", family_id: "0191d3e0-8000-7000-8000-000000000002" }, { kind: "account-browser", origin: "0191d3e0-8000-7000-8000-000000000002" });
for (const [method, suffix, scope, receipt] of [
  ["GET", "", "read", false], ["GET", "/{id}", "read", false],
  ["POST", "", "write", true], ["PUT", "/{id}", "write", false],
  ["DELETE", "/{id}", "write", false],
]) operation(method, `/api/v1/orgs/{org}/snippets${suffix}`, [`inventory:${scope}`], receipt);
for (const [method, suffix] of [["POST", "/{id}"], ["PUT", ""], ["DELETE", ""], ["get", ""], ["GET", "/"], ["GET", "/{id}?"], ["POST", "/{id}/execute"]]) {
  add(`operation-snippet-denied-${vectors.length}`, "operation.reject", { method, path: `/api/v1/orgs/{org}/snippets${suffix}` });
}
for (const method of ["POST", "GET", "DELETE"]) operation(method, "/api/v1/orgs/{org}/auth-connection-draft", ["auth-drafts:manage"], method !== "GET");
const testLogin = "/api/v1/orgs/{org}/auth-connection-draft/test-login";
operation("POST", testLogin, ["auth-test:run"]);
operation("GET", `${testLogin}/{attempt}`, ["auth-test:run"]);
for (const [method, path] of [["GET", testLogin], ["POST", `${testLogin}/{attempt}`], ["GET", `${testLogin}/{id}`], ["GET", `${testLogin}/{attempt}/`]]) {
  add(`operation-test-login-denied-${vectors.length}`, "operation.reject", { method, path });
}
const connection = "/api/v1/orgs/{org}/auth-connection";
for (const [method, suffix, receipt] of [
  ["GET", "", false], ["POST", "/activations", false],
  ["GET", "/activations/{attempt}", false], ["DELETE", "/activations/{attempt}", false],
  ["POST", "/activations/{attempt}/confirm", true], ["POST", "/suspend", true],
]) operation(method, connection + suffix, ["auth-connection:manage"], receipt);
for (const [method, suffix] of [
  ["POST", ""], ["DELETE", ""], ["GET", "/activations"],
  ["PATCH", "/activations/{attempt}"], ["POST", "/activations/{id}/confirm"], ["GET", "/suspend"],
]) add(`operation-connection-denied-${vectors.length}`, "operation.reject", { method, path: connection + suffix });
const selfLink = "/api/v1/orgs/{org}/auth-link";
const namedLink = "/api/v1/orgs/{org}/members/{membership}/auth-link";
for (const [method, path, scope, receipt, credentials] of [
  ["GET", selfLink, "self", false, "omit"],
  ["POST", selfLink + "/attempts", "self", false, "same-origin"],
  ["GET", selfLink + "/attempts/{attempt}", "self", false, "omit"],
  ["DELETE", selfLink + "/attempts/{attempt}", "self", false, "omit"],
  ["POST", selfLink + "/attempts/{attempt}/confirm", "self", true, "omit"],
  ["DELETE", selfLink, "self", false, "omit"],
  ["GET", namedLink, "withdraw", false, "omit"],
  ["DELETE", namedLink, "withdraw", false, "omit"],
]) operation(method, path, [`auth-links:${scope}`], receipt, credentials);
for (const [method, path] of [
  ["POST", selfLink], ["GET", selfLink + "/attempts"],
  ["GET", selfLink + "/attempts/{id}"], ["DELETE", selfLink + "/attempts/{attempt}/confirm"],
  ["POST", namedLink], ["GET", namedLink + "/attempts"], ["GET", namedLink + "/"],
]) add(`operation-link-denied-${vectors.length}`, "operation.reject", { method, path });

const proof = "/api/v1/orgs/{org}/auth-proof";
for (const [method, suffix, credentials] of [
  ["GET", "/devices", "omit"], ["POST", "/attempts", "same-origin"],
  ["GET", "/attempts/{attempt}", "omit"], ["DELETE", "/attempts/{attempt}", "omit"],
]) operation(method, proof + suffix, ["auth-proof:establish"], false, credentials);
for (const [method, suffix] of [["GET", "/attempts"], ["POST", "/devices"],
  ["GET", "/attempts/{id}"], ["POST", "/attempts/{attempt}/confirm"]]) {
  add(`operation-proof-denied-${vectors.length}`, "operation.reject", { method, path: proof + suffix });
}

const governance = "/api/v1/orgs/{org}/auth-governance";
for (const method of ["GET", "PUT", "DELETE"]) operation(method, governance, ["auth-governance:manage"]);
for (const [method, path] of [["POST", governance], ["PATCH", governance], ["GET", governance + "/"], ["GET", governance.replace("{org}", "{id}")]]) {
  add(`operation-governance-denied-${vectors.length}`, "operation.reject", { method, path });
}

const hosted = "/api/v1/orgs/{org}/hosting/team-bindings/{attempt}";
operation("GET", hosted, ["hosting:bind"], false, "omit");
operation("POST", hosted + "/approve", ["hosting:bind"], true, "omit");
for (const path of [hosted, "/api/v1/hosting/team-bindings", "/api/v1/hosting/team-bindings/{attempt}/redeem"]) {
  add(`operation-hosting-denied-${vectors.length}`, "operation.reject", { method: "POST", path });
}

const output = `${JSON.stringify({ format: "scoplen-test-vectors", version: 1, vectors }, null, 2)}\n`;
const outputs = [["vectors/account-browser.json", output]];
for (const [kind, limit] of [["options.request", 256], ["options.response", 1024], ["login.request", 512], ["login.response", 8192], ["refresh.request", 256], ["refresh.response", 8192], ["logout.request", 256], ["logout.response", 256]]) {
  const body = vectors.find(vector => vector.kind === `account.browser.${kind}`).input;
  for (const [label, size] of [["exact", limit], ["overflow", limit + 1]]) outputs.push([`fuzz/corpus/api_json/seed-account-browser-${kind}-${label}`, " ".repeat(size - body.length) + body]);
}
for (const vector of vectors.filter(vector => ["access.digest", "refresh.digest", "access.reject", "refresh.reject"].some(kind => vector.kind === `account.browser.${kind}`))) outputs.push([`fuzz/corpus/api_json/seed-${vector.id}`, vector.input]);
for (const id of ["login.response-duplicate", "login.response-snapshot-null", "login.response-expires_in-601"]) {
  const vector = vectors.find(vector => vector.id === `account-browser-${id}-v1`);
  outputs.push([`fuzz/corpus/api_json/seed-${vector.id}`, vector.input]);
}
for (const [path, expected] of outputs) {
  const url = new URL(`../${path}`, import.meta.url);
  if (process.argv.includes("--check")) {
    const actual = await readFile(url, "utf8");
    if ((path.endsWith(".json") ? actual.replaceAll("\r\n", "\n") : actual) !== expected) throw new Error(`D-140 output is stale: ${path}`);
  } else await writeFile(url, expected);
}
console.log(`validated ${vectors.length} independent Account browser vectors`);

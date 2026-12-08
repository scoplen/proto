// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { generateHostedPersonalRegistrationTypes } from "./generate-hosted-personal-registration.mjs";

const document = JSON.parse(readFileSync(new URL("v1.yaml", import.meta.url), "utf8"));
const service = "/hosting/personal-registration-grants";
const item = service + "/{grant}";
const challenge = "/auth/accounts/hosted-registration-challenges";
const native = "/auth/accounts/requests/challenge";
const name = "hostedPersonalRegistrationServiceAccess";
const credential = { [name]: [] };

test("the dedicated service credential admits exactly the issue, read and cancel operations", () => {
  const operation = document.paths;
  assert.equal(document.components.securitySchemes[name].bearerFormat, "spr_");
  assert.deepEqual(operation[service].post.security, [credential]);
  assert.deepEqual(operation[item].get.security, [credential]);
  assert.deepEqual(operation[item].delete.security, [credential]);
  assert.equal(operation[item].get.requestBody, undefined);
  assert.equal(operation[item].delete.requestBody, undefined);
  assert.equal(operation[item].delete.responses[204].content, undefined);
  assert.equal(operation[item].get.responses[200].content["application/json"].schema.$ref,
    "#/components/schemas/HostedPersonalReceipt");
  assert.equal(operation[item].get.responses[202].content["application/json"].schema.$ref,
    "#/components/schemas/HostedPersonalGrant");
  const before = structuredClone(document);
  const output = generateHostedPersonalRegistrationTypes(document);
  assert.deepEqual(document, before);
  assert.match(output, /code: "hosting\.grant_not_found"/);
  assert.match(output, /HostedPersonalReceipt extends HostedPersonalGrant/);
});

test("the hosted native challenge retains the ordinary D-128 success schema, cache policy and source quota", () => {
  const hosted = document.paths[challenge].post;
  const ordinary = document.paths[native].post;
  assert.deepEqual(hosted.security, []);
  assert.equal(hosted["x-scoplen-request-max-bytes"], 1024);
  assert.equal(hosted["x-scoplen-response-max-bytes"], ordinary["x-scoplen-response-max-bytes"]);
  assert.equal(hosted["x-scoplen-request-attempt-lifetime-ms"], ordinary["x-scoplen-request-attempt-lifetime-ms"]);
  assert.deepEqual(hosted.responses[200].content, ordinary.responses[200].content);
  assert.deepEqual(hosted.responses[200].headers, ordinary.responses[200].headers);
  assert.deepEqual(hosted.responses[429], ordinary.responses[429]);
  assert.equal(document.components.schemas.HostedRegistrationChallengeRequest.properties.grant_secret.writeOnly, true);
});

for (const [label, mutate] of [
  ["shared native permission", d => { d.paths[challenge].post.security = [credential]; }],
  ["global service credential", d => { d.security.push(credential); }],
  ["service credential on another operation", d => { d.paths[native].post.security.push(credential); }],
  ["different source quota", d => { delete d.paths[challenge].post.responses[429]; }],
  ["unexpected challenge content", d => { d.paths[challenge].post.responses[200].content["application/json"].schema.$ref = "#/components/schemas/HostedPersonalGrant"; }],
  ["reusable secret in a receipt", d => { d.components.schemas.HostedPersonalReceipt.properties.grant_secret = { type: "string" }; }],
  ["mutable service receipt", d => { d.components.schemas.HostedPersonalReceipt.additionalProperties = true; }],
  ["replayed cancellation state", d => { d.components.schemas.HostedPersonalGrantNotFoundProblem.allOf[1].properties.changed.const = true; }],
  ["larger request", d => { d.paths[service].post["x-scoplen-request-max-bytes"]++; }],
]) test("D-182 rejects " + label, () => {
  const copy = structuredClone(document);
  mutate(copy);
  assert.throws(() => generateHostedPersonalRegistrationTypes(copy));
});

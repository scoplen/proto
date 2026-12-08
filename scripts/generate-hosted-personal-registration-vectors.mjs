// SPDX-License-Identifier: Apache-2.0
import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";

const id = "0191d3e0-8000-7000-8000-000000000001";
const account_id = "0191d3e0-8000-7000-8000-000000000002";
const operation_id = "0191d3e0-8000-7000-8000-000000000003";
const device_id = "0191d3e0-8000-7000-8000-000000000004";
const created = Number.parseInt(id.slice(0, 8) + id.slice(9, 13), 16);
const stamp = milliseconds => new Date(milliseconds).toISOString().replace(/\.?0+Z$/, "Z");
const secret = Buffer.alloc(32, 0x5a);
const grant_digest = createHash("sha256").update(secret).digest("base64url");
const grant_secret = secret.toString("base64url");
const hosting_tenant_id = "tenant_example";
const allocation_id = "allocation_example";
const start = { id, hosting_tenant_id, allocation_id, grant_digest };
const pending = {
  id, hosting_origin: "https://hosting.example", deployment_origin: "https://personal.example:8443",
  hosting_tenant_id, allocation_id, expires_at: stamp(created + 600_000),
};
const receipt = { ...pending, account_id, registered_at: stamp(created + 1000) };
const challenge = { grant_id: id, grant_secret, operation_id, device_id };
const setup = { version: 1, deployment_origin: pending.deployment_origin, grant_id: id, grant_secret };
const response = {
  attempt_id: Buffer.alloc(32, 0x21).toString("base64url"),
  nonce: Buffer.alloc(32, 0x22).toString("base64url"),
  expires_at_ms: "1700000120000",
};
const wire = JSON.stringify;
const vector = (name, kind, input, expected = input) => ({
  id: "hosted-personal-" + name + "-v1",
  kind: "hosted.personal." + kind,
  input,
  expected,
});

const vectors = [
  vector("start", "start", wire(start)),
  vector("pending", "pending", wire(pending)),
  vector("receipt", "receipt", wire(receipt)),
  vector("challenge", "challenge", wire(challenge)),
  vector("challenge-response", "response", wire(response)),
  vector("duplicate-field", "start", wire(start).replace(/}$/, ',"hosting_tenant_id":"second"}'), "reject"),
  vector("mixed-case-id", "start", wire({ ...start, id: id.toUpperCase() }), "reject"),
  vector("invalid-identifier", "start", wire({ ...start, allocation_id: "Example" }), "reject"),
  vector("padded-digest", "start", wire({ ...start, grant_digest: grant_digest + "=" }), "reject"),
  vector("noncanonical-digest", "start", wire({ ...start, grant_digest: grant_digest.slice(0, -1) + "B" }), "reject"),
  vector("unknown-start-field", "start", wire({ ...start, extra: true }), "reject"),
  vector("noncanonical-service-origin", "pending", wire({ ...pending, hosting_origin: "https://hosting.example:443" }), "reject"),
  vector("noncanonical-timestamp", "pending", wire({ ...pending, expires_at: pending.expires_at.replace(/Z$/, "0Z") }), "reject"),
  vector("extended-expiry", "pending", wire({ ...pending, expires_at: stamp(created + 600_001) }), "reject"),
  vector("foreign-service-receipt", "receipt", wire({ ...receipt, hosting_origin: "https://other.example" }), "reject"),
  vector("foreign-deployment-receipt", "receipt", wire({ ...receipt, deployment_origin: "https://other.example" }), "reject"),
  vector("foreign-tenant-receipt", "receipt", wire({ ...receipt, hosting_tenant_id: "tenant_other" }), "reject"),
  vector("foreign-allocation-receipt", "receipt", wire({ ...receipt, allocation_id: "allocation_other" }), "reject"),
  vector("foreign-id-receipt", "receipt", wire({ ...receipt, id: account_id }), "reject"),
  vector("late-receipt", "receipt", wire({ ...receipt, registered_at: pending.expires_at }), "reject"),
  vector("duplicate-challenge-field", "challenge", wire(challenge).replace(/}$/, ',"grant_secret":"second"}'), "reject"),
  vector("noncanonical-challenge-secret", "challenge", wire({ ...challenge, grant_secret: grant_secret.slice(0, -1) + "B" }), "reject"),
  vector("nonstring-challenge-secret", "challenge", wire({ ...challenge, grant_secret: ["unexpected"] }), "reject"),
  vector("unknown-challenge-field", "challenge", wire({ ...challenge, intent: "confirm" }), "reject"),
  vector("wrong-device-id-version", "challenge", wire({ ...challenge, device_id: "0191d3e0-8000-4000-8000-000000000004" }), "reject"),
  vector("setup", "setup", wire(setup)),
  vector("setup-unordered", "setup", wire({
    grant_secret, grant_id: id, deployment_origin: setup.deployment_origin, version: 1,
  }), wire(setup)),
  vector("setup-duplicate-member", "setup", wire(setup).replace(/}$/, ',"grant_\\u0073ecret":"second"}'), "reject"),
  vector("setup-extra-member", "setup", wire({ ...setup, expires_at: pending.expires_at }), "reject"),
  vector("setup-missing-version", "setup", wire({ ...setup, version: undefined }), "reject"),
  vector("setup-unsupported-version", "setup", wire({ ...setup, version: 2 }), "reject"),
  vector("setup-string-version", "setup", wire({ ...setup, version: "1" }), "reject"),
  vector("setup-noninteger-version", "setup", wire(setup).replace('"version":1', '"version":1.0'), "reject"),
  vector("setup-http-origin", "setup", wire({ ...setup, deployment_origin: "http://personal.example:8443" }), "reject"),
  vector("setup-origin-with-path", "setup", wire({ ...setup, deployment_origin: setup.deployment_origin + "/" }), "reject"),
  vector("setup-default-port", "setup", wire({ ...setup, deployment_origin: "https://personal.example:443" }), "reject"),
  vector("setup-uppercase-id", "setup", wire({ ...setup, grant_id: id.toUpperCase() }), "reject"),
  vector("setup-other-uuid-version", "setup", wire({ ...setup, grant_id: id.replace("-7000-", "-4000-") }), "reject"),
  vector("setup-padded-secret", "setup", wire({ ...setup, grant_secret: grant_secret + "=" }), "reject"),
  vector("setup-noncanonical-secret", "setup", wire({ ...setup, grant_secret: grant_secret.slice(0, -1) + "B" }), "reject"),
  vector("setup-short-secret", "setup", wire({ ...setup, grant_secret: secret.subarray(1).toString("base64url") }), "reject"),
  vector("setup-nonstring-secret", "setup", wire({ ...setup, grant_secret: { value: "unexpected" } }), "reject"),
  vector("setup-bom", "setup", "\uFEFF" + wire(setup), "reject"),
];

const document = { format: "scoplen-test-vectors", version: 1, vectors };
const outputs = [["vectors/hosted-personal-registration.json", JSON.stringify(document, null, 2) + "\n"]];
const corpus = [
  ...vectors.slice(0, 7),
  ...vectors.filter(({ id }) => id.includes("duplicate-challenge-field") || id.includes("noncanonical-challenge-secret")),
  ...vectors.filter(({ id }) => [
    "hosted-personal-setup-v1",
    "hosted-personal-setup-duplicate-member-v1",
    "hosted-personal-setup-noncanonical-secret-v1",
  ].includes(id)),
];
for (const { id: name, input } of corpus) {
  outputs.push(["fuzz/corpus/api_json/seed-" + name, input]);
}
for (const [file, expected] of outputs) {
  const path = new URL("../" + file, import.meta.url);
  if (process.argv.includes("--check")) {
    const actual = await readFile(path, "utf8");
    if ((file.endsWith(".json") ? actual.replaceAll("\r\n", "\n") : actual) !== expected) {
      throw new Error("D-182 output is stale: " + file);
    }
  } else {
    await writeFile(path, expected);
  }
}
console.log("validated " + vectors.length + " hosted Personal registration vectors");

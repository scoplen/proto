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
];

const document = { format: "scoplen-test-vectors", version: 1, vectors };
const outputs = [["vectors/hosted-personal-registration.json", JSON.stringify(document, null, 2) + "\n"]];
const corpus = [
  ...vectors.slice(0, 7),
  ...vectors.filter(({ id }) => id.includes("duplicate-challenge-field") || id.includes("noncanonical-challenge-secret")),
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

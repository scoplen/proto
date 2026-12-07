// SPDX-License-Identifier: Apache-2.0
import { readFile, writeFile } from "node:fs/promises";

const id = "0191d3e0-8000-7000-8000-000000000001";
const created = Number.parseInt(id.slice(0, 8) + id.slice(9, 13), 16);
const stamp = milliseconds => new Date(milliseconds).toISOString().replace(/\.?0+Z$/, "Z");
const hosting_tenant_id = "tenant_example";
const start = { id, hosting_tenant_id };
const context = {
  id,
  hosting_origin: "https://hosting.example",
  deployment_origin: "https://team.example:8443",
  allocation_id: "allocation_example",
  hosting_tenant_id,
};
const attempt = { ...context, status: "approved", expires_at: stamp(created + 300_000) };
const receipt = {
  ...context,
  organization_id: "0191d3e0-8000-7000-8000-000000000002",
  redeemed_at: stamp(Date.parse("2024-09-08T23:04:00Z")),
};
const legacyStart = { id, cloud_account_id: hosting_tenant_id };
const legacyContext = {
  ...legacyStart,
  cloud_origin: context.hosting_origin,
  deployment_origin: context.deployment_origin,
  allocation_id: context.allocation_id,
};
const wire = JSON.stringify;
const vector = (name, kind, input, expected = input) => ({
  id: `hosted-team-${name}-v1`,
  kind: `hosted.team.${kind}`,
  input,
  expected,
});

const vectors = [
  vector("start", "start", wire(start)),
  vector("attempt", "attempt", wire(attempt)),
  vector("receipt", "receipt", wire(receipt)),
  vector("ambiguous-start", "start", wire(start).replace(/}$/, ',"hosting_tenant_id":"second"}'), "reject"),
  vector("foreign-allocation-receipt", "receipt", wire({ ...receipt, allocation_id: "allocation_other" }), "reject"),
  vector("foreign-hosting-service-receipt", "receipt", wire({ ...receipt, hosting_origin: "https://other-hosting.example" }), "reject"),
  vector("foreign-tenant-receipt", "receipt", wire({ ...receipt, hosting_tenant_id: "tenant_other" }), "reject"),
  vector("foreign-deployment-receipt", "receipt", wire({ ...receipt, deployment_origin: "https://other-team.example:8443" }), "reject"),
  vector("default-port-attempt", "attempt", wire({ ...attempt, hosting_origin: "https://hosting.example:443" }), "reject"),
  vector("receipt-extra-field", "receipt", wire({ ...receipt, account_id: "unexpected" }), "reject"),
  vector("mixed-case-uuid", "start", wire({ ...start, id: id.toUpperCase() }), "reject"),
  vector("legacy-start", "start", wire(legacyStart), "reject"),
  vector("legacy-attempt", "attempt", wire({ ...legacyContext, status: attempt.status, expires_at: attempt.expires_at }), "reject"),
  vector("legacy-receipt", "receipt", wire({ ...legacyContext, organization_id: receipt.organization_id, redeemed_at: receipt.redeemed_at }), "reject"),
  vector("mixed-start", "start", wire({ ...start, ...legacyStart }), "reject"),
  vector("mixed-attempt", "attempt", wire({ ...attempt, ...legacyContext }), "reject"),
  vector("mixed-receipt", "receipt", wire({ ...receipt, ...legacyContext }), "reject"),
];

const document = { format: "scoplen-test-vectors", version: 1, vectors };
const outputs = [["vectors/hosted-team-binding.json", JSON.stringify(document, null, 2) + "\n"]];
const corpus = [...vectors.slice(0, 5), ...vectors.filter(({ id }) => id.startsWith("hosted-team-legacy-"))];
for (const { id, input } of corpus) {
  outputs.push([`fuzz/corpus/api_json/seed-${id}`, input]);
}
for (const [file, expected] of outputs) {
  const path = new URL(`../${file}`, import.meta.url);
  if (process.argv.includes("--check")) {
    const actual = await readFile(path, "utf8");
    if ((file.endsWith(".json") ? actual.replaceAll("\r\n", "\n") : actual) !== expected) {
      throw new Error(`D-181 output is stale: ${file}`);
    }
  } else {
    await writeFile(path, expected);
  }
}
console.log(`validated ${vectors.length} hosted Team binding vectors`);

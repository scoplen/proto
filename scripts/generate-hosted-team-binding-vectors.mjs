// SPDX-License-Identifier: Apache-2.0
import { readFile, writeFile } from "node:fs/promises";

const id = "0191d3e0-8000-7000-8000-000000000001";
const created = Number.parseInt(id.slice(0, 8) + id.slice(9, 13), 16);
const stamp = milliseconds => new Date(milliseconds).toISOString().replace(/\.?0+Z$/, "Z");
const cloud_account_id = "test-cloud";
const start = { id, cloud_account_id };
const context = {
  id,
  cloud_origin: "https://cloud.example",
  deployment_origin: "https://team.example:8443",
  allocation_id: "ins_test",
  cloud_account_id,
};
const attempt = { ...context, status: "approved", expires_at: stamp(created + 300_000) };
const receipt = {
  ...context,
  organization_id: "0191d3e0-8000-7000-8000-000000000002",
  redeemed_at: stamp(Date.parse("2024-09-08T23:04:00Z")),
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
  vector("ambiguous-start", "start", wire(start).replace(/}$/, ',"cloud_account_id":"second"}'), "reject"),
  vector("foreign-allocation-receipt", "receipt", wire({ ...receipt, allocation_id: "ins_other" }), "reject"),
  vector("default-port-attempt", "attempt", wire({ ...attempt, cloud_origin: "https://cloud.example:443" }), "reject"),
  vector("receipt-extra-field", "receipt", wire({ ...receipt, account_id: "unexpected" }), "reject"),
  vector("mixed-case-uuid", "start", wire({ ...start, id: id.toUpperCase() }), "reject"),
];

const document = { format: "scoplen-test-vectors", version: 1, vectors };
const outputs = [["vectors/hosted-team-binding.json", JSON.stringify(document, null, 2) + "\n"]];
for (const { id, input } of vectors.slice(0, 5)) {
  outputs.push([`fuzz/corpus/api_json/seed-${id}`, input]);
}
for (const [file, expected] of outputs) {
  const path = new URL(`../${file}`, import.meta.url);
  if (process.argv.includes("--check")) {
    const actual = await readFile(path, "utf8");
    if ((file.endsWith(".json") ? actual.replaceAll("\r\n", "\n") : actual) !== expected) {
      throw new Error(`D-177 output is stale: ${file}`);
    }
  } else {
    await writeFile(path, expected);
  }
}
console.log(`validated ${vectors.length} hosted Team binding vectors`);

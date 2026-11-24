// SPDX-License-Identifier: Apache-2.0
import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";

const hex = value => Buffer.from(value, "hex");
const join = (...parts) => Buffer.concat(parts);
const hash = bytes => createHash("sha256").update(bytes).digest();
const privateKey = seed => createPrivateKey({
  key: join(hex("302e020100300506032b657004220420"), seed),
  format: "der",
  type: "pkcs8",
});
const publicBytes = key => createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32);
const uuid = last => hex(`000000000000700080000000000000${last.toString(16).padStart(2, "0")}`);

const crypto = JSON.parse(await readFile(new URL("../vectors/crypto.json", import.meta.url), "utf8"));
const certificate = crypto.vectors.find(({ id }) => id === "crypto-device-certificate");
const envelope = crypto.vectors.find(({ id }) => id === "crypto-object-envelope");
const [writerSeed, device, account] = certificate.input.split("|");
const [vault, epoch, , , envelopeDevice] = envelope.input.split("|");
assert.equal(envelopeDevice, device);
const [organization, membership, admission] = [1, 2, 3].map(uuid);
const object = hex("01000000000070008000000000000000");
const writer = publicBytes(privateKey(hex(writerSeed)));
const audit = privateKey(Buffer.alloc(32, 16));
const certBytes = hex(certificate.expected);
const envelopeBytes = hex(envelope.expected);
const sequence = 9n;
const header = Buffer.alloc(14);
header[0] = 1;
header.writeBigUInt64BE(sequence, 1);
header.writeUInt32BE(Number(epoch), 9);
const message = join(
  Buffer.from("spl-shared-object-authority-v1"), header, organization, hex(vault), object,
  hex(account), membership, admission, hex(device), writer, hash(certBytes), hash(envelopeBytes),
);
const receipt = join(Buffer.of(1), sign(null, message, audit));

function cborBytes(major, bytes) {
  if (bytes.length < 24) return join(Buffer.of((major << 5) | bytes.length), bytes);
  if (bytes.length <= 255) return join(Buffer.of((major << 5) | 24, bytes.length), bytes);
  return join(Buffer.of((major << 5) | 25, bytes.length >>> 8, bytes.length & 255), bytes);
}

const fields = Object.entries({
  writer_membership: membership,
  writer_admission: admission,
  writer_account_signing_key: writer,
  device_certificate: certBytes,
  authority_receipt: receipt,
}).map(([key, value]) => [cborBytes(3, Buffer.from(key)), cborBytes(2, value)]);
fields.sort(([left], [right]) => Buffer.compare(left, right));
const proof = join(Buffer.of(0xa5), ...fields.flat());
const document = {
  format: "scoplen-test-vectors",
  version: 1,
  vectors: [{
    id: "sync-shared-object-author-v1",
    kind: "sync.objects.shared-author",
    input: [organization.toString("hex"), vault, object.toString("hex"), String(sequence), epoch,
      publicBytes(audit).toString("hex")].join("|"),
    expected: proof.toString("hex"),
  }],
};
const vector = new URL("../vectors/shared-object-author.json", import.meta.url);
const seed = new URL("../fuzz/corpus/sync_control/seed-shared-object-author", import.meta.url);
const output = `${JSON.stringify(document, null, 2)}\n`;
const taggedProof = join(Buffer.of(18), proof);
if (process.argv.includes("--check")) {
  assert.equal((await readFile(vector, "utf8")).replaceAll("\r\n", "\n"), output);
  assert.deepEqual(await readFile(seed), taggedProof);
} else {
  await writeFile(vector, output);
  await writeFile(seed, taggedProof);
}

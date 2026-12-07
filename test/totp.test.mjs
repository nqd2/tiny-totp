import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import defaultTotp, { totp } from "../index.js";

const require = createRequire(import.meta.url);
const cjsTotp = require("../index.cjs");

const SHA1_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
const SHA256_SECRET = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
const SHA512_SECRET =
  "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNA";

const RFC6238_VECTORS = [
  // SHA-1
  { algorithm: "SHA-1", secret: SHA1_SECRET, timestamp: 59_000, expected: "94287082" },
  { algorithm: "SHA-1", secret: SHA1_SECRET, timestamp: 1_111_111_109_000, expected: "07081804" },
  { algorithm: "SHA-1", secret: SHA1_SECRET, timestamp: 1_111_111_111_000, expected: "14050471" },
  { algorithm: "SHA-1", secret: SHA1_SECRET, timestamp: 1_234_567_890_000, expected: "89005924" },
  { algorithm: "SHA-1", secret: SHA1_SECRET, timestamp: 2_000_000_000_000, expected: "69279037" },
  { algorithm: "SHA-1", secret: SHA1_SECRET, timestamp: 20_000_000_000_000, expected: "65353130" },
  // SHA-256
  { algorithm: "SHA-256", secret: SHA256_SECRET, timestamp: 59_000, expected: "46119246" },
  { algorithm: "SHA-256", secret: SHA256_SECRET, timestamp: 1_111_111_109_000, expected: "68084774" },
  { algorithm: "SHA-256", secret: SHA256_SECRET, timestamp: 1_111_111_111_000, expected: "67062674" },
  { algorithm: "SHA-256", secret: SHA256_SECRET, timestamp: 1_234_567_890_000, expected: "91819424" },
  { algorithm: "SHA-256", secret: SHA256_SECRET, timestamp: 2_000_000_000_000, expected: "90698825" },
  { algorithm: "SHA-256", secret: SHA256_SECRET, timestamp: 20_000_000_000_000, expected: "77737706" },
  // SHA-512
  { algorithm: "SHA-512", secret: SHA512_SECRET, timestamp: 59_000, expected: "90693936" },
  { algorithm: "SHA-512", secret: SHA512_SECRET, timestamp: 1_111_111_109_000, expected: "25091201" },
  { algorithm: "SHA-512", secret: SHA512_SECRET, timestamp: 1_111_111_111_000, expected: "99943326" },
  { algorithm: "SHA-512", secret: SHA512_SECRET, timestamp: 1_234_567_890_000, expected: "93441116" },
  { algorithm: "SHA-512", secret: SHA512_SECRET, timestamp: 2_000_000_000_000, expected: "38618901" },
  { algorithm: "SHA-512", secret: SHA512_SECRET, timestamp: 20_000_000_000_000, expected: "47863826" },
];

test("RFC 6238 Appendix B 8-digit test vectors", async () => {
  for (const { algorithm, secret, timestamp, expected } of RFC6238_VECTORS) {
    const code = await totp(secret, { algorithm, timestamp, digits: 8, period: 30 });
    assert.equal(code, expected, `${algorithm} @ ${timestamp}`);
  }
});

test("default 6-digit output and leading zero preservation", async () => {
  const code6 = await totp(SHA1_SECRET, { timestamp: 59_000 });
  assert.equal(code6, "287082");

  const padded8 = await totp(SHA1_SECRET, { timestamp: 1_111_111_109_000, digits: 8 });
  assert.equal(padded8, "07081804");
  assert.equal(padded8.length, 8);
});

test("normalizes lowercase, spaces, dashes, and padding in Base32 secrets", async () => {
  const messySecret = "gezd-gnbv gy3t-qojq gezd-gnbv gy3t-qojq====";
  const code = await totp(messySecret, { timestamp: 59_000, digits: 8 });
  assert.equal(code, "94287082");
});

test("supports algorithm aliases and custom periods", async () => {
  assert.equal(
    await totp(SHA1_SECRET, { algorithm: "SHA1", timestamp: 59_000, digits: 8 }),
    "94287082"
  );
  assert.equal(
    await totp(SHA256_SECRET, { algorithm: "sha256", timestamp: 59_000, digits: 8 }),
    "46119246"
  );
  assert.equal(
    await totp(SHA512_SECRET, { algorithm: "sha512", timestamp: 59_000, digits: 8 }),
    "90693936"
  );
  assert.equal(
    await totp(SHA1_SECRET, { period: 60, timestamp: 60_000, digits: 8 }),
    await totp(SHA1_SECRET, { period: 30, timestamp: 30_000, digits: 8 })
  );
});

test("rejects invalid inputs with clear errors", async () => {
  await assert.rejects(() => totp(""), /Invalid Base32 secret/);
  await assert.rejects(() => totp(null), /Invalid Base32 secret/);
  await assert.rejects(() => totp("!!!==="), /Invalid Base32 secret/);
  await assert.rejects(() => totp(SHA1_SECRET, { digits: 0 }), RangeError);
  await assert.rejects(() => totp(SHA1_SECRET, { digits: 11 }), RangeError);
  await assert.rejects(() => totp(SHA1_SECRET, { digits: 6.5 }), RangeError);
  await assert.rejects(() => totp(SHA1_SECRET, { period: 0 }), RangeError);
  await assert.rejects(() => totp(SHA1_SECRET, { period: -30 }), RangeError);
  await assert.rejects(() => totp(SHA1_SECRET, { algorithm: "MD5" }), RangeError);
  await assert.rejects(() => totp(SHA1_SECRET, { timestamp: -1 }), RangeError);
});

test("ESM and CommonJS exports produce identical results", async () => {
  const opts = { timestamp: 1_234_567_890_000, digits: 8, algorithm: "SHA-256" };
  const expected = "91819424";

  assert.equal(await totp(SHA256_SECRET, opts), expected);
  assert.equal(await defaultTotp(SHA256_SECRET, opts), expected);
  assert.equal(await cjsTotp(SHA256_SECRET, opts), expected);
  assert.equal(await cjsTotp.totp(SHA256_SECRET, opts), expected);
  assert.equal(await cjsTotp.default(SHA256_SECRET, opts), expected);
});

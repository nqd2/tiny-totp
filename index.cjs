"use strict";

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

const ALGORITHM_ALIASES = {
  "SHA-1": "SHA-1",
  SHA1: "SHA-1",
  "SHA-256": "SHA-256",
  SHA256: "SHA-256",
  "SHA-512": "SHA-512",
  SHA512: "SHA-512",
};

/**
 * Decode a Base32-encoded string into raw bytes.
 * @param {string} secret
 * @returns {Uint8Array}
 */
function decodeBase32(secret) {
  if (typeof secret !== "string" || secret.length === 0) {
    throw new Error("Invalid Base32 secret");
  }

  const clean = secret.toUpperCase().replace(/[^A-Z2-7]/g, "");
  const bytes = [];
  let v = 0;
  let b = 0;

  for (const c of clean) {
    v = (v << 5) | BASE32_ALPHABET.indexOf(c);
    b += 5;
    if (b >= 8) {
      bytes.push((v >> (b -= 8)) & 255);
    }
  }

  if (bytes.length === 0) {
    throw new Error("Invalid Base32 secret");
  }

  return new Uint8Array(bytes);
}

/**
 * Generate an RFC 6238 Time-based One-Time Password (TOTP) using the Web Crypto API.
 * @param {string} secret Base32-encoded shared secret.
 * @param {object} [options]
 * @param {number} [options.digits=6] Number of digits (1-10).
 * @param {number} [options.period=30] Time step in seconds (> 0).
 * @param {"SHA-1" | "SHA-256" | "SHA-512" | "SHA1" | "SHA256" | "SHA512"} [options.algorithm="SHA-1"] HMAC hash algorithm.
 * @param {number} [options.timestamp=Date.now()] Unix timestamp in milliseconds (>= 0).
 * @returns {Promise<string>}
 */
async function totp(secret, options = {}) {
  const {
    digits = 6,
    period = 30,
    algorithm = "SHA-1",
    timestamp = Date.now(),
  } = options;

  if (!Number.isInteger(digits) || digits < 1 || digits > 10) {
    throw new RangeError("digits must be an integer between 1 and 10");
  }

  if (typeof period !== "number" || !Number.isFinite(period) || period <= 0) {
    throw new RangeError("period must be a positive finite number");
  }

  if (
    typeof timestamp !== "number" ||
    !Number.isFinite(timestamp) ||
    timestamp < 0
  ) {
    throw new RangeError("timestamp must be a non-negative finite number");
  }

  const normalizedAlgorithm =
    typeof algorithm === "string"
      ? ALGORITHM_ALIASES[algorithm.toUpperCase()]
      : undefined;

  if (!normalizedAlgorithm) {
    throw new RangeError(
      'algorithm must be one of "SHA-1", "SHA-256", or "SHA-512"'
    );
  }

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error(
      "Web Crypto API (crypto.subtle) is not available in this environment"
    );
  }

  const keyBytes = decodeBase32(secret);
  const key = await subtle.importKey(
    "raw",
    keyBytes,
    { name: "HMAC", hash: normalizedAlgorithm },
    false,
    ["sign"]
  );

  const counter = BigInt(Math.floor(timestamp / (period * 1000)));
  const buf = new ArrayBuffer(8);
  new DataView(buf).setBigUint64(0, counter, false);

  const h = new Uint8Array(await subtle.sign("HMAC", key, buf));
  const o = h[h.length - 1] & 15;
  const code =
    (((h[o] & 127) << 24) |
      (h[o + 1] << 16) |
      (h[o + 2] << 8) |
      h[o + 3]) %
    10 ** digits;

  return code.toString().padStart(digits, "0");
}

module.exports = totp;
module.exports.totp = totp;
module.exports.default = totp;

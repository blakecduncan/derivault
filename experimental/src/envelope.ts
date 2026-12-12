import { hkdf } from "@noble/hashes/hkdf.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, hexToBytes } from "@noble/hashes/utils.js";

const utf8 = new TextEncoder();

// Reject isolated surrogates instead of mapping distinct inputs to U+FFFD.
export function validText(value: string) {
  return typeof value === "string" && !/[\ud800-\udfff]/u.test(value);
}

export function label(value: string, max: number) {
  if (!value || value.length > max || !validText(value)) throw Error("Invalid label");
  const bytes = utf8.encode(value);
  if (bytes.length > max) throw Error("Label too long");
  return bytes;
}

// Derivault-specific format. Each purpose has its own fixed, disjoint prefix.
// prefix + lowercase hex(salt[32] || nonce[12] || ciphertext || GCM tag[16]).
const HEADER = 32 + 12;
const TAG = 16;

export function envelope(prefix: "dv2.1." | "dv2.device.1.", min: number, max: number) {
  function unpack(value: string): Uint8Array<ArrayBuffer> {
    if (typeof value !== "string" || !value.startsWith(prefix)) throw Error("Unknown envelope");
    const size = (value.length - prefix.length) / 2 - HEADER - TAG;
    if (!Number.isInteger(size) || size < min || size > max) throw Error("Invalid envelope length");
    const hex = value.slice(prefix.length);
    if (/[^0-9a-f]/.test(hex)) throw Error("Invalid envelope encoding");
    return hexToBytes(hex);
  }

  async function derive(secret: Uint8Array, context: string, header: Uint8Array<ArrayBuffer>) {
    if (!(secret instanceof Uint8Array) || secret.length !== 32) throw Error("Expected a 32-byte secret");
    const aad = concatBytes(utf8.encode(prefix), label(context, 1024));
    const raw = hkdf(sha512, secret, header.subarray(0, 32), aad, 32);
    try {
      const key = await globalThis.crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);
      const params = { name: "AES-GCM", iv: header.subarray(32, HEADER), additionalData: aad, tagLength: 128 };
      return { key, params };
    } finally {
      raw.fill(0);
    }
  }

  return {
    async seal(secret: Uint8Array, context: string, value: Uint8Array): Promise<string> {
      if (!(value instanceof Uint8Array) || value.length < min || value.length > max) {
        throw Error("Invalid record size");
      }
      const header = globalThis.crypto.getRandomValues(new Uint8Array(HEADER));
      const snapshot = new Uint8Array(value);
      try {
        const { key, params } = await derive(secret, context, header);
        const encrypted = await globalThis.crypto.subtle.encrypt(params, key, snapshot);
        return prefix + bytesToHex(concatBytes(header, new Uint8Array(encrypted)));
      } finally {
        snapshot.fill(0);
      }
    },
    async open(secret: Uint8Array, context: string, sealed: string): Promise<Uint8Array> {
      const body = unpack(sealed);
      const { key, params } = await derive(secret, context, body.subarray(0, HEADER));
      return new Uint8Array(await globalThis.crypto.subtle.decrypt(params, key, body.subarray(HEADER)));
    },
  };
}

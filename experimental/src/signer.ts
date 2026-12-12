import pq, { type SphincsSecretKey } from "@kevaundray/lean-pq";
import { keccak256, toHex, type Hex } from "viem";
import type { Budget } from "./budget.js";

// Fixture-only name. ERC-8499 has no assigned leanSPHINCS key type.
export const LEAN_KEY_TYPE = "example.invalid/leanSPHINCS/e03316dff00781c6e11a9ddaba15d3f6b63a87d5/b10";

const PUBLIC_BYTES = 36;
const SIGNATURE_BYTES = 5646;
const CLAIM_BYTES = 32 + 32 + PUBLIC_BYTES + SIGNATURE_BYTES;

export interface Signer {
  readonly keyId: Hex;
  /** Produce a resolved EIP-8141 verifier input for an already computed digest. */
  sign(digest: Hex): Promise<Hex>;
}

function isHexBytes(value: unknown, length: number): value is Hex {
  return typeof value === "string" && value.length === 2 + length * 2 && /^0x[0-9a-fA-F]+$/.test(value);
}

function bytes(value: Hex) {
  return Buffer.from(value.slice(2), "hex");
}

// Draft 8141 at 2a8d5a4: the message is the 32-byte digest followed by four zeros.
function message(digest: Hex) {
  return Buffer.concat([bytes(digest), Buffer.alloc(4)]);
}

/** Check the proof against the caller's expected key and message, never against its own header alone. */
export function verifyClaim(keyId: Hex, digest: Hex, claim: Hex): boolean {
  if (!isHexBytes(keyId, 32) || !isHexBytes(digest, 32) || !isHexBytes(claim, CLAIM_BYTES)) {
    return false;
  }
  const input = bytes(claim);
  const key = input.subarray(0, 32);
  const publicKey = input.subarray(64, 64 + PUBLIC_BYTES);
  if (!key.equals(bytes(keyId)) || !input.subarray(32, 64).equals(bytes(digest))) return false;
  if (!key.equals(bytes(keccak256(publicKey)))) return false;
  try {
    pq.sphincsVerify(publicKey, message(digest), input.subarray(64 + PUBLIC_BYTES));
    return true;
  } catch {
    return false;
  }
}

/** Never creates or resets the key's counter. The caller owns the supplied seed. */
export async function createSigner(seed: Uint8Array, budget: Budget): Promise<Signer> {
  if (!(seed instanceof Uint8Array) || seed.byteLength !== 32) {
    throw new Error("Expected a 32-byte leanSPHINCS seed");
  }
  const copy = Buffer.from(seed);
  let key: SphincsSecretKey;
  try {
    key = await pq.SphincsSecretKey.fromSeed(copy);
  } finally {
    copy.fill(0);
  }
  const publicKey = key.publicKey;
  if (publicKey.length !== PUBLIC_BYTES) throw new Error("Unexpected leanSPHINCS profile");
  const keyId = keccak256(publicKey);
  return Object.freeze({
    keyId,
    async sign(digest: Hex) {
      budget.reserve(keyId);
      if (!isHexBytes(digest, 32)) throw new Error("Expected a 32-byte digest");
      const signature = await key.sign(message(digest));
      const claim = toHex(Buffer.concat([bytes(keyId), bytes(digest), publicKey, signature]));
      if (!verifyClaim(keyId, digest, claim)) throw new Error("Invalid leanSPHINCS signer output");
      return claim;
    },
  });
}

import { concatHex, isAddress, keccak256, sliceHex, toHex, toRlp, zeroAddress, zeroHash, type Address, type Hex } from "viem";
import { verifyClaim, type Signer } from "./signer.js";

// Offline comparison fixture for ethereum/EIPs@745181a246d369f417fdf1f5bc07ca01a494bd68.
// Assumes a preconfigured account that checks HASCLAIM and approves execution and payment.
// These fixed fees, limits, and provisional verifier address are test inputs only.
const TYPE = "0x06";
const VERIFIER = "0x00000000000000000000000000000000000081a3";
const PROOF_LENGTH = 36 + 5646;

export interface FrameTransfer {
  chainId: bigint;
  account: Address;
  keyId: Hex;
  nonce: bigint;
  to: Address;
  value: bigint;
}

function uint(value: bigint, upper = 1n << 256n): Hex {
  if (typeof value !== "bigint" || value < 0n || value >= upper) throw new RangeError("Invalid frame integer");
  return value === 0n ? "0x" : toHex(value);
}

function prepare({ chainId, account, keyId, nonce, to, value, ...extra }: FrameTransfer) {
  if (Object.keys(extra).length) throw new Error("Unsupported frame transfer fields");
  if (!isAddress(account) || !isAddress(to) || account === zeroAddress || to === zeroAddress) {
    throw new Error("Invalid frame address");
  }
  if (chainId === 0n || value === 0n) throw new Error("Expected positive chain ID and transfer value");
  if (typeof keyId !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(keyId) || keyId === zeroHash) {
    throw new Error("Invalid leanSPHINCS claim key");
  }
  // Capture the fields before asynchronous signing. Zero msg is the placeholder
  // for the canonical digest. It stays zero in both the preimage and the wire tx.
  const header = concatHex([keyId, zeroHash]);
  const encode = (proofData: Hex | [Hex, Hex]) => concatHex([TYPE, toRlp([
    uint(chainId), [], uint(nonce, (1n << 64n) - 1n), account,
    [
      ["0x03", "0x", VERIFIER, [uint(21_200n), "0x"], "0x", proofData], // PROOF
      ["0x01", "0x03", "0x", [uint(60_000n), "0x"], "0x", "0x"], // VERIFY sender
      ["0x02", "0x", to, [uint(32_000n), uint(183_600n)], uint(value), "0x"], // SENDER
    ],
    [uint(10n ** 17n), uint(10n ** 9n)], [],
  ])]);
  const digest = keccak256(encode([header, toHex(PROOF_LENGTH)]));
  return { keyId, digest, serialize: (proof: Hex) => encode(concatHex([header, proof])) };
}

export function frameDigest(tx: FrameTransfer): Hex {
  return prepare(tx).digest;
}

export async function signFrame(tx: FrameTransfer, signer: Signer) {
  const { keyId, digest, serialize } = prepare(tx);
  if (signer.keyId.toLowerCase() !== keyId.toLowerCase()) throw new Error("Wrong frame signer");
  const claim = await signer.sign(digest);
  if (!verifyClaim(keyId, digest, claim)) throw new Error("Invalid frame claim");
  // The resolved verifier input contains the actual digest. Only the witness
  // following its 64-byte header goes into the proof frame after the placeholder.
  const proof = sliceHex(claim, 64);
  const witnessHash = keccak256(keccak256(proof)); // one proof digest in the list
  const transactionHash = keccak256(concatHex([TYPE, toRlp([digest, witnessHash])]));
  return { serialized: serialize(proof), transactionHash, digest, claim };
}

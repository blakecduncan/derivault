import { secp256k1 } from "@noble/curves/secp256k1";
import { hexToBytes, isHex, type Hex } from "viem";

import { deriveRailgunSeed, deriveStealthKeys, deriveWalletEoa } from "./derive";
import { importUnlockKeyMaterial } from "./hkdf";
import { createStealthMetaAddress } from "./stealth";
import type { Keyvault, UnlockSecretSource } from "./types";

export class KeyvaultDeterminismError extends Error {
  constructor(message = "Keyvault derivation is not deterministic") {
    super(message);
    this.name = "KeyvaultDeterminismError";
  }
}

export class KeyvaultIdentityError extends Error {
  constructor(readonly reason: "invalid-reference" | "mismatch") {
    super(
      reason === "invalid-reference"
        ? "The saved stealth meta-address is missing or invalid"
        : "The unlocked keys do not match the saved stealth meta-address"
    );
    this.name = "KeyvaultIdentityError";
  }
}

export interface OpenKeyvaultOptions {
  /**
   * Unlock twice to check repeatability within this session. A signature source
   * prompts twice. This check alone cannot detect a change since the last visit.
   */
  verifyDeterminism?: boolean;
  /**
   * Compare both derived stealth public keys with a trusted prior enrollment.
   * Omit for initial enrollment. Passing an explicit undefined (e.g. from an
   * empty metadata cache) fails before the unlock prompt.
   */
  expectedStealthMetaAddress?: Hex | undefined;
}

function validateReference(value: unknown): string {
  // Require the exact encoding of two compressed public keys before prompting.
  if (!isHex(value) || value.length !== 2 + 2 * 66) {
    throw new KeyvaultIdentityError("invalid-reference");
  }
  const bytes = hexToBytes(value);
  if (
    !secp256k1.utils.isValidPublicKey(bytes.subarray(0, 33), true) ||
    !secp256k1.utils.isValidPublicKey(bytes.subarray(33), true)
  ) {
    throw new KeyvaultIdentityError("invalid-reference");
  }
  return value.toLowerCase();
}

async function deriveKeyvault(source: UnlockSecretSource): Promise<Keyvault> {
  const secret = await source.getUnlockSecret();
  const km = await importUnlockKeyMaterial(secret);
  const [railgunSeed, stealth, walletEoa] = await Promise.all([
    deriveRailgunSeed(km),
    deriveStealthKeys(km),
    deriveWalletEoa(km),
  ]);
  const stealthMetaAddress = createStealthMetaAddress(
    stealth.spendingPublicKey,
    stealth.viewingPublicKey
  );
  return {
    accountId: source.accountId,
    railgunSeed,
    stealth,
    stealthMetaAddress,
    walletEoa,
  };
}

/**
 * Derive a keyvault (RAILGUN seed, stealth keypair, stealth meta-address, and
 * secp256k1 owner EOA) from an unlock source. The same secret and source
 * kind reproduce the same v1 keys. Use a trusted expectedStealthMetaAddress
 * on return visits to detect a changed identity before using the result.
 * This comparison neither grants account access nor recovers lost keys.
 */
export async function openKeyvault(
  source: UnlockSecretSource,
  opts: OpenKeyvaultOptions = {}
): Promise<Keyvault> {
  // Snapshot both options before calling the asynchronous unlock provider.
  const { verifyDeterminism } = opts;
  const expected = "expectedStealthMetaAddress" in opts
    ? validateReference(opts.expectedStealthMetaAddress)
    : undefined;
  const keyvault = await deriveKeyvault(source);
  if (expected !== undefined && keyvault.stealthMetaAddress !== expected) {
    throw new KeyvaultIdentityError("mismatch");
  }
  if (verifyDeterminism) {
    const secondKeyvault = await deriveKeyvault(source);
    const matches =
      keyvault.railgunSeed.mnemonic === secondKeyvault.railgunSeed.mnemonic &&
      keyvault.stealthMetaAddress === secondKeyvault.stealthMetaAddress &&
      keyvault.walletEoa.address === secondKeyvault.walletEoa.address;
    if (!matches) {
      throw new KeyvaultDeterminismError();
    }
  }
  return keyvault;
}

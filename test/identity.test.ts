import { secp256k1 } from "@noble/curves/secp256k1";
import { hashMessage, hexToBytes, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { describe, expect, it, vi } from "vitest";

import {
  createSignatureUnlockSource,
  KeyvaultDeterminismError,
  KeyvaultIdentityError,
  openKeyvault,
  type OpenKeyvaultOptions,
  type UnlockSecretSource,
} from "../src/index";

function prf(value: number): UnlockSecretSource {
  return {
    accountId: "webauthn-discoverable",
    getUnlockSecret: async () => ({
      source: "webauthn-prf-v1",
      bytes: new Uint8Array(32).fill(value),
    }),
  };
}

describe("returning keyvaults", () => {
  it("detects provider drift even when both sessions are individually repeatable", async () => {
    const key = "0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const account = privateKeyToAccount(key);
    const settings = { address: account.address, appName: "Test", chainId: 42161 };
    const original = createSignatureUnlockSource({
      ...settings,
      signMessage: message => account.signMessage({ message }),
    });
    const replacement = createSignatureUnlockSource({
      ...settings,
      // Model a second wallet implementation signing the same message with
      // the same test key. Its extra input stays fixed across repeated calls.
      signMessage: async message => {
        const sig = secp256k1.sign(hexToBytes(hashMessage(message)), hexToBytes(key), {
          extraEntropy: new Uint8Array(32).fill(1),
        });
        return `0x${sig.toCompactHex()}${(27 + sig.recovery).toString(16)}`;
      },
    });
    const first = await openKeyvault(original, { verifyDeterminism: true });
    const other = await openKeyvault(replacement, { verifyDeterminism: true });
    expect(other.accountId).toBe(first.accountId);
    expect(other.stealthMetaAddress).not.toBe(first.stealthMetaAddress);
    const expected = { expectedStealthMetaAddress: first.stealthMetaAddress };
    await expect(openKeyvault(replacement, expected)).rejects.toMatchObject({
      name: "KeyvaultIdentityError", reason: "mismatch",
    });
    await expect(openKeyvault(original, expected)).resolves.toEqual(first);
  });

  it("accepts the original PRF in one prompt and rejects changed PRF output", async () => {
    const first = await openKeyvault(prf(1));
    const expected = {
      expectedStealthMetaAddress: `0x${first.stealthMetaAddress.slice(2).toUpperCase()}`,
    } as const;
    const again = prf(1);
    const prompt = vi.spyOn(again, "getUnlockSecret");
    await expect(openKeyvault(again, expected)).resolves.toEqual(first);
    expect(prompt).toHaveBeenCalledOnce();
    await expect(openKeyvault(prf(2), expected)).rejects.toBeInstanceOf(KeyvaultIdentityError);
  });

  it("rejects an explicitly missing or malformed reference before prompting", async () => {
    const source = prf(1);
    const prompt = vi.spyOn(source, "getUnlockSecret");
    const key = "02" + "ff".repeat(32); // Invalid point despite the compressed prefix.
    const valid = (await openKeyvault(prf(2))).stealth.spendingPublicKey.slice(2);
    for (const value of [
      undefined, null, 42, "", "0x", "0x1234", "0x" + "zz".repeat(66),
      "0x" + key + valid, "0x" + valid + key, "0x" + valid + valid.slice(1),
    ]) {
      await expect(openKeyvault(source, {
        expectedStealthMetaAddress: value as Hex | undefined,
      })).rejects.toMatchObject({ name: "KeyvaultIdentityError", reason: "invalid-reference" });
    }
    expect(prompt).not.toHaveBeenCalled();
  });

  it("keeps the original reference while waiting for the provider", async () => {
    const first = await openKeyvault(prf(1));
    const other = await openKeyvault(prf(2));
    const options: OpenKeyvaultOptions = { expectedStealthMetaAddress: first.stealthMetaAddress };
    const pending = openKeyvault(prf(2), options);
    options.expectedStealthMetaAddress = other.stealthMetaAddress;
    await expect(pending).rejects.toBeInstanceOf(KeyvaultIdentityError);
  });

  it("still checks repeatability after a successful identity match", async () => {
    const first = await openKeyvault(prf(1));
    const source = prf(2);
    vi.spyOn(source, "getUnlockSecret").mockImplementationOnce(prf(1).getUnlockSecret);
    await expect(openKeyvault(source, {
      expectedStealthMetaAddress: first.stealthMetaAddress,
      verifyDeterminism: true,
    })).rejects.toBeInstanceOf(KeyvaultDeterminismError);
  });
});
